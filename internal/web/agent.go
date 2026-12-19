package service

import (
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"
)

const agentDayMs int64 = 24 * 60 * 60 * 1000

// agentQuotaMu serialises quota check + create so two parallel requests cannot
// both pass the check and together exceed an agent's pool.
var agentQuotaMu sync.Mutex

// AgentService manages reseller accounts and enforces their limits.
// Traffic limits are in bytes, like ClientRecord.TotalGB.
type AgentService struct{}

// AgentUsage is what an agent has already allocated to its clients.
type AgentUsage struct {
	Clients        int64 `json:"clients"`
	AllocatedBytes int64 `json:"allocatedBytes"`
}

// ---------- admin side: manage agents ----------

func (s *AgentService) List() ([]model.Agent, error) {
	var agents []model.Agent
	err := database.GetDB().Order("id ASC").Find(&agents).Error
	return agents, err
}

func (s *AgentService) Get(id int) (*model.Agent, error) {
	a := &model.Agent{}
	if err := database.GetDB().Where("id = ?", id).First(a).Error; err != nil {
		return nil, err
	}
	return a, nil
}

func (s *AgentService) Create(a *model.Agent, plainPassword string) error {
	a.Username = strings.TrimSpace(a.Username)
	if a.Username == "" {
		return common.NewError("agent username is required")
	}
	if len(plainPassword) < 8 {
		return common.NewError("agent password must be at least 8 characters")
	}
	var taken int64
	if err := database.GetDB().Model(&model.User{}).Where("username = ?", a.Username).Count(&taken).Error; err != nil {
		return err
	}
	if taken > 0 {
		return common.NewError("this username belongs to the main admin")
	}
	hashed, err := crypto.HashPasswordAsBcrypt(plainPassword)
	if err != nil {
		return err
	}
	a.Id = 0
	a.Password = hashed
	a.Enable = true
	return database.GetDB().Create(a).Error
}

// UpdateLimits changes quotas and status. Password is handled by SetPassword.
func (s *AgentService) UpdateLimits(id int, in model.Agent) error {
	return database.GetDB().Model(&model.Agent{}).Where("id = ?", id).
		Select("Enable", "TotalGB", "ExpiryTime", "MaxClients", "MaxClientGB", "MaxClientDays", "Comment").
		Updates(&in).Error
}

// SetPassword also bumps LoginEpoch so existing sessions stop working.
func (s *AgentService) SetPassword(id int, plainPassword string) error {
	if len(plainPassword) < 8 {
		return common.NewError("agent password must be at least 8 characters")
	}
	hashed, err := crypto.HashPasswordAsBcrypt(plainPassword)
	if err != nil {
		return err
	}
	a, err := s.Get(id)
	if err != nil {
		return err
	}
	return database.GetDB().Model(&model.Agent{}).Where("id = ?", id).
		Updates(map[string]any{"password": hashed, "login_epoch": a.LoginEpoch + 1}).Error
}

// Delete refuses while the agent still owns clients, so none is orphaned.
func (s *AgentService) Delete(id int) error {
	u, err := s.Usage(id, 0)
	if err != nil {
		return err
	}
	if u.Clients > 0 {
		return common.NewError("agent still has clients; delete them first")
	}
	return database.GetDB().Where("id = ?", id).Delete(&model.Agent{}).Error
}

// Usage counts the agent's clients and the traffic allotted to them.
// excludeClientId lets an update ignore the client being edited.
func (s *AgentService) Usage(agentId, excludeClientId int) (AgentUsage, error) {
	var u AgentUsage
	err := database.GetDB().Model(&model.ClientRecord{}).
		Where("agent_id = ? AND id <> ?", agentId, excludeClientId).
		Select("COUNT(*) AS clients, COALESCE(SUM(total_gb), 0) AS allocated_bytes").
		Scan(&u).Error
	return u, err
}

// ---------- login ----------

// CheckLogin verifies credentials and that the account is usable.
func (s *AgentService) CheckLogin(username, password string) (*model.Agent, error) {
	a := &model.Agent{}
	if err := database.GetDB().Where("username = ?", strings.TrimSpace(username)).First(a).Error; err != nil {
		return nil, common.NewError("invalid credentials")
	}
	if !crypto.CheckPasswordHash(a.Password, password) {
		return nil, common.NewError("invalid credentials")
	}
	if err := s.checkActive(a); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *AgentService) checkActive(a *model.Agent) error {
	if !a.Enable {
		return common.NewError("agent account is disabled")
	}
	if a.ExpiryTime > 0 && a.ExpiryTime < time.Now().UnixMilli() {
		return common.NewError("agent account has expired")
	}
	return nil
}

// ---------- agent side: guarded client operations ----------

// OwnsClient fails unless the client exists and belongs to this agent.
func (s *AgentService) OwnsClient(a *model.Agent, clientId int) error {
	var n int64
	err := database.GetDB().Model(&model.ClientRecord{}).
		Where("id = ? AND agent_id = ?", clientId, a.Id).Count(&n).Error
	if err != nil {
		return err
	}
	if n == 0 {
		return common.NewError("client not found")
	}
	return nil
}

// validateClient applies every agent limit to the requested client values.
func (s *AgentService) validateClient(a *model.Agent, c model.Client, excludeClientId int, creating bool) error {
	if err := s.checkActive(a); err != nil {
		return err
	}
	now := time.Now().UnixMilli()

	// Auto-renew would hand a client fresh traffic forever and bypass the pool.
	if c.Reset != 0 || c.ResetDay != 0 || c.ResetWeekday != 0 ||
		(c.TrafficReset != "" && c.TrafficReset != "never") {
		return common.NewError("agents cannot use auto-renew or traffic reset")
	}

	u, err := s.Usage(a.Id, excludeClientId)
	if err != nil {
		return err
	}
	if creating && a.MaxClients > 0 && u.Clients >= int64(a.MaxClients) {
		return common.NewError("client count limit reached")
	}

	// Traffic: an agent with any traffic cap may not create unlimited clients.
	capped := a.TotalGB > 0 || a.MaxClientGB > 0
	if capped && c.TotalGB <= 0 {
		return common.NewError("unlimited traffic is not allowed")
	}
	if a.MaxClientGB > 0 && c.TotalGB > a.MaxClientGB {
		return common.NewError("traffic exceeds the per-client limit")
	}
	if a.TotalGB > 0 && u.AllocatedBytes+c.TotalGB > a.TotalGB {
		return common.NewError("not enough traffic left in your pool")
	}

	// Time. ExpiryTime: >0 absolute ms, <0 duration (starts on first use), 0 never.
	timed := a.ExpiryTime > 0 || a.MaxClientDays > 0
	if timed && c.ExpiryTime == 0 {
		return common.NewError("clients without an expiry are not allowed")
	}
	var remainingMs int64
	switch {
	case c.ExpiryTime > 0:
		remainingMs = c.ExpiryTime - now
	case c.ExpiryTime < 0:
		remainingMs = -c.ExpiryTime
	}
	if a.MaxClientDays > 0 && remainingMs > int64(a.MaxClientDays)*agentDayMs {
		return common.NewError("duration exceeds the per-client limit")
	}
	if a.ExpiryTime > 0 && now+remainingMs > a.ExpiryTime {
		return common.NewError("client would outlive your account")
	}
	return nil
}

// CreateClient checks limits, creates the client and marks it as the agent's.
func (s *AgentService) CreateClient(a *model.Agent, cs *ClientService, inboundSvc *InboundService, payload *ClientCreatePayload) (bool, error) {
	if payload == nil {
		return false, common.NewError("empty payload")
	}
	agentQuotaMu.Lock()
	defer agentQuotaMu.Unlock()

	// Re-read so a disabled or edited agent is judged on current values.
	fresh, err := s.Get(a.Id)
	if err != nil {
		return false, err
	}
	if err := s.validateClient(fresh, payload.Client, 0, true); err != nil {
		return false, err
	}
	needRestart, err := cs.Create(inboundSvc, payload)
	if err != nil {
		return needRestart, err
	}
	res := database.GetDB().Model(&model.ClientRecord{}).
		Where("LOWER(email) = LOWER(?) AND agent_id = 0", payload.Client.Email).
		Update("agent_id", fresh.Id)
	if res.Error != nil || res.RowsAffected == 0 {
		// Do not leave an unowned client that the agent could never manage.
		logger.Warning("agent create: could not assign client, removing it:", payload.Client.Email, res.Error)
		_, _ = cs.DeleteByEmail(inboundSvc, payload.Client.Email, false)
		return needRestart, common.NewError("could not assign the client to your account")
	}
	return needRestart, nil
}

// UpdateClient lets an agent change only its own clients, within its limits.
func (s *AgentService) UpdateClient(a *model.Agent, cs *ClientService, inboundSvc *InboundService, id int, updated model.Client, limitHwid int, inboundFilter ...int) (bool, error) {
	agentQuotaMu.Lock()
	defer agentQuotaMu.Unlock()
	if err := s.OwnsClient(a, id); err != nil {
		return false, err
	}
	fresh, err := s.Get(a.Id)
	if err != nil {
		return false, err
	}
	if err := s.validateClient(fresh, updated, id, false); err != nil {
		return false, err
	}
	return cs.Update(inboundSvc, id, updated, limitHwid, inboundFilter...)
}

// DeleteClient removes an agent's own client. Its traffic allotment returns to
// the pool automatically, since usage is counted from the remaining clients.
func (s *AgentService) DeleteClient(a *model.Agent, cs *ClientService, inboundSvc *InboundService, id int) (bool, error) {
	agentQuotaMu.Lock()
	defer agentQuotaMu.Unlock()
	if err := s.OwnsClient(a, id); err != nil {
		return false, err
	}
	return cs.Delete(inboundSvc, id, false)
}
