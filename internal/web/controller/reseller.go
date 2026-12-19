package controller

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	stdhtml "html"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
	"github.com/mhsanaei/3x-ui/v3/internal/web/entity"
	"github.com/mhsanaei/3x-ui/v3/internal/web/middleware"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"

	"github.com/gin-gonic/gin"
)

//go:embed reseller_pages/*.html
var resellerPagesFS embed.FS

const (
	resellerCookieName = "xui_reseller"
	resellerSessionTTL = 12 * time.Hour
	resellerGB         = int64(1) << 30
	resellerDayMs      = int64(24 * 60 * 60 * 1000)
	resellerMaxFails   = 5
	resellerBlockFor   = 5 * time.Minute
	resellerCtxKey     = "reseller_account"
)

var resellerNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)

// resellerWriteMu serializes quota checks with the writes they guard.
var resellerWriteMu sync.Mutex

type resellerSessionEntry struct {
	id      int
	expires time.Time
}

type resellerSessionStore struct {
	mu    sync.Mutex
	items map[string]resellerSessionEntry
}

var resellerSessions = &resellerSessionStore{items: map[string]resellerSessionEntry{}}

func (s *resellerSessionStore) create(id int) string {
	token := random.Seq(48)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.items {
		if v.expires.Before(now) {
			delete(s.items, k)
		}
	}
	s.items[token] = resellerSessionEntry{id: id, expires: now.Add(resellerSessionTTL)}
	return token
}

func (s *resellerSessionStore) lookup(token string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.items[token]
	if !ok {
		return 0, false
	}
	if entry.expires.Before(time.Now()) {
		delete(s.items, token)
		return 0, false
	}
	return entry.id, true
}

func (s *resellerSessionStore) drop(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, token)
}

func (s *resellerSessionStore) dropReseller(id int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.items {
		if v.id == id {
			delete(s.items, k)
		}
	}
}

type resellerFailEntry struct {
	count int
	until time.Time
	last  time.Time
}

type resellerLoginLimiter struct {
	mu    sync.Mutex
	fails map[string]*resellerFailEntry
}

var resellerLimiter = &resellerLoginLimiter{fails: map[string]*resellerFailEntry{}}

func (l *resellerLoginLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.fails[key]
	return !ok || !e.until.After(time.Now())
}

func (l *resellerLoginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.fails) > 2000 {
		for k, v := range l.fails {
			if now.Sub(v.last) > time.Hour {
				delete(l.fails, k)
			}
		}
	}
	e, ok := l.fails[key]
	if !ok {
		e = &resellerFailEntry{}
		l.fails[key] = e
	}
	e.count++
	e.last = now
	if e.count >= resellerMaxFails {
		e.count = 0
		e.until = now.Add(resellerBlockFor)
	}
}

func (l *resellerLoginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}

// ResellerController serves the reseller panel and its admin-side management.
type ResellerController struct {
	BaseController

	clientService  service.ClientService
	inboundService service.InboundService
	xrayService    service.XrayService
	settingService service.SettingService
}

// NewResellerController registers the reseller routes on the panel's root group.
func NewResellerController(g *gin.RouterGroup) *ResellerController {
	a := &ResellerController{}
	a.initRouter(g)
	return a
}

func (a *ResellerController) initRouter(g *gin.RouterGroup) {
	r := g.Group("/reseller")
	r.GET("", a.resellerPage)
	r.GET("/", a.resellerPage)

	api := r.Group("/api")
	api.Use(a.requireAjaxHeader)
	api.POST("/login", a.login)

	auth := api.Group("")
	auth.Use(a.requireReseller)
	auth.POST("/logout", a.logout)
	auth.GET("/me", a.me)
	auth.GET("/users", a.users)
	auth.POST("/users", a.createUser)
	auth.POST("/users/:name/update", a.updateUser)
	auth.POST("/users/:name/delete", a.deleteUser)
	auth.POST("/users/:name/reset", a.resetUser)
	auth.POST("/users/:name/revoke", a.revokeUser)
	auth.GET("/users/:name/links", a.userLinks)

	adm := g.Group("/panel/resellers")
	adm.Use(a.checkLogin)
	adm.Use(middleware.CSRFMiddleware(getRemoteIp))
	adm.GET("", a.adminPage)
	adm.GET("/", a.adminPage)
	adm.GET("/api/list", a.adminList)
	adm.GET("/api/inbounds", a.adminInbounds)
	adm.GET("/api/users/:id", a.adminUsers)
	adm.POST("/api/add", a.adminAdd)
	adm.POST("/api/update/:id", a.adminUpdate)
	adm.POST("/api/del/:id", a.adminDelete)
}

// ---------- shared helpers ----------

func resellerOK(c *gin.Context, obj any) {
	c.JSON(http.StatusOK, entity.Msg{Success: true, Obj: obj})
}

func resellerErr(c *gin.Context, msg string) {
	c.JSON(http.StatusOK, entity.Msg{Success: false, Msg: msg})
}

func resellerUnauthorized(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusUnauthorized, entity.Msg{Success: false, Msg: "unauthorized"})
}

func resellerFromCtx(c *gin.Context) *model.Reseller {
	v, _ := c.Get(resellerCtxKey)
	r, _ := v.(*model.Reseller)
	return r
}

func resellerExpired(r *model.Reseller) bool {
	return r.ExpiryTime > 0 && r.ExpiryTime <= time.Now().UnixMilli()
}

func resellerAllowedIds(r *model.Reseller) []int {
	out := []int{}
	for _, part := range strings.Split(r.InboundIds, ",") {
		if id, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

func resellerJoinIds(ids []int) string {
	seen := make(map[int]bool, len(ids))
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			parts = append(parts, strconv.Itoa(id))
		}
	}
	return strings.Join(parts, ",")
}

func resellerPickInbounds(allowed, requested []int) []int {
	if len(requested) == 0 {
		return allowed
	}
	allowedSet := make(map[int]bool, len(allowed))
	for _, id := range allowed {
		allowedSet[id] = true
	}
	out := []int{}
	seen := map[int]bool{}
	for _, id := range requested {
		if allowedSet[id] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func resellerBytes(gb float64) (int64, error) {
	if math.IsNaN(gb) || math.IsInf(gb, 0) || gb < 0 || gb > 1e6 {
		return 0, errors.New("مقدار حجم نامعتبر است")
	}
	return int64(math.Round(gb * float64(resellerGB))), nil
}

func resellerExpiry(mode string, days int, date int64, now int64) (int64, error) {
	switch mode {
	case "", "none":
		return 0, nil
	case "days":
		if days <= 0 || days > 36500 {
			return 0, errors.New("تعداد روز نامعتبر است")
		}
		return now + int64(days)*resellerDayMs, nil
	case "onhold":
		if days <= 0 || days > 36500 {
			return 0, errors.New("تعداد روز نامعتبر است")
		}
		return -int64(days) * resellerDayMs, nil
	case "date":
		if date <= now {
			return 0, errors.New("تاریخ انقضا باید در آینده باشد")
		}
		return date, nil
	}
	return 0, errors.New("نوع انقضا نامعتبر است")
}

func resellerGBText(b int64) string {
	return strconv.FormatFloat(float64(b)/float64(resellerGB), 'f', 2, 64)
}

// ---------- views ----------

type resellerUserView struct {
	Username   string `json:"username"`
	SubID      string `json:"subId"`
	Enable     bool   `json:"enable"`
	Status     string `json:"status"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	Used       int64  `json:"used"`
	Total      int64  `json:"total"`
	ExpiryTime int64  `json:"expiryTime"`
	LimitIP    int    `json:"limitIp"`
	Comment    string `json:"comment"`
	CreatedAt  int64  `json:"createdAt"`
	LastOnline int64  `json:"lastOnline"`
	InboundIds []int  `json:"inboundIds"`
}

type resellerStats struct {
	Users     int   `json:"users"`
	Active    int   `json:"active"`
	Disabled  int   `json:"disabled"`
	Expired   int   `json:"expired"`
	Limited   int   `json:"limited"`
	OnHold    int   `json:"onHold"`
	Allocated int64 `json:"allocated"`
	Used      int64 `json:"used"`
}

func resellerBuildView(rec *service.ClientWithAttachments, now int64) resellerUserView {
	v := resellerUserView{
		Username:   rec.Email,
		SubID:      rec.SubID,
		Enable:     rec.Enable,
		Total:      rec.TotalGB,
		ExpiryTime: rec.ExpiryTime,
		LimitIP:    rec.LimitIP,
		Comment:    rec.Comment,
		CreatedAt:  rec.CreatedAt,
		InboundIds: rec.InboundIds,
	}
	if v.InboundIds == nil {
		v.InboundIds = []int{}
	}
	if t := rec.Traffic; t != nil {
		v.Up = t.Up
		v.Down = t.Down
		v.LastOnline = t.LastOnline
	}
	v.Used = v.Up + v.Down
	switch {
	case v.ExpiryTime > 0 && v.ExpiryTime <= now:
		v.Status = "expired"
	case v.Total > 0 && v.Used >= v.Total:
		v.Status = "limited"
	case !v.Enable:
		v.Status = "disabled"
	case v.ExpiryTime < 0:
		v.Status = "on_hold"
	default:
		v.Status = "active"
	}
	return v
}

func resellerAccumulate(st *resellerStats, v resellerUserView) {
	st.Users++
	st.Allocated += v.Total
	st.Used += v.Used
	switch v.Status {
	case "active":
		st.Active++
	case "disabled":
		st.Disabled++
	case "expired":
		st.Expired++
	case "limited":
		st.Limited++
	case "on_hold":
		st.OnHold++
	}
}

func resellerComputeStats(users []resellerUserView) resellerStats {
	st := resellerStats{}
	for _, u := range users {
		resellerAccumulate(&st, u)
	}
	return st
}

func (a *ResellerController) resellerUsers(id int) ([]resellerUserView, error) {
	var links []model.ResellerClient
	if err := database.GetDB().Where("reseller_id = ?", id).Find(&links).Error; err != nil {
		return nil, err
	}
	out := []resellerUserView{}
	if len(links) == 0 {
		return out, nil
	}
	owned := make(map[string]bool, len(links))
	for _, l := range links {
		owned[strings.ToLower(l.Email)] = true
	}
	rows, err := a.clientService.List()
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	for i := range rows {
		if !owned[strings.ToLower(rows[i].Email)] {
			continue
		}
		out = append(out, resellerBuildView(&rows[i], now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

func (a *ResellerController) resellerInboundOptions(ids []int) []gin.H {
	out := []gin.H{}
	if len(ids) == 0 {
		return out
	}
	byId, err := a.inboundService.GetInboundsByIDs(ids)
	if err != nil {
		return out
	}
	for _, id := range ids {
		ib, ok := byId[id]
		if !ok {
			continue
		}
		out = append(out, gin.H{
			"id":       ib.Id,
			"remark":   ib.Remark,
			"protocol": string(ib.Protocol),
			"port":     ib.Port,
			"enable":   ib.Enable,
		})
	}
	return out
}

func (a *ResellerController) resellerSubURL(c *gin.Context, subId string) string {
	links, err := a.settingService.GetPanelSubscriptionLinks(resolveHost(c))
	if err != nil || !links.Enable || links.URI == "" {
		return ""
	}
	base := links.URI
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return base + subId
}

func (a *ResellerController) ownedLink(resellerId int, name string) (*model.ResellerClient, error) {
	var link model.ResellerClient
	err := database.GetDB().
		Where("reseller_id = ? AND LOWER(email) = LOWER(?)", resellerId, strings.TrimSpace(name)).
		First(&link).Error
	if err != nil {
		return nil, err
	}
	return &link, nil
}

func (a *ResellerController) afterClientWrite(needRestart bool, err error) {
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	if needRestart || err == nil {
		notifyClientsChanged()
	}
}

func (a *ResellerController) quotaCheck(r *model.Reseller, users []resellerUserView, exclude string, newTotal int64) error {
	if r.TrafficLimit <= 0 {
		return nil
	}
	if newTotal <= 0 {
		return errors.New("برای شما سقف حجم تعریف شده است؛ حجم نامحدود برای کاربر مجاز نیست")
	}
	var allocated int64
	for _, u := range users {
		if exclude != "" && strings.EqualFold(u.Username, exclude) {
			continue
		}
		allocated += u.Total
	}
	if allocated+newTotal > r.TrafficLimit {
		remaining := r.TrafficLimit - allocated
		if remaining < 0 {
			remaining = 0
		}
		return fmt.Errorf("حجم کافی ندارید؛ باقی‌مانده سهمیه شما %s گیگابایت است", resellerGBText(remaining))
	}
	return nil
}

// ---------- pages ----------

func serveResellerPage(c *gin.Context, name string, csrfToken string) {
	body, err := resellerPagesFS.ReadFile("reseller_pages/" + name)
	if err != nil {
		c.String(http.StatusInternalServerError, "missing embedded page: %s", name)
		return
	}
	basePath := c.GetString("base_path")
	if basePath == "" {
		basePath = "/"
	}
	replacer := strings.NewReplacer(
		"__NONCE__", stdhtml.EscapeString(c.GetString("csp_nonce")),
		"__BASE__", stdhtml.EscapeString(basePath),
		"__CSRF_HEADER__", stdhtml.EscapeString(session.CSRFHeaderName),
		"__CSRF_TOKEN__", stdhtml.EscapeString(csrfToken),
	)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(replacer.Replace(string(body))))
}

func (a *ResellerController) resellerPage(c *gin.Context) {
	serveResellerPage(c, "reseller.html", "")
}

func (a *ResellerController) adminPage(c *gin.Context) {
	token, err := session.EnsureCSRFToken(c)
	if err != nil {
		logger.Warning("reseller admin page: csrf token:", err)
		token = ""
	}
	serveResellerPage(c, "reseller_admin.html", token)
}

// ---------- reseller auth ----------

func (a *ResellerController) requireAjaxHeader(c *gin.Context) {
	if c.Request.Method != http.MethodGet && c.GetHeader("X-Requested-With") != "XMLHttpRequest" {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Next()
}

func (a *ResellerController) requireReseller(c *gin.Context) {
	token, err := c.Cookie(resellerCookieName)
	if err != nil || token == "" {
		resellerUnauthorized(c)
		return
	}
	id, ok := resellerSessions.lookup(token)
	if !ok {
		resellerUnauthorized(c)
		return
	}
	var r model.Reseller
	if err := database.GetDB().First(&r, id).Error; err != nil {
		resellerSessions.drop(token)
		resellerUnauthorized(c)
		return
	}
	if !r.Enable || resellerExpired(&r) {
		resellerSessions.drop(token)
		resellerUnauthorized(c)
		return
	}
	c.Set(resellerCtxKey, &r)
	c.Next()
}

func resellerCookiePath(c *gin.Context) string {
	basePath := c.GetString("base_path")
	if basePath == "" {
		basePath = "/"
	}
	return strings.TrimRight(basePath, "/") + "/reseller"
}

func (a *ResellerController) login(c *gin.Context) {
	var form struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&form); err != nil {
		resellerErr(c, "اطلاعات ورود نامعتبر است")
		return
	}
	form.Username = strings.TrimSpace(form.Username)
	if form.Username == "" || form.Password == "" || len(form.Username) > 64 || len(form.Password) > 256 {
		resellerErr(c, "نام کاربری و رمز عبور را وارد کنید")
		return
	}
	key := getRemoteIp(c) + "|" + strings.ToLower(form.Username)
	if !resellerLimiter.allow(key) {
		resellerErr(c, "تعداد تلاش‌های ناموفق زیاد بوده؛ چند دقیقه بعد دوباره امتحان کنید")
		return
	}
	var r model.Reseller
	err := database.GetDB().Where("username = ?", form.Username).First(&r).Error
	if err != nil || !crypto.CheckPasswordHash(r.Password, form.Password) {
		resellerLimiter.fail(key)
		logger.Warningf("failed reseller login: username=%q IP=%q", form.Username, getRemoteIp(c))
		resellerErr(c, "نام کاربری یا رمز عبور اشتباه است")
		return
	}
	if !r.Enable {
		resellerErr(c, "حساب نمایندگی شما غیرفعال است")
		return
	}
	if resellerExpired(&r) {
		resellerErr(c, "حساب نمایندگی شما منقضی شده است")
		return
	}
	resellerLimiter.reset(key)
	token := resellerSessions.create(r.Id)
	secure := c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     resellerCookieName,
		Value:    token,
		Path:     resellerCookiePath(c),
		MaxAge:   int(resellerSessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
	resellerOK(c, nil)
}

func (a *ResellerController) logout(c *gin.Context) {
	if token, err := c.Cookie(resellerCookieName); err == nil {
		resellerSessions.drop(token)
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     resellerCookieName,
		Value:    "",
		Path:     resellerCookiePath(c),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	resellerOK(c, nil)
}

// ---------- reseller API ----------

func (a *ResellerController) me(c *gin.Context) {
	r := resellerFromCtx(c)
	users, err := a.resellerUsers(r.Id)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	resellerOK(c, gin.H{
		"username":     r.Username,
		"trafficLimit": r.TrafficLimit,
		"maxUsers":     r.MaxUsers,
		"expiryTime":   r.ExpiryTime,
		"note":         r.Note,
		"inbounds":     a.resellerInboundOptions(resellerAllowedIds(r)),
		"stats":        resellerComputeStats(users),
	})
}

func (a *ResellerController) users(c *gin.Context) {
	r := resellerFromCtx(c)
	users, err := a.resellerUsers(r.Id)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	resellerOK(c, users)
}

type resellerUserInput struct {
	Username   string   `json:"username"`
	TotalGB    *float64 `json:"totalGB"`
	ExpiryMode string   `json:"expiryMode"`
	ExpiryDays int      `json:"expiryDays"`
	ExpiryDate int64    `json:"expiryDate"`
	LimitIP    *int     `json:"limitIp"`
	Comment    *string  `json:"comment"`
	Enable     *bool    `json:"enable"`
	InboundIds []int    `json:"inboundIds"`
}

func (a *ResellerController) createUser(c *gin.Context) {
	r := resellerFromCtx(c)
	var in resellerUserInput
	if err := c.ShouldBindJSON(&in); err != nil {
		resellerErr(c, "درخواست نامعتبر است")
		return
	}
	name := strings.TrimSpace(in.Username)
	if !resellerNameRe.MatchString(name) {
		resellerErr(c, "نام کاربری باید ۳ تا ۳۲ کاراکتر و فقط شامل حروف انگلیسی، عدد، نقطه، خط تیره یا زیرخط باشد")
		return
	}
	allowed := resellerAllowedIds(r)
	if len(allowed) == 0 {
		resellerErr(c, "هیچ اینباندی برای حساب شما تعریف نشده است؛ با مدیر تماس بگیرید")
		return
	}
	inbounds := resellerPickInbounds(allowed, in.InboundIds)
	if len(inbounds) == 0 {
		resellerErr(c, "اینباند انتخاب‌شده مجاز نیست")
		return
	}
	var total int64
	if in.TotalGB != nil {
		var err error
		total, err = resellerBytes(*in.TotalGB)
		if err != nil {
			resellerErr(c, err.Error())
			return
		}
	}
	now := time.Now().UnixMilli()
	expiry, err := resellerExpiry(in.ExpiryMode, in.ExpiryDays, in.ExpiryDate, now)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}

	resellerWriteMu.Lock()
	defer resellerWriteMu.Unlock()

	users, err := a.resellerUsers(r.Id)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	if r.MaxUsers > 0 && len(users) >= r.MaxUsers {
		resellerErr(c, "به سقف تعداد کاربران مجاز خود رسیده‌اید")
		return
	}
	if err := a.quotaCheck(r, users, "", total); err != nil {
		resellerErr(c, err.Error())
		return
	}
	var taken int64
	if err := database.GetDB().Model(&model.ClientRecord{}).
		Where("LOWER(email) = LOWER(?)", name).Count(&taken).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	if taken > 0 {
		resellerErr(c, "این نام کاربری قبلاً استفاده شده است")
		return
	}

	client := model.Client{
		Email:      name,
		SubID:      random.NumLower(16),
		Security:   "auto",
		Enable:     true,
		TotalGB:    total,
		ExpiryTime: expiry,
	}
	if in.LimitIP != nil && *in.LimitIP > 0 {
		client.LimitIP = *in.LimitIP
	}
	if in.Comment != nil {
		client.Comment = strings.TrimSpace(*in.Comment)
	}
	if in.Enable != nil {
		client.Enable = *in.Enable
	}
	payload := service.ClientCreatePayload{Client: client, InboundIds: inbounds}
	clientSvc := a.clientService.TrackNodeApplies()
	clientSvc.WriteOrigin = service.ClientWriteOriginLocalOperator
	needRestart, createErr := clientSvc.CreateWithContext(c.Request.Context(), &a.inboundService, &payload)
	a.afterClientWrite(needRestart, createErr)

	var exists int64
	if err := database.GetDB().Model(&model.ClientRecord{}).
		Where("LOWER(email) = LOWER(?)", name).Count(&exists).Error; err == nil && exists > 0 {
		link := model.ResellerClient{ResellerId: r.Id, Email: name}
		if err := database.GetDB().Create(&link).Error; err != nil {
			logger.Warning("reseller: failed to record ownership of", name, err)
		}
	}
	if createErr != nil {
		resellerErr(c, createErr.Error())
		return
	}
	resellerOK(c, gin.H{
		"username": name,
		"subId":    client.SubID,
		"subUrl":   a.resellerSubURL(c, client.SubID),
	})
}

func (a *ResellerController) updateUser(c *gin.Context) {
	r := resellerFromCtx(c)
	link, err := a.ownedLink(r.Id, c.Param("name"))
	if err != nil {
		resellerErr(c, "کاربر پیدا نشد")
		return
	}
	var in resellerUserInput
	if err := c.ShouldBindJSON(&in); err != nil {
		resellerErr(c, "درخواست نامعتبر است")
		return
	}
	body := map[string]any{}
	now := time.Now().UnixMilli()

	resellerWriteMu.Lock()
	defer resellerWriteMu.Unlock()

	if in.TotalGB != nil {
		total, err := resellerBytes(*in.TotalGB)
		if err != nil {
			resellerErr(c, err.Error())
			return
		}
		users, err := a.resellerUsers(r.Id)
		if err != nil {
			resellerErr(c, err.Error())
			return
		}
		if err := a.quotaCheck(r, users, link.Email, total); err != nil {
			resellerErr(c, err.Error())
			return
		}
		body["totalGB"] = total
	}
	if in.ExpiryMode != "" {
		expiry, err := resellerExpiry(in.ExpiryMode, in.ExpiryDays, in.ExpiryDate, now)
		if err != nil {
			resellerErr(c, err.Error())
			return
		}
		body["expiryTime"] = expiry
	}
	if in.LimitIP != nil {
		if *in.LimitIP < 0 || *in.LimitIP > 1000 {
			resellerErr(c, "محدودیت IP نامعتبر است")
			return
		}
		body["limitIp"] = *in.LimitIP
	}
	if in.Comment != nil {
		body["comment"] = strings.TrimSpace(*in.Comment)
	}
	if in.Enable != nil {
		body["enable"] = *in.Enable
	}
	if len(body) == 0 {
		resellerErr(c, "تغییری ارسال نشده است")
		return
	}
	raw, err := json.Marshal(body)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	clientSvc := a.clientService.TrackNodeApplies()
	clientSvc.WriteOrigin = service.ClientWriteOriginLocalOperator
	needRestart, updErr := clientSvc.UpdateByEmailJSON(&a.inboundService, link.Email, raw)
	a.afterClientWrite(needRestart, updErr)
	if updErr != nil {
		resellerErr(c, updErr.Error())
		return
	}
	resellerOK(c, nil)
}

func (a *ResellerController) deleteUser(c *gin.Context) {
	r := resellerFromCtx(c)
	link, err := a.ownedLink(r.Id, c.Param("name"))
	if err != nil {
		resellerErr(c, "کاربر پیدا نشد")
		return
	}
	resellerWriteMu.Lock()
	defer resellerWriteMu.Unlock()

	clientSvc := a.clientService.TrackNodeApplies()
	needRestart, delErr := clientSvc.DeleteByEmailContext(context.Background(), &a.inboundService, link.Email, false)
	a.afterClientWrite(needRestart, delErr)
	if delErr != nil && !service.IsClientAlreadyAbsent(delErr) {
		resellerErr(c, delErr.Error())
		return
	}
	if err := database.GetDB().Delete(&model.ResellerClient{}, link.Id).Error; err != nil {
		logger.Warning("reseller: failed to drop ownership row for", link.Email, err)
	}
	resellerOK(c, nil)
}

func (a *ResellerController) resetUser(c *gin.Context) {
	r := resellerFromCtx(c)
	link, err := a.ownedLink(r.Id, c.Param("name"))
	if err != nil {
		resellerErr(c, "کاربر پیدا نشد")
		return
	}
	needRestart, resetErr := a.clientService.ResetTrafficByEmail(&a.inboundService, link.Email)
	a.afterClientWrite(needRestart, resetErr)
	if resetErr != nil {
		resellerErr(c, resetErr.Error())
		return
	}
	resellerOK(c, nil)
}

func (a *ResellerController) revokeUser(c *gin.Context) {
	r := resellerFromCtx(c)
	link, err := a.ownedLink(r.Id, c.Param("name"))
	if err != nil {
		resellerErr(c, "کاربر پیدا نشد")
		return
	}
	newSub := random.NumLower(16)
	raw, err := json.Marshal(map[string]any{"subId": newSub})
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	clientSvc := a.clientService.TrackNodeApplies()
	clientSvc.WriteOrigin = service.ClientWriteOriginLocalOperator
	needRestart, updErr := clientSvc.UpdateByEmailJSON(&a.inboundService, link.Email, raw)
	a.afterClientWrite(needRestart, updErr)
	if updErr != nil {
		resellerErr(c, updErr.Error())
		return
	}
	resellerOK(c, gin.H{"subId": newSub, "subUrl": a.resellerSubURL(c, newSub)})
}

func (a *ResellerController) userLinks(c *gin.Context) {
	r := resellerFromCtx(c)
	link, err := a.ownedLink(r.Id, c.Param("name"))
	if err != nil {
		resellerErr(c, "کاربر پیدا نشد")
		return
	}
	rec, err := a.clientService.GetRecordByEmail(nil, link.Email)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	links, err := a.inboundService.GetAllClientLinks(resolveHost(c), link.Email)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	resellerOK(c, gin.H{
		"subId":  rec.SubID,
		"subUrl": a.resellerSubURL(c, rec.SubID),
		"links":  links,
	})
}

// ---------- admin API ----------

type resellerAdminInput struct {
	Username       string   `json:"username"`
	Password       string   `json:"password"`
	Enable         *bool    `json:"enable"`
	TrafficLimitGB *float64 `json:"trafficLimitGB"`
	MaxUsers       *int     `json:"maxUsers"`
	ExpiryTime     *int64   `json:"expiryTime"`
	InboundIds     *[]int   `json:"inboundIds"`
	Note           *string  `json:"note"`
	DisableUsers   bool     `json:"disableUsers"`
	DeleteUsers    bool     `json:"deleteUsers"`
}

func resellerAdminRow(r *model.Reseller, st resellerStats) gin.H {
	return gin.H{
		"id":           r.Id,
		"username":     r.Username,
		"enable":       r.Enable,
		"trafficLimit": r.TrafficLimit,
		"maxUsers":     r.MaxUsers,
		"expiryTime":   r.ExpiryTime,
		"inboundIds":   resellerAllowedIds(r),
		"note":         r.Note,
		"createdAt":    r.CreatedAt,
		"stats":        st,
	}
}

func (a *ResellerController) adminList(c *gin.Context) {
	db := database.GetDB()
	var rs []model.Reseller
	if err := db.Order("id ASC").Find(&rs).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	var links []model.ResellerClient
	if err := db.Find(&links).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	rows, err := a.clientService.List()
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	byEmail := make(map[string]*service.ClientWithAttachments, len(rows))
	for i := range rows {
		byEmail[strings.ToLower(rows[i].Email)] = &rows[i]
	}
	now := time.Now().UnixMilli()
	stats := map[int]*resellerStats{}
	for _, l := range links {
		rec := byEmail[strings.ToLower(l.Email)]
		if rec == nil {
			continue
		}
		st := stats[l.ResellerId]
		if st == nil {
			st = &resellerStats{}
			stats[l.ResellerId] = st
		}
		resellerAccumulate(st, resellerBuildView(rec, now))
	}
	out := make([]gin.H, 0, len(rs))
	for i := range rs {
		st := resellerStats{}
		if s := stats[rs[i].Id]; s != nil {
			st = *s
		}
		out = append(out, resellerAdminRow(&rs[i], st))
	}
	resellerOK(c, out)
}

func (a *ResellerController) adminInbounds(c *gin.Context) {
	inbounds, err := a.inboundService.GetAllInbounds()
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	out := make([]gin.H, 0, len(inbounds))
	for _, ib := range inbounds {
		out = append(out, gin.H{
			"id":       ib.Id,
			"remark":   ib.Remark,
			"protocol": string(ib.Protocol),
			"port":     ib.Port,
			"enable":   ib.Enable,
		})
	}
	resellerOK(c, out)
}

func (a *ResellerController) adminUsers(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		resellerErr(c, "شناسه نامعتبر است")
		return
	}
	users, err := a.resellerUsers(id)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	resellerOK(c, users)
}

func (a *ResellerController) adminAdd(c *gin.Context) {
	var in resellerAdminInput
	if err := c.ShouldBindJSON(&in); err != nil {
		resellerErr(c, "درخواست نامعتبر است")
		return
	}
	name := strings.TrimSpace(in.Username)
	if !resellerNameRe.MatchString(name) {
		resellerErr(c, "نام کاربری باید ۳ تا ۳۲ کاراکتر انگلیسی (حرف، عدد، نقطه، خط تیره، زیرخط) باشد")
		return
	}
	if len(in.Password) < 6 || len(in.Password) > 72 {
		resellerErr(c, "رمز عبور باید بین ۶ تا ۷۲ کاراکتر باشد")
		return
	}
	var taken int64
	if err := database.GetDB().Model(&model.Reseller{}).
		Where("LOWER(username) = LOWER(?)", name).Count(&taken).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	if taken > 0 {
		resellerErr(c, "این نام کاربری قبلاً برای نماینده دیگری ثبت شده است")
		return
	}
	hash, err := crypto.HashPasswordAsBcrypt(in.Password)
	if err != nil {
		resellerErr(c, err.Error())
		return
	}
	r := model.Reseller{Username: name, Password: hash, Enable: true}
	if in.Enable != nil {
		r.Enable = *in.Enable
	}
	if in.TrafficLimitGB != nil {
		if r.TrafficLimit, err = resellerBytes(*in.TrafficLimitGB); err != nil {
			resellerErr(c, err.Error())
			return
		}
	}
	if in.MaxUsers != nil {
		if *in.MaxUsers < 0 {
			resellerErr(c, "تعداد کاربر نامعتبر است")
			return
		}
		r.MaxUsers = *in.MaxUsers
	}
	if in.ExpiryTime != nil {
		if *in.ExpiryTime < 0 {
			resellerErr(c, "زمان انقضا نامعتبر است")
			return
		}
		r.ExpiryTime = *in.ExpiryTime
	}
	if in.InboundIds != nil {
		r.InboundIds = resellerJoinIds(*in.InboundIds)
	}
	if in.Note != nil {
		r.Note = strings.TrimSpace(*in.Note)
	}
	if err := database.GetDB().Create(&r).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	resellerOK(c, resellerAdminRow(&r, resellerStats{}))
}

func (a *ResellerController) adminUpdate(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		resellerErr(c, "شناسه نامعتبر است")
		return
	}
	var in resellerAdminInput
	if err := c.ShouldBindJSON(&in); err != nil {
		resellerErr(c, "درخواست نامعتبر است")
		return
	}
	db := database.GetDB()
	var r model.Reseller
	if err := db.First(&r, id).Error; err != nil {
		resellerErr(c, "نماینده پیدا نشد")
		return
	}
	dropSessions := false
	if in.Password != "" {
		if len(in.Password) < 6 || len(in.Password) > 72 {
			resellerErr(c, "رمز عبور باید بین ۶ تا ۷۲ کاراکتر باشد")
			return
		}
		hash, err := crypto.HashPasswordAsBcrypt(in.Password)
		if err != nil {
			resellerErr(c, err.Error())
			return
		}
		r.Password = hash
		dropSessions = true
	}
	if in.Enable != nil {
		if r.Enable && !*in.Enable {
			dropSessions = true
		}
		r.Enable = *in.Enable
	}
	if in.TrafficLimitGB != nil {
		limit, err := resellerBytes(*in.TrafficLimitGB)
		if err != nil {
			resellerErr(c, err.Error())
			return
		}
		r.TrafficLimit = limit
	}
	if in.MaxUsers != nil {
		if *in.MaxUsers < 0 {
			resellerErr(c, "تعداد کاربر نامعتبر است")
			return
		}
		r.MaxUsers = *in.MaxUsers
	}
	if in.ExpiryTime != nil {
		if *in.ExpiryTime < 0 {
			resellerErr(c, "زمان انقضا نامعتبر است")
			return
		}
		r.ExpiryTime = *in.ExpiryTime
	}
	if in.InboundIds != nil {
		r.InboundIds = resellerJoinIds(*in.InboundIds)
	}
	if in.Note != nil {
		r.Note = strings.TrimSpace(*in.Note)
	}
	if err := db.Save(&r).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	if dropSessions {
		resellerSessions.dropReseller(r.Id)
	}
	if in.Enable != nil && !*in.Enable && in.DisableUsers {
		if failed := a.setResellerUsersEnabled(c, r.Id, false); failed > 0 {
			resellerErr(c, fmt.Sprintf("نماینده غیرفعال شد اما %d کاربر غیرفعال نشدند", failed))
			return
		}
	}
	resellerOK(c, nil)
}

func (a *ResellerController) setResellerUsersEnabled(c *gin.Context, resellerId int, enable bool) int {
	var links []model.ResellerClient
	if err := database.GetDB().Where("reseller_id = ?", resellerId).Find(&links).Error; err != nil {
		return 1
	}
	raw, err := json.Marshal(map[string]any{"enable": enable})
	if err != nil {
		return len(links)
	}
	failed := 0
	for _, l := range links {
		clientSvc := a.clientService.TrackNodeApplies()
		clientSvc.WriteOrigin = service.ClientWriteOriginLocalOperator
		needRestart, updErr := clientSvc.UpdateByEmailJSON(&a.inboundService, l.Email, raw)
		a.afterClientWrite(needRestart, updErr)
		if updErr != nil {
			failed++
		}
	}
	return failed
}

func (a *ResellerController) adminDelete(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		resellerErr(c, "شناسه نامعتبر است")
		return
	}
	var in resellerAdminInput
	_ = c.ShouldBindJSON(&in)
	db := database.GetDB()
	var r model.Reseller
	if err := db.First(&r, id).Error; err != nil {
		resellerErr(c, "نماینده پیدا نشد")
		return
	}
	resellerWriteMu.Lock()
	defer resellerWriteMu.Unlock()

	if in.DeleteUsers {
		var links []model.ResellerClient
		if err := db.Where("reseller_id = ?", id).Find(&links).Error; err != nil {
			resellerErr(c, err.Error())
			return
		}
		failed := 0
		for _, l := range links {
			clientSvc := a.clientService.TrackNodeApplies()
			needRestart, delErr := clientSvc.DeleteByEmailContext(context.Background(), &a.inboundService, l.Email, false)
			a.afterClientWrite(needRestart, delErr)
			if delErr != nil && !service.IsClientAlreadyAbsent(delErr) {
				failed++
			}
		}
		if failed > 0 {
			resellerErr(c, fmt.Sprintf("%d کاربر حذف نشدند؛ نماینده حذف نشد", failed))
			return
		}
	}
	if err := db.Where("reseller_id = ?", id).Delete(&model.ResellerClient{}).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	if err := db.Delete(&model.Reseller{}, id).Error; err != nil {
		resellerErr(c, err.Error())
		return
	}
	resellerSessions.dropReseller(id)
	resellerOK(c, nil)
}
