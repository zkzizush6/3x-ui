package model

// Agent is a reseller account. An agent can only see and manage the clients
// whose ClientRecord.AgentId equals the agent's Id, and is limited by the quota
// fields below. A zero value on a limit means "unlimited".
type Agent struct {
	Id         int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Username   string `json:"username" gorm:"uniqueIndex;not null"`
	Password   string `json:"-"`                                    // hashed the same way as User.Password
	LoginEpoch int64  `json:"-" gorm:"default:0"`                   // bump to invalidate sessions
	Enable     bool   `json:"enable" gorm:"default:true"`
	TotalGB    int64  `json:"totalGB"`                              // total traffic pool in bytes
	UsedBytes  int64  `json:"usedBytes" gorm:"default:0"`           // traffic already allocated to clients
	ExpiryTime int64  `json:"expiryTime"`                           // unix ms, 0 = never
	MaxClients int    `json:"maxClients"`                           // 0 = unlimited
	MaxClientGB int64 `json:"maxClientGB" gorm:"default:0"`         // per-client cap in bytes, 0 = unlimited
	MaxClientDays int `json:"maxClientDays" gorm:"default:0"`       // per-client duration cap, 0 = unlimited
	Comment    string `json:"comment"`
	CreatedAt  int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt  int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

func (Agent) TableName() string { return "agents" }
