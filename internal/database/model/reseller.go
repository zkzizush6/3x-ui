package model

// Reseller is a sub-admin who sells and manages only the clients they created.
type Reseller struct {
	Id           int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Username     string `json:"username" gorm:"uniqueIndex;not null"`
	Password     string `json:"-"`
	Enable       bool   `json:"enable"`
	TrafficLimit int64  `json:"trafficLimit"` // Total bytes the reseller may allocate to users; 0 = unlimited
	MaxUsers     int    `json:"maxUsers"`     // Max number of users; 0 = unlimited
	ExpiryTime   int64  `json:"expiryTime"`   // Unix ms when the reseller account expires; 0 = never
	InboundIds   string `json:"-" gorm:"column:inbound_ids"`
	Note         string `json:"note"`
	CreatedAt    int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
}

func (Reseller) TableName() string { return "resellers" }

// ResellerClient records which reseller owns a client (by client email).
type ResellerClient struct {
	Id         int    `json:"id" gorm:"primaryKey;autoIncrement"`
	ResellerId int    `json:"resellerId" gorm:"index:idx_reseller_clients_reseller"`
	Email      string `json:"email" gorm:"uniqueIndex;not null"`
	CreatedAt  int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
}

func (ResellerClient) TableName() string { return "reseller_clients" }
