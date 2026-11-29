package model

// Policy 是全局加密策略（MVP 单策略）。
type Policy struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Version         int      `json:"version"`
	UpdatedAt       string   `json:"updatedAt"`
	UpdatedBy       string   `json:"updatedBy"`
	Paths           []string `json:"paths"`
	EncryptNewFiles bool     `json:"encryptNewFiles"`
	AuditRead       bool     `json:"auditRead"`
	AuditWrite      bool     `json:"auditWrite"`
	AllowDecrypt    bool     `json:"allowDecrypt"`
	Note            string   `json:"note"`
}

// Admin 是管理台账号。
type Admin struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"passwordHash"`
	CreatedAt    string `json:"createdAt"`
}

// Agent 是接入的终端。
type Agent struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Version         string `json:"version"`
	Backend         string `json:"backend"`
	IP              string `json:"ip"`
	PublicKey       string `json:"publicKey"` // SM2 公钥，未压缩 hex
	KeyHash         string `json:"agentKeyHash"`
	Status          string `json:"status"`
	FirstSeen       string `json:"firstSeen"`
	LastSeen        string `json:"lastSeen"`
	FileCount       int    `json:"fileCount"`
	PolicyVersion   int    `json:"policyVersion"`
	ScanRequestedAt string `json:"scanRequestedAt"`
}

// FileRecord 是终端上报的受控文档。
type FileRecord struct {
	ID        string `json:"id"`
	AgentID   string `json:"agentId"`
	AgentName string `json:"agentName"`
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	State     string `json:"state"`  // ENCRYPTED / EFS / PLAINTEXT / UNKNOWN
	Digest    string `json:"digest"` // SM3 摘要
	UpdatedAt string `json:"updatedAt"`
}

// AuditEvent 是审计事件。
type AuditEvent struct {
	ID        string `json:"id"`
	TS        string `json:"ts"`
	AgentID   string `json:"agentId"`
	AgentName string `json:"agentName"`
	Action    string `json:"action"`
	Path      string `json:"path"`
	Process   string `json:"process"`
	User      string `json:"user"`
	Result    string `json:"result"` // success / denied / failed
	Detail    string `json:"detail"`
}

// EnrollToken 是终端接入令牌。
type EnrollToken struct {
	Token      string `json:"token"`
	Name       string `json:"name"`
	CreatedAt  string `json:"createdAt"`
	UsedCount  int    `json:"usedCount"`
	LastUsedBy string `json:"lastUsedBy"`
	LastUsedAt string `json:"lastUsedAt"`
}

// KeyRecord 记录文档内容密钥（以主密钥包裹）。
type KeyRecord struct {
	FileID     string `json:"fileId"`
	AgentID    string `json:"agentId"`
	AgentName  string `json:"agentName"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	WrappedKey string `json:"wrappedKey"`
	CreatedAt  string `json:"createdAt"`
}

// DB 是落盘数据结构。
type DB struct {
	Schema       int           `json:"schema"`
	CreatedAt    string        `json:"createdAt"`
	Admins       []Admin       `json:"admins"`
	EnrollTokens []EnrollToken `json:"enrollTokens"`
	Agents       []Agent       `json:"agents"`
	Policies     []Policy      `json:"policies"`
	Files        []FileRecord  `json:"files"`
	Audit        []AuditEvent  `json:"audit"`
	Keys         []KeyRecord   `json:"keys"`
}
