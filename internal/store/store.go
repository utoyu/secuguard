// Package store 提供单节点、JSON 落盘的轻量存储。
// MVP 规模可用；后续可替换为 PostgreSQL，接口保持不变。
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"secuguard/internal/cryptox"
	"secuguard/internal/model"
)

const maxAudit = 20000

// Store 持有内存数据与主密钥。
type Store struct {
	mu                sync.RWMutex
	dir               string
	DB                *model.DB
	MasterKey         []byte
	Secret            []byte
	BootstrapPassword bool
}

// Now 返回统一的时间格式（UTC RFC3339）。
func Now() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func defaultPolicy() model.Policy {
	return model.Policy{
		ID:              "pol-default",
		Name:            "默认策略",
		Version:         1,
		UpdatedAt:       Now(),
		UpdatedBy:       "system",
		Paths:           []string{},
		EncryptNewFiles: true,
		AuditRead:       true,
		AuditWrite:      true,
		AllowDecrypt:    true,
		Note:            "MVP 默认策略：保护目录内的文档自动加密；打开需向服务端申请授权并记入审计。",
	}
}

// Open 打开（或初始化）数据目录。
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	master, err := loadOrCreateKey(filepath.Join(dir, "master.key"))
	if err != nil {
		return nil, err
	}
	secret, err := loadOrCreateKey(filepath.Join(dir, "session.key"))
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, MasterKey: master, Secret: secret}

	raw, err := os.ReadFile(filepath.Join(dir, "db.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.DB); err != nil {
			s.DB = nil
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}

	if s.DB == nil {
		s.DB = &model.DB{Schema: 1, CreatedAt: Now()}
	}
	normalize(s.DB)
	if len(s.DB.Admins) == 0 {
		password := os.Getenv("ADMIN_PASSWORD")
		if password == "" {
			password = "admin123"
			s.BootstrapPassword = true
		}
		s.DB.Admins = append(s.DB.Admins, model.Admin{
			ID:           cryptox.RandomHex(16),
			Username:     "admin",
			PasswordHash: cryptox.HashPassword(password),
			CreatedAt:    Now(),
		})
	}
	if err := s.Save(); err != nil {
		return nil, err
	}
	return s, nil
}

func normalize(db *model.DB) {
	if db.Schema == 0 {
		db.Schema = 1
	}
	if db.CreatedAt == "" {
		db.CreatedAt = Now()
	}
	if db.Admins == nil {
		db.Admins = []model.Admin{}
	}
	if db.EnrollTokens == nil {
		db.EnrollTokens = []model.EnrollToken{}
	}
	if db.Agents == nil {
		db.Agents = []model.Agent{}
	}
	if db.Files == nil {
		db.Files = []model.FileRecord{}
	}
	if db.Audit == nil {
		db.Audit = []model.AuditEvent{}
	}
	if db.Keys == nil {
		db.Keys = []model.KeyRecord{}
	}
	if len(db.Policies) == 0 {
		db.Policies = []model.Policy{defaultPolicy()}
	}
	if db.Policies[0].Paths == nil {
		db.Policies[0].Paths = []string{}
	}
}

func loadOrCreateKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		key, decErr := hex.DecodeString(string(trimSpace(raw)))
		if decErr == nil && len(key) == 32 {
			return key, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func trimSpace(raw []byte) []byte {
	start, end := 0, len(raw)
	for start < end && (raw[start] == ' ' || raw[start] == '\n' || raw[start] == '\r' || raw[start] == '\t') {
		start++
	}
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\n' || raw[end-1] == '\r' || raw[end-1] == '\t') {
		end--
	}
	return raw[start:end]
}

// Save 持久化（原子写入）。
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.DB, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "db.json.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "db.json"))
}

// Read 以读锁访问数据。
func (s *Store) Read(fn func(*model.DB)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.DB)
}

// Write 以写锁访问数据并落盘。
func (s *Store) Write(fn func(*model.DB)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.DB)
	return s.saveLocked()
}

// AddAudit 追加一条审计并落盘。
func (s *Store) AddAudit(event model.AuditEvent) error {
	return s.Write(func(db *model.DB) {
		AppendAudit(db, event)
	})
}

// AppendAudit 在已持有写锁的上下文中追加审计。
func AppendAudit(db *model.DB, event model.AuditEvent) model.AuditEvent {
	if event.ID == "" {
		event.ID = cryptox.RandomHex(16)
	}
	if event.TS == "" {
		event.TS = Now()
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if event.AgentName == "" {
		event.AgentName = "管理台"
	}
	db.Audit = append([]model.AuditEvent{event}, db.Audit...)
	if len(db.Audit) > maxAudit {
		db.Audit = db.Audit[:maxAudit]
	}
	return event
}

// FindAgent 查找终端。
func FindAgent(db *model.DB, id string) *model.Agent {
	for i := range db.Agents {
		if db.Agents[i].ID == id {
			return &db.Agents[i]
		}
	}
	return nil
}

// FindAdmin 查找管理员。
func FindAdmin(db *model.DB, username string) *model.Admin {
	for i := range db.Admins {
		if db.Admins[i].Username == username {
			return &db.Admins[i]
		}
	}
	return nil
}

// Policy 返回当前策略副本。
func (s *Store) Policy() model.Policy {
	var p model.Policy
	s.Read(func(db *model.DB) { p = db.Policies[0] })
	return p
}

// DataDir 返回数据目录。
func (s *Store) DataDir() string {
	return s.dir
}

// EnsureDir 用于启动时创建子目录。
func EnsureDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

// FormatSize 便于日志输出。
func FormatSize(n int64) string {
	return fmt.Sprintf("%d B", n)
}
