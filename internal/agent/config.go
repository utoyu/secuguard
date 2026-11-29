// Package agent 实现 SecuGuard 终端代理：
// Windows 使用 NTFS EFS 做落盘透明加密并采集安全日志 4663；
// macOS / Linux 使用 SecuGuard 加密容器（.sgc）与授权打开。
package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"secuguard/internal/model"
)

// FileState 记录已处理明文的元数据，避免重复加密。
type FileState struct {
	MTime  int64  `json:"mtime"`
	Size   int64  `json:"size"`
	FileID string `json:"fileId"`
}

// ContainerState 缓存容器摘要，减少重复哈希。
type ContainerState struct {
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	Digest string `json:"digest"`
}

// WindowsState 保存 Windows 后端游标。
// LastRecordID 是已上报成功的确认游标；PendingRecordID 是已入队但尚未确认上报的游标，
// 用于避免上报失败或进程重启后重复采集同一批事件。
type WindowsState struct {
	LastRecordID    int64 `json:"lastRecordId"`
	PendingRecordID int64 `json:"pendingRecordId,omitempty"`
}

// Config 是终端本地配置（含 SM2 私钥，权限 0600）。
type Config struct {
	Server        string                    `json:"server"`
	AgentID       string                    `json:"agentId"`
	AgentKey      string                    `json:"agentKey"`
	Name          string                    `json:"name"`
	Hostname      string                    `json:"hostname"`
	Backend       string                    `json:"backend"`
	IntervalSec   int                       `json:"intervalSec"`
	PolicyVersion int                       `json:"policyVersion"`
	Policy        *model.Policy             `json:"policy"`
	SM2PrivateKey string                    `json:"sm2PrivateKey"`
	Processed     map[string]FileState      `json:"processed"`
	Containers    map[string]ContainerState `json:"containers"`
	LastScanAck   string                    `json:"lastScanAck"`
	LastScanAt    string                    `json:"lastScanAt"`
	FileCount     int                       `json:"fileCount"`
	Windows       *WindowsState             `json:"windows,omitempty"`
}

// DefaultConfig 返回初始化配置。
func DefaultConfig() *Config {
	hostname, _ := os.Hostname()
	return &Config{
		Hostname:    hostname,
		Backend:     backendName(),
		IntervalSec: 20,
		Processed:   map[string]FileState{},
		Containers:  map[string]ContainerState{},
	}
}

// LoadConfig 读取配置。
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}
	if cfg.Processed == nil {
		cfg.Processed = map[string]FileState{}
	}
	if cfg.Containers == nil {
		cfg.Containers = map[string]ContainerState{}
	}
	if cfg.IntervalSec <= 0 {
		cfg.IntervalSec = 20
	}
	return cfg, nil
}

// SaveConfig 保存配置（0600）。
func SaveConfig(path string, cfg *Config) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// PolicyPaths 返回当前保护目录。
func (c *Config) PolicyPaths() []string {
	if c.Policy == nil {
		return nil
	}
	return c.Policy.Paths
}

func (c *Config) markScan() {
	c.LastScanAt = time.Now().UTC().Format(time.RFC3339)
}

func (c *Config) scanDue(interval time.Duration) bool {
	if c.LastScanAt == "" {
		return true
	}
	ts, err := time.Parse(time.RFC3339, c.LastScanAt)
	if err != nil {
		return true
	}
	return time.Since(ts) >= interval
}
