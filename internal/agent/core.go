package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"secuguard/internal/cryptox"
	"secuguard/internal/model"
)

// Version 是终端版本号。
const Version = "0.1.0"

// DeniedError 表示服务端策略拒绝。
type DeniedError struct{ Message string }

func (e *DeniedError) Error() string { return e.Message }

// AuditQueue 批量上报审计事件，失败时保留在本地缓存重试，并持久化到磁盘以便进程重启后恢复。
type AuditQueue struct {
	client *Client
	path   string
	events []model.AuditEvent
}

// NewAuditQueue 创建审计队列，path 非空时从磁盘恢复未上报事件。
func NewAuditQueue(client *Client, path string) *AuditQueue {
	q := &AuditQueue{client: client, path: path}
	q.load()
	return q
}

func (q *AuditQueue) load() {
	if q.path == "" {
		return
	}
	raw, err := os.ReadFile(q.path)
	if err != nil {
		return
	}
	var events []model.AuditEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		return
	}
	if len(events) > maxQueuedEvents {
		events = events[len(events)-maxQueuedEvents:]
	}
	q.events = events
}

// Save 把未上报事件落盘。
func (q *AuditQueue) Save() error {
	if q.path == "" {
		return nil
	}
	raw, err := json.Marshal(q.events)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(q.path), 0o700); err != nil {
		return err
	}
	tmp := q.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, q.path)
}

const maxQueuedEvents = 1000

// Add 追加一条审计事件。
func (q *AuditQueue) Add(action, path, result, detail string) {
	q.AddEvent(model.AuditEvent{
		Action: action, Path: path, Result: result, Detail: detail,
		Process: "SecuGuard Agent", User: currentUser(),
	})
}

// AddEvent 追加事件。
func (q *AuditQueue) AddEvent(ev model.AuditEvent) {
	if ev.Process == "" {
		ev.Process = "SecuGuard Agent"
	}
	if ev.User == "" {
		ev.User = currentUser()
	}
	q.events = append(q.events, ev)
	if len(q.events) > maxQueuedEvents {
		q.events = q.events[len(q.events)-maxQueuedEvents:]
	}
}

// Len 返回待上报数量。
func (q *AuditQueue) Len() int { return len(q.events) }

// MaxRecordID 返回队列中 4663 事件携带的最大 RecordId。
// 进程重启后据此继续读取，避免与已持久化的事件重复采集。
func (q *AuditQueue) MaxRecordID() int64 {
	const key = "RecordId="
	var max int64
	for _, ev := range q.events {
		idx := strings.Index(ev.Detail, key)
		if idx < 0 {
			continue
		}
		rest := ev.Detail[idx+len(key):]
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end == 0 {
			continue
		}
		if v, err := strconv.ParseInt(rest[:end], 10, 64); err == nil && v > max {
			max = v
		}
	}
	return max
}

// Flush 批量上报，失败时保留未发送部分并落盘。
func (q *AuditQueue) Flush() error {
	for len(q.events) > 0 {
		n := len(q.events)
		if n > 100 {
			n = 100
		}
		if err := q.client.PostAudit(q.events[:n]); err != nil {
			_ = q.Save()
			return err
		}
		q.events = q.events[n:]
		if err := q.Save(); err != nil {
			return err
		}
	}
	return nil
}

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	for _, key := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return ""
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}

// EnrollOptions 是接入参数。
type EnrollOptions struct {
	Server     string
	Token      string
	Name       string
	ConfigPath string
}

// Enroll 生成 SM2 密钥并注册终端。
func Enroll(opts EnrollOptions) error {
	server := strings.TrimRight(strings.TrimSpace(opts.Server), "/")
	if server == "" {
		return errors.New("缺少 --server")
	}
	if strings.TrimSpace(opts.Token) == "" {
		return errors.New("缺少 --token")
	}
	priv, pub, err := cryptox.GenerateSM2Key()
	if err != nil {
		return err
	}
	cfg := DefaultConfig()
	cfg.Server = server
	cfg.SM2PrivateKey = priv
	if opts.Name != "" {
		cfg.Name = opts.Name
	} else {
		cfg.Name = cfg.Hostname
	}
	client := &Client{BaseURL: server, HTTP: NewClient(cfg).HTTP}
	resp, err := client.Enroll(EnrollRequest{
		Token: opts.Token, Name: cfg.Name, Hostname: cfg.Hostname,
		OS: runtime.GOOS, Version: Version, Backend: backendName(), PublicKey: pub,
	})
	if err != nil {
		return err
	}
	cfg.AgentID = resp.AgentID
	cfg.AgentKey = resp.AgentKey
	cfg.Name = resp.AgentName
	cfg.Policy = &resp.Policy
	cfg.PolicyVersion = resp.Policy.Version
	if err := SaveConfig(opts.ConfigPath, cfg); err != nil {
		return err
	}
	fmt.Printf("终端已接入 SecuGuard\n")
	fmt.Printf("  终端 ID    %s\n", cfg.AgentID)
	fmt.Printf("  终端名称   %s\n", cfg.Name)
	fmt.Printf("  后端       %s\n", cfg.Backend)
	fmt.Printf("  服务端     %s\n", cfg.Server)
	fmt.Printf("  配置       %s\n", opts.ConfigPath)
	fmt.Printf("  策略       v%d，保护目录 %d 个\n", cfg.PolicyVersion, len(resp.Policy.Paths))
	fmt.Printf("\n下一步：运行 `%s run --config %s`\n", executableName(), opts.ConfigPath)
	return nil
}

func executableName() string {
	if runtime.GOOS == "windows" {
		return "secuguard-agent.exe"
	}
	return "secuguard-agent"
}

// RunOptions 是运行参数。
type RunOptions struct {
	ConfigPath string
	Once       bool
	Interval   int
}

// Run 启动心跳、策略同步与扫描循环。
func Run(opts RunOptions) error {
	cfg, err := LoadConfig(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("读取配置失败（请先执行 enroll）：%w", err)
	}
	if cfg.AgentID == "" || cfg.AgentKey == "" || cfg.SM2PrivateKey == "" {
		return errors.New("终端尚未接入，请先执行 enroll")
	}
	if opts.Interval > 0 {
		cfg.IntervalSec = opts.Interval
	}
	interval := time.Duration(cfg.IntervalSec) * time.Second
	scanEvery := defaultScanInterval()
	if scanEvery < interval {
		scanEvery = interval
	}

	client := NewClient(cfg)
	queue := NewAuditQueue(client, opts.ConfigPath+".audit-queue.json")
	if err := prepareBackend(cfg, queue); err != nil {
		logf("平台后端初始化失败：%v", err)
		queue.Add("AGENT_ERROR", "", "failed", "平台后端初始化失败："+err.Error())
	}

	logf("终端 %s 已启动（后端 %s，心跳 %s，扫描 %s）", cfg.Name, cfg.Backend, interval, scanEvery)

	for {
		cycleStart := time.Now()
		forceScan := false
		requestedAt := ""

		hb, err := client.Heartbeat(HeartbeatRequest{
			Hostname: cfg.Hostname, OS: runtime.GOOS, Version: Version,
			Backend: cfg.Backend, PolicyVersion: cfg.PolicyVersion, FileCount: cfg.FileCount,
		})
		if err != nil {
			logf("心跳失败：%v", err)
		} else {
			if hb.Policy.Version != cfg.PolicyVersion {
				cfg.Policy = &hb.Policy
				cfg.PolicyVersion = hb.Policy.Version
				cfg.LastScanAt = ""
				logf("策略已更新到 v%d（%d 个保护目录）", hb.Policy.Version, len(hb.Policy.Paths))
				queue.Add("POLICY_APPLY", "", "success",
					fmt.Sprintf("策略 v%d 生效：%d 个保护目录", hb.Policy.Version, len(hb.Policy.Paths)))
				// 热更新：新策略的目录需要立即完成 EFS 标记/取消标记与 SACL 设置。
				if err := prepareBackend(cfg, queue); err != nil {
					logf("策略目录准备失败：%v", err)
					queue.Add("AGENT_ERROR", "", "failed", "策略目录准备失败："+err.Error())
				} else {
					logf("策略目录已准备（%d 个）", len(hb.Policy.Paths))
				}
			} else if cfg.Policy == nil {
				cfg.Policy = &hb.Policy
			}
			if hb.ScanRequestedAt != "" && hb.ScanRequestedAt != cfg.LastScanAck {
				forceScan = true
				requestedAt = hb.ScanRequestedAt
			}
		}

		if forceScan || cfg.scanDue(scanEvery) {
			count, err := scanBackend(cfg, client, queue)
			if err != nil {
				logf("扫描失败：%v", err)
				queue.Add("AGENT_ERROR", "", "failed", "扫描失败："+err.Error())
			} else {
				cfg.FileCount = count
				cfg.markScan()
				logf("扫描完成，受控文档 %d 个", count)
			}
			if forceScan {
				if err := client.AckScan(requestedAt); err != nil {
					logf("确认扫描指令失败：%v", err)
				} else {
					cfg.LastScanAck = requestedAt
				}
			}
		}

		cursor, err := collectAuditBackend(cfg, queue)
		if err != nil {
			logf("采集审计事件失败：%v", err)
		}
		if err := queue.Save(); err != nil {
			logf("持久化审计队列失败：%v", err)
		}
		if err := queue.Flush(); err != nil {
			logf("上报审计失败（本地保留 %d 条，稍后重试）：%v", queue.Len(), err)
		} else if cursor > 0 {
			// 只在批量上报成功后推进并落盘游标。
			if cfg.Windows == nil {
				cfg.Windows = &WindowsState{}
			}
			if cursor > cfg.Windows.LastRecordID {
				cfg.Windows.LastRecordID = cursor
			}
		}
		if err := SaveConfig(opts.ConfigPath, cfg); err != nil {
			logf("保存配置失败：%v", err)
		}
		if opts.Once {
			return nil
		}
		elapsed := time.Since(cycleStart)
		if elapsed < interval {
			time.Sleep(interval - elapsed)
		}
	}
}

// OpenOptions 是打开参数。
type OpenOptions struct {
	ConfigPath string
	File       string
	View       bool
	Reason     string
}

// Open 对容器发起授权解密（仅非 Windows 后端）。
func Open(opts OpenOptions) error {
	cfg, err := LoadConfig(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("读取配置失败：%w", err)
	}
	if cfg.AgentID == "" {
		return errors.New("终端尚未接入，请先执行 enroll")
	}
	if opts.Reason == "" {
		opts.Reason = "用户打开文档"
	}
	return openDocument(cfg, opts.File, opts.View, opts.Reason)
}

// Status 打印终端状态。
func Status(configPath string) error {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("读取配置失败：%w", err)
	}
	fmt.Printf("终端名称   %s\n", cfg.Name)
	fmt.Printf("终端 ID    %s\n", cfg.AgentID)
	fmt.Printf("服务端     %s\n", cfg.Server)
	fmt.Printf("后端       %s\n", cfg.Backend)
	fmt.Printf("策略版本   v%d\n", cfg.PolicyVersion)
	if cfg.Policy != nil {
		fmt.Printf("保护目录   %d 个\n", len(cfg.Policy.Paths))
		for _, p := range cfg.Policy.Paths {
			fmt.Printf("  - %s\n", p)
		}
	}
	fmt.Printf("最近扫描   %s\n", cfg.LastScanAt)
	return nil
}
