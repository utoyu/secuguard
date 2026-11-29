// Package server 实现 SecuGuard 服务端：管理 API、终端 API 与静态管理台。
package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"secuguard/internal/cryptox"
	"secuguard/internal/model"
	"secuguard/internal/store"
)

//go:embed web
var webFS embed.FS

const (
	onlineWindow  = 90 * time.Second
	adminTokenTTL = 12 * time.Hour
	maxBodyBytes  = 4 << 20
)

// Server 聚合依赖。
type Server struct {
	store  *store.Store
	static fs.FS
	mux    *http.ServeMux
}

// New 创建服务端。
func New(dataDir string) (*Server, error) {
	st, err := store.Open(dataDir)
	if err != nil {
		return nil, err
	}
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	s := &Server{store: st, static: sub, mux: http.NewServeMux()}
	s.routes()
	return s, nil
}

// Store 暴露存储，便于测试与主程序打印信息。
func (s *Server) Store() *store.Store { return s.store }

// Handler 返回 HTTP 处理器。
func (s *Server) Handler() http.Handler { return securityHeaders(s.mux) }

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ts": store.Now()})
	})
	s.mux.HandleFunc("POST /api/admin/login", s.handleAdminLogin)
	s.mux.HandleFunc("GET /api/admin/overview", s.admin(s.handleOverview))
	s.mux.HandleFunc("GET /api/admin/agents", s.admin(s.handleAgents))
	s.mux.HandleFunc("POST /api/admin/agents/{id}/scan", s.admin(s.handleScan))
	s.mux.HandleFunc("GET /api/admin/audit", s.admin(s.handleAudit))
	s.mux.HandleFunc("GET /api/admin/audit/export.csv", s.admin(s.handleAuditExport))
	s.mux.HandleFunc("GET /api/admin/files", s.admin(s.handleFiles))
	s.mux.HandleFunc("GET /api/admin/policy", s.admin(s.handleGetPolicy))
	s.mux.HandleFunc("PUT /api/admin/policy", s.admin(s.handlePutPolicy))
	s.mux.HandleFunc("GET /api/admin/enroll-tokens", s.admin(s.handleListTokens))
	s.mux.HandleFunc("POST /api/admin/enroll-tokens", s.admin(s.handleCreateToken))
	s.mux.HandleFunc("POST /api/agent/enroll", s.handleEnroll)
	s.mux.HandleFunc("POST /api/agent/heartbeat", s.agent(s.handleHeartbeat))
	s.mux.HandleFunc("POST /api/agent/audit", s.agent(s.handleAgentAudit))
	s.mux.HandleFunc("POST /api/agent/files", s.agent(s.handleAgentFiles))
	s.mux.HandleFunc("POST /api/agent/file-key", s.agent(s.handleFileKey))
	s.mux.HandleFunc("POST /api/agent/open", s.agent(s.handleOpen))
	s.mux.HandleFunc("POST /api/agent/command-ack", s.agent(s.handleCommandAck))
	s.mux.HandleFunc("/", s.handleStatic)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"encode_failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

func decodeJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("请求体为空")
		}
		return fmt.Errorf("请求体格式错误")
	}
	return nil
}

func clip(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return s
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ---------- 认证 ----------

func (s *Server) issueToken(username string) string {
	payload := fmt.Sprintf(`{"role":"admin","sub":%q,"exp":%d}`, username, time.Now().Add(adminTokenTTL).Unix())
	data := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, s.store.Secret)
	mac.Write([]byte(data))
	return data + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyToken(token string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", false
	}
	mac := hmac.New(sha256.New, s.store.Secret)
	mac.Write([]byte(parts[0]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return "", false
	}
	var payload struct {
		Role string `json:"role"`
		Sub  string `json:"sub"`
		Exp  int64  `json:"exp"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(raw, &payload) != nil {
		return "", false
	}
	if payload.Role != "admin" || time.Now().Unix() > payload.Exp {
		return "", false
	}
	return payload.Sub, true
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		token := strings.TrimPrefix(header, "Bearer ")
		if _, ok := s.verifyToken(token); !ok && token != "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "登录已失效")
			return
		}
		if token == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "未登录")
			return
		}
		next(w, r)
	}
}

func (s *Server) agent(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Agent-Id")
		key := r.Header.Get("X-Agent-Key")
		var found *model.Agent
		s.store.Read(func(db *model.DB) {
			if a := store.FindAgent(db, id); a != nil {
				cp := *a
				found = &cp
			}
		})
		if found == nil || key == "" || sha256Hex(key) != found.KeyHash {
			writeError(w, http.StatusUnauthorized, "agent_unauthorized", "终端未授权")
			return
		}
		next(w, r)
	}
}

func agentFromRequest(r *http.Request, db *model.DB) *model.Agent {
	return store.FindAgent(db, r.Header.Get("X-Agent-Id"))
}

// ---------- 管理台 API ----------

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	username := body.Username
	if username == "" {
		username = "admin"
	}
	var admin *model.Admin
	s.store.Read(func(db *model.DB) {
		if a := store.FindAdmin(db, username); a != nil {
			cp := *a
			admin = &cp
		}
	})
	if admin == nil || !cryptox.VerifyPassword(body.Password, admin.PasswordHash) {
		_ = s.store.AddAudit(model.AuditEvent{
			Action: "ADMIN_LOGIN", User: clip(username, 60), Result: "failed", Detail: "密码错误",
		})
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "用户名或密码错误")
		return
	}
	_ = s.store.AddAudit(model.AuditEvent{
		Action: "ADMIN_LOGIN", User: admin.Username, Result: "success", Detail: "管理台登录",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"token":           s.issueToken(admin.Username),
		"username":        admin.Username,
		"expiresIn":       int(adminTokenTTL.Seconds()),
		"defaultPassword": s.store.BootstrapPassword,
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	var payload map[string]any
	s.store.Read(func(db *model.DB) {
		now := time.Now()
		online := 0
		for i := range db.Agents {
			if onlineNow(db.Agents[i].LastSeen, now) {
				online++
			}
		}
		midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		today := 0
		denied := 0
		actionCount := map[string]int{}
		for _, e := range db.Audit {
			ts, err := time.Parse(time.RFC3339, e.TS)
			if err != nil || ts.Before(midnight) {
				continue
			}
			today++
			if e.Result == "denied" || e.Result == "failed" {
				denied++
			}
			actionCount[e.Action]++
		}

		trend := make([]map[string]any, 0, 7)
		for i := 6; i >= 0; i-- {
			start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -i)
			end := start.AddDate(0, 0, 1)
			count := 0
			for _, e := range db.Audit {
				ts, err := time.Parse(time.RFC3339, e.TS)
				if err == nil && !ts.Before(start) && ts.Before(end) {
					count++
				}
			}
			trend = append(trend, map[string]any{
				"date":  fmt.Sprintf("%d/%d", int(start.Month()), start.Day()),
				"count": count,
			})
		}

		type stat struct {
			Action string `json:"action"`
			Count  int    `json:"count"`
		}
		stats := make([]stat, 0, len(actionCount))
		for action, count := range actionCount {
			stats = append(stats, stat{Action: action, Count: count})
		}
		sort.Slice(stats, func(i, j int) bool { return stats[i].Count > stats[j].Count })
		if len(stats) > 8 {
			stats = stats[:8]
		}

		encrypted := 0
		for _, f := range db.Files {
			if f.State != "PLAINTEXT" {
				encrypted++
			}
		}

		type agentBrief struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Hostname  string `json:"hostname"`
			OS        string `json:"os"`
			Backend   string `json:"backend"`
			LastSeen  string `json:"lastSeen"`
			FileCount int    `json:"fileCount"`
			Online    bool   `json:"online"`
		}
		agents := make([]model.Agent, len(db.Agents))
		copy(agents, db.Agents)
		sort.Slice(agents, func(i, j int) bool {
			return parseTime(agents[i].LastSeen).After(parseTime(agents[j].LastSeen))
		})
		briefs := make([]agentBrief, 0, 8)
		for i, a := range agents {
			if i >= 8 {
				break
			}
			briefs = append(briefs, agentBrief{
				ID: a.ID, Name: a.Name, Hostname: a.Hostname, OS: a.OS, Backend: a.Backend,
				LastSeen: a.LastSeen, FileCount: a.FileCount, Online: onlineNow(a.LastSeen, now),
			})
		}

		recent := db.Audit
		if len(recent) > 12 {
			recent = recent[:12]
		}

		policy := db.Policies[0]
		payload = map[string]any{
			"agents": map[string]any{"total": len(db.Agents), "online": online},
			"files": map[string]any{
				"total": len(db.Files), "encrypted": encrypted, "plaintext": len(db.Files) - encrypted,
			},
			"audit":       map[string]any{"today": today, "total": len(db.Audit), "denied": denied},
			"policy":      policy,
			"trend":       trend,
			"actionStats": stats,
			"recent":      recent,
			"agentList":   briefs,
			"security":    map[string]any{"defaultPassword": s.store.BootstrapPassword},
		}
	})
	writeJSON(w, http.StatusOK, payload)
}

type agentView struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Backend         string `json:"backend"`
	IP              string `json:"ip"`
	Version         string `json:"version"`
	FirstSeen       string `json:"firstSeen"`
	LastSeen        string `json:"lastSeen"`
	FileCount       int    `json:"fileCount"`
	PolicyVersion   int    `json:"policyVersion"`
	ScanRequestedAt string `json:"scanRequestedAt"`
	Online          bool   `json:"online"`
}

func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	var items []agentView
	s.store.Read(func(db *model.DB) {
		now := time.Now()
		for _, a := range db.Agents {
			items = append(items, agentView{
				ID: a.ID, Name: a.Name, Hostname: a.Hostname, OS: a.OS, Backend: a.Backend,
				IP: a.IP, Version: a.Version, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen,
				FileCount: a.FileCount, PolicyVersion: a.PolicyVersion,
				ScanRequestedAt: a.ScanRequestedAt, Online: onlineNow(a.LastSeen, now),
			})
		}
		sort.Slice(items, func(i, j int) bool {
			return parseTime(items[i].LastSeen).After(parseTime(items[j].LastSeen))
		})
	})
	online := 0
	for _, a := range items {
		if a.Online {
			online++
		}
	}
	if items == nil {
		items = []agentView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "online": online})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var requested string
	err := s.store.Write(func(db *model.DB) {
		agent := store.FindAgent(db, id)
		if agent == nil {
			return
		}
		agent.ScanRequestedAt = store.Now()
		requested = agent.ScanRequestedAt
		store.AppendAudit(db, model.AuditEvent{
			AgentID: agent.ID, AgentName: agent.Name, Action: "ADMIN_SCAN_REQUEST",
			Detail: "管理员下发立即扫描",
		})
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存失败")
		return
	}
	if requested == "" {
		writeError(w, http.StatusNotFound, "agent_not_found", "终端不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scanRequestedAt": requested})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v := parseInt(r.URL.Query().Get("limit")); v > 0 {
		limit = min(v, 1000)
	}
	action := strings.ToUpper(r.URL.Query().Get("action"))
	result := strings.ToLower(r.URL.Query().Get("result"))
	q := strings.ToLower(r.URL.Query().Get("q"))

	var total int
	items := make([]model.AuditEvent, 0, limit)
	s.store.Read(func(db *model.DB) {
		for _, e := range db.Audit {
			if action != "" && e.Action != action {
				continue
			}
			if result != "" && e.Result != result {
				continue
			}
			if q != "" {
				haystack := strings.ToLower(e.Path + " " + e.Detail + " " + e.AgentName + " " + e.Process + " " + e.User)
				if !strings.Contains(haystack, q) {
					continue
				}
			}
			total++
			if len(items) < limit {
				items = append(items, e)
			}
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": items})
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="secuguard-audit.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})
	wtr := csv.NewWriter(w)
	_ = wtr.Write([]string{"时间", "终端", "动作", "对象路径", "进程", "用户", "结果", "详情"})
	limit := 5000
	s.store.Read(func(db *model.DB) {
		for i, e := range db.Audit {
			if i >= limit {
				break
			}
			_ = wtr.Write([]string{e.TS, e.AgentName, e.Action, e.Path, e.Process, e.User, e.Result, e.Detail})
		}
	})
	wtr.Flush()
}

func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	limit := 500
	if v := parseInt(r.URL.Query().Get("limit")); v > 0 {
		limit = min(v, 2000)
	}
	q := strings.ToLower(r.URL.Query().Get("q"))
	agentID := r.URL.Query().Get("agentId")
	items := make([]model.FileRecord, 0, limit)
	total := 0
	s.store.Read(func(db *model.DB) {
		sorted := make([]model.FileRecord, len(db.Files))
		copy(sorted, db.Files)
		sort.Slice(sorted, func(i, j int) bool {
			return parseTime(sorted[i].UpdatedAt).After(parseTime(sorted[j].UpdatedAt))
		})
		for _, f := range sorted {
			if agentID != "" && f.AgentID != agentID {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(f.Path+" "+f.AgentName), q) {
				continue
			}
			total++
			if len(items) < limit {
				items = append(items, f)
			}
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": items})
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	var policy model.Policy
	s.store.Read(func(db *model.DB) { policy = db.Policies[0] })
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy})
}

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name            *string  `json:"name"`
		Paths           []string `json:"paths"`
		Note            *string  `json:"note"`
		EncryptNewFiles *bool    `json:"encryptNewFiles"`
		AuditRead       *bool    `json:"auditRead"`
		AuditWrite      *bool    `json:"auditWrite"`
		AllowDecrypt    *bool    `json:"allowDecrypt"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	var updated model.Policy
	err := s.store.Write(func(db *model.DB) {
		p := &db.Policies[0]
		if len(body.Paths) > 0 {
			paths := make([]string, 0, len(body.Paths))
			for _, pth := range body.Paths {
				trimmed := strings.TrimSpace(clip(pth, 300))
				if trimmed != "" && len(paths) < 32 {
					paths = append(paths, trimmed)
				}
			}
			p.Paths = paths
		} else if body.Paths != nil {
			p.Paths = []string{}
		}
		if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
			p.Name = clip(strings.TrimSpace(*body.Name), 80)
		}
		if body.Note != nil {
			p.Note = clip(*body.Note, 500)
		}
		if body.EncryptNewFiles != nil {
			p.EncryptNewFiles = *body.EncryptNewFiles
		}
		if body.AuditRead != nil {
			p.AuditRead = *body.AuditRead
		}
		if body.AuditWrite != nil {
			p.AuditWrite = *body.AuditWrite
		}
		if body.AllowDecrypt != nil {
			p.AllowDecrypt = *body.AllowDecrypt
		}
		p.Version++
		p.UpdatedAt = store.Now()
		p.UpdatedBy = "admin"
		store.AppendAudit(db, model.AuditEvent{
			Action: "ADMIN_POLICY_UPDATE",
			Detail: fmt.Sprintf("策略更新到 v%d：%d 个保护目录，允许解密=%v", p.Version, len(p.Paths), p.AllowDecrypt),
		})
		updated = *p
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": updated})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	items := make([]model.EnrollToken, 0)
	s.store.Read(func(db *model.DB) { items = append(items, db.EnrollTokens...) })
	sort.Slice(items, func(i, j int) bool { return parseTime(items[i].CreatedAt).After(parseTime(items[j].CreatedAt)) })
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "未命名令牌"
	}
	token := model.EnrollToken{
		Token:     "enr_" + cryptox.RandomHex(18),
		Name:      clip(name, 60),
		CreatedAt: store.Now(),
	}
	if err := s.store.Write(func(db *model.DB) { db.EnrollTokens = append(db.EnrollTokens, token) }); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token})
}

// ---------- 终端 API ----------

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token     string `json:"token"`
		Name      string `json:"name"`
		Hostname  string `json:"hostname"`
		OS        string `json:"os"`
		Version   string `json:"version"`
		Backend   string `json:"backend"`
		PublicKey string `json:"publicKey"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if _, err := cryptox.ParseSM2PublicKey(body.PublicKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_public_key", "SM2 公钥无效")
		return
	}

	agentID := cryptox.RandomHex(16)
	agentKey := base64.RawURLEncoding.EncodeToString([]byte(cryptox.RandomHex(24)))
	agent := model.Agent{
		ID:        agentID,
		Name:      clip(firstNonEmpty(body.Name, body.Hostname, "未命名终端"), 80),
		Hostname:  clip(body.Hostname, 100),
		OS:        clip(body.OS, 60),
		Version:   clip(body.Version, 30),
		Backend:   clip(body.Backend, 30),
		IP:        clientIP(r),
		PublicKey: body.PublicKey,
		KeyHash:   sha256Hex(agentKey),
		Status:    "online",
		FirstSeen: store.Now(),
		LastSeen:  store.Now(),
	}

	var policy model.Policy
	err := s.store.Write(func(db *model.DB) {
		var token *model.EnrollToken
		for i := range db.EnrollTokens {
			if db.EnrollTokens[i].Token == body.Token {
				token = &db.EnrollTokens[i]
				break
			}
		}
		if token == nil {
			return
		}
		db.Agents = append(db.Agents, agent)
		token.UsedCount++
		token.LastUsedBy = agent.Name
		token.LastUsedAt = store.Now()
		policy = db.Policies[0]
		store.AppendAudit(db, model.AuditEvent{
			AgentID: agent.ID, AgentName: agent.Name, Action: "AGENT_ENROLL",
			Detail: fmt.Sprintf("终端接入：%s / %s / %s", agent.Hostname, agent.OS, agent.Backend),
		})
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存失败")
		return
	}
	if policy.ID == "" {
		writeError(w, http.StatusForbidden, "invalid_token", "接入令牌无效")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agentId":    agentID,
		"agentKey":   agentKey,
		"agentName":  agent.Name,
		"policy":     policy,
		"serverTime": store.Now(),
	})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Hostname      string `json:"hostname"`
		OS            string `json:"os"`
		Version       string `json:"version"`
		Backend       string `json:"backend"`
		PolicyVersion int    `json:"policyVersion"`
		FileCount     int    `json:"fileCount"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	var policy model.Policy
	var scanRequested string
	err := s.store.Write(func(db *model.DB) {
		agent := agentFromRequest(r, db)
		if agent == nil {
			return
		}
		agent.LastSeen = store.Now()
		agent.Status = "online"
		agent.IP = clientIP(r)
		if body.Hostname != "" {
			agent.Hostname = clip(body.Hostname, 100)
		}
		if body.OS != "" {
			agent.OS = clip(body.OS, 60)
		}
		if body.Version != "" {
			agent.Version = clip(body.Version, 30)
		}
		if body.Backend != "" {
			agent.Backend = clip(body.Backend, 30)
		}
		agent.FileCount = body.FileCount
		agent.PolicyVersion = body.PolicyVersion
		policy = db.Policies[0]
		scanRequested = agent.ScanRequestedAt
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"serverTime":      store.Now(),
		"policy":          policy,
		"scanRequestedAt": scanRequested,
	})
}

func (s *Server) handleAgentAudit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Events []struct {
			Action  string `json:"action"`
			Path    string `json:"path"`
			Process string `json:"process"`
			User    string `json:"user"`
			Result  string `json:"result"`
			Detail  string `json:"detail"`
			TS      string `json:"ts"`
		} `json:"events"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(body.Events) > 200 {
		body.Events = body.Events[:200]
	}
	var agentName, agentID string
	err := s.store.Write(func(db *model.DB) {
		agent := agentFromRequest(r, db)
		if agent == nil {
			return
		}
		agentID, agentName = agent.ID, agent.Name
		for _, ev := range body.Events {
			action := strings.ToUpper(ev.Action)
			if len(action) == 0 || len(action) > 32 {
				action = "UNKNOWN"
			}
			result := ev.Result
			if result != "denied" && result != "failed" {
				result = "success"
			}
			store.AppendAudit(db, model.AuditEvent{
				AgentID: agentID, AgentName: agentName, Action: action,
				Path: clip(ev.Path, 500), Process: clip(ev.Process, 300),
				User: clip(ev.User, 100), Result: result,
				Detail: clip(ev.Detail, 1000), TS: normalizeTS(ev.TS),
			})
		}
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": len(body.Events)})
}

func (s *Server) handleAgentFiles(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Files []struct {
			Path      string `json:"path"`
			Size      int64  `json:"size"`
			State     string `json:"state"`
			Digest    string `json:"digest"`
			UpdatedAt string `json:"updatedAt"`
		} `json:"files"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(body.Files) > 2000 {
		body.Files = body.Files[:2000]
	}
	accepted := 0
	err := s.store.Write(func(db *model.DB) {
		agent := agentFromRequest(r, db)
		if agent == nil {
			return
		}
		for _, item := range body.Files {
			if strings.TrimSpace(item.Path) == "" {
				continue
			}
			upsertFile(db, agent, item.Path, item.Size, item.State, item.Digest, item.UpdatedAt)
			accepted++
		}
		agent.FileCount = accepted
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": accepted})
}

func upsertFile(db *model.DB, agent *model.Agent, filePath string, size int64, state, digest, updatedAt string) {
	for i := range db.Files {
		if db.Files[i].AgentID == agent.ID && db.Files[i].Path == filePath {
			f := &db.Files[i]
			f.Size = size
			f.State = state
			if digest != "" {
				f.Digest = digest
			}
			f.AgentName = agent.Name
			f.UpdatedAt = fallbackTS(updatedAt)
			return
		}
	}
	db.Files = append(db.Files, model.FileRecord{
		ID: cryptox.RandomHex(16), AgentID: agent.ID, AgentName: agent.Name,
		Path: filePath, Size: size, State: state, Digest: digest, UpdatedAt: fallbackTS(updatedAt),
	})
}

func (s *Server) handleFileKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(body.Path) == "" {
		writeError(w, http.StatusBadRequest, "invalid_path", "缺少文件路径")
		return
	}
	var agentCopy model.Agent
	var fileID string
	err := s.store.Write(func(db *model.DB) {
		agent := agentFromRequest(r, db)
		if agent == nil {
			return
		}
		agentCopy = *agent
		for _, k := range db.Keys {
			if k.AgentID == agent.ID && k.Path == body.Path {
				fileID = k.FileID
				return
			}
		}
		fileID = cryptox.RandomHex(16)
		dek := make([]byte, 32)
		if _, err := rand.Read(dek); err != nil {
			return
		}
		wrapped, err := cryptox.WrapKey(s.store.MasterKey, dek)
		if err != nil {
			return
		}
		db.Keys = append(db.Keys, model.KeyRecord{
			FileID: fileID, AgentID: agent.ID, AgentName: agent.Name,
			Path: body.Path, Size: body.Size, WrappedKey: wrapped, CreatedAt: store.Now(),
		})
	})
	if err != nil || fileID == "" {
		writeError(w, http.StatusInternalServerError, "store_error", "生成文件密钥失败")
		return
	}

	// 取出 DEK 并以终端 SM2 公钥封装。
	var wrapped string
	s.store.Read(func(db *model.DB) {
		for _, k := range db.Keys {
			if k.FileID == fileID {
				wrapped = k.WrappedKey
				break
			}
		}
	})
	dek, err := cryptox.UnwrapKey(s.store.MasterKey, wrapped)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "解包文件密钥失败")
		return
	}
	envelope, err := cryptox.SM2Encrypt(agentCopy.PublicKey, dek)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "crypto_error", "SM2 封装失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"fileId": fileID, "wrappedKey": envelope, "algorithm": "SM2-C1C3C2",
	})
}

func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	var body struct {
		FileID string `json:"fileId"`
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	var (
		agentCopy model.Agent
		record    *model.KeyRecord
		policy    model.Policy
	)
	s.store.Read(func(db *model.DB) {
		agent := agentFromRequest(r, db)
		if agent == nil {
			return
		}
		agentCopy = *agent
		policy = db.Policies[0]
		for i := range db.Keys {
			k := db.Keys[i]
			if k.AgentID != agent.ID {
				continue
			}
			if (body.FileID != "" && k.FileID == body.FileID) || (body.FileID == "" && k.Path == body.Path) {
				record = &k
				break
			}
		}
	})
	if record == nil {
		_ = s.store.AddAudit(model.AuditEvent{
			AgentID: agentCopy.ID, AgentName: agentCopy.Name, Action: "OPEN_DENY",
			Path: clip(body.Path, 500), Result: "failed", Detail: "未找到该文档的密钥记录",
		})
		writeError(w, http.StatusNotFound, "key_not_found", "未找到该文档的密钥记录")
		return
	}
	if !policy.AllowDecrypt {
		auditID := cryptox.RandomHex(16)
		_ = s.store.AddAudit(model.AuditEvent{
			ID:      auditID,
			AgentID: agentCopy.ID, AgentName: agentCopy.Name, Action: "OPEN_DENY",
			Path: clip(firstNonEmpty(body.Path, record.Path), 500), Result: "denied",
			Detail: fmt.Sprintf("策略 v%d 已禁止解密；申请理由：%s", policy.Version, clip(body.Reason, 200)),
		})
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "policy_denied", "message": "当前策略禁止解密", "auditId": auditID,
		})
		return
	}
	dek, err := cryptox.UnwrapKey(s.store.MasterKey, record.WrappedKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "crypto_error", "解包文件密钥失败")
		return
	}
	envelope, err := cryptox.SM2Encrypt(agentCopy.PublicKey, dek)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "crypto_error", "SM2 封装失败")
		return
	}
	auditID := cryptox.RandomHex(16)
	_ = s.store.AddAudit(model.AuditEvent{
		ID:      auditID,
		AgentID: agentCopy.ID, AgentName: agentCopy.Name, Action: "OPEN_GRANT",
		Path: clip(firstNonEmpty(body.Path, record.Path), 500), Result: "success",
		Detail: fmt.Sprintf("已授权解密；申请理由：%s", clip(body.Reason, 200)),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"fileId": record.FileID, "wrappedKey": envelope,
		"name": cryptox.BaseName(record.Path), "auditId": auditID,
	})
}

func (s *Server) handleCommandAck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ScanRequestedAt string `json:"scanRequestedAt"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	_ = s.store.Write(func(db *model.DB) {
		agent := agentFromRequest(r, db)
		if agent != nil && agent.ScanRequestedAt == body.ScanRequestedAt {
			agent.ScanRequestedAt = ""
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- 静态资源 ----------

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "不支持的请求方法")
		return
	}
	upath := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(upath, "/")
	if rel == "" || rel == "." {
		rel = "index.html"
	}
	data, err := fs.ReadFile(s.static, rel)
	if err != nil {
		data, err = fs.ReadFile(s.static, "index.html")
		if err != nil {
			writeError(w, http.StatusNotFound, "not_found", "资源不存在")
			return
		}
		rel = "index.html"
	}
	w.Header().Set("Cache-Control", "no-cache")
	switch path.Ext(rel) {
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case ".js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(data)
}

// ---------- 工具 ----------

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func onlineNow(lastSeen string, now time.Time) bool {
	ts := parseTime(lastSeen)
	return !ts.IsZero() && now.Sub(ts) < onlineWindow
}

func parseTime(v string) time.Time {
	ts, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}
	}
	return ts
}

func normalizeTS(v string) string {
	if ts := parseTime(v); !ts.IsZero() {
		return ts.UTC().Format(time.RFC3339)
	}
	return store.Now()
}

func fallbackTS(v string) string {
	if ts := parseTime(v); !ts.IsZero() {
		return ts.UTC().Format(time.RFC3339)
	}
	return store.Now()
}

func parseInt(v string) int {
	var n int
	_, err := fmt.Sscanf(v, "%d", &n)
	if err != nil {
		return 0
	}
	return n
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// 便于启动日志。
func (s *Server) BootstrapPassword() bool { return s.store.BootstrapPassword }
