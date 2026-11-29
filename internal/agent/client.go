package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"secuguard/internal/model"
)

// APIError 表示服务端返回的业务错误。
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return e.Code
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// Client 是终端 API 客户端。
type Client struct {
	BaseURL  string
	AgentID  string
	AgentKey string
	HTTP     *http.Client
}

// NewClient 创建客户端。
func NewClient(cfg *Config) *Client {
	return &Client{
		BaseURL:  strings.TrimRight(cfg.Server, "/"),
		AgentID:  cfg.AgentID,
		AgentKey: cfg.AgentKey,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) do(method, apiPath string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.BaseURL+apiPath, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.AgentID != "" {
		req.Header.Set("X-Agent-Id", c.AgentID)
	}
	if c.AgentKey != "" {
		req.Header.Set("X-Agent-Key", c.AgentKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接服务端：%w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		return &APIError{Status: resp.StatusCode, Code: e.Error, Message: e.Message}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// EnrollRequest 是终端注册请求。
type EnrollRequest struct {
	Token     string `json:"token"`
	Name      string `json:"name"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Version   string `json:"version"`
	Backend   string `json:"backend"`
	PublicKey string `json:"publicKey"`
}

// EnrollResponse 是终端注册结果。
type EnrollResponse struct {
	AgentID   string       `json:"agentId"`
	AgentKey  string       `json:"agentKey"`
	AgentName string       `json:"agentName"`
	Policy    model.Policy `json:"policy"`
}

// HeartbeatRequest 是心跳请求。
type HeartbeatRequest struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	Version       string `json:"version"`
	Backend       string `json:"backend"`
	PolicyVersion int    `json:"policyVersion"`
	FileCount     int    `json:"fileCount"`
}

// HeartbeatResponse 是心跳结果。
type HeartbeatResponse struct {
	ServerTime      string       `json:"serverTime"`
	Policy          model.Policy `json:"policy"`
	ScanRequestedAt string       `json:"scanRequestedAt"`
}

// KeyResponse 是文件密钥/打开授权响应（DEK 已用终端 SM2 公钥封装）。
type KeyResponse struct {
	FileID     string `json:"fileId"`
	WrappedKey string `json:"wrappedKey"`
	Algorithm  string `json:"algorithm"`
	Name       string `json:"name"`
	AuditID    string `json:"auditId"`
}

// FileItem 是文件清单项。
type FileItem struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	State     string `json:"state"`
	Digest    string `json:"digest,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// Enroll 调用接入接口（无需终端密钥）。
func (c *Client) Enroll(req EnrollRequest) (*EnrollResponse, error) {
	c.AgentID, c.AgentKey = "", ""
	var out EnrollResponse
	if err := c.do(http.MethodPost, "/api/agent/enroll", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Heartbeat 上报心跳并拉取策略。
func (c *Client) Heartbeat(req HeartbeatRequest) (*HeartbeatResponse, error) {
	var out HeartbeatResponse
	if err := c.do(http.MethodPost, "/api/agent/heartbeat", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PostAudit 上报审计事件。
func (c *Client) PostAudit(events []model.AuditEvent) error {
	return c.do(http.MethodPost, "/api/agent/audit", map[string]any{"events": events}, nil)
}

// PostFiles 上报文件清单。
func (c *Client) PostFiles(files []FileItem) error {
	if len(files) == 0 {
		return nil
	}
	return c.do(http.MethodPost, "/api/agent/files", map[string]any{"files": files}, nil)
}

// RequestFileKey 申请文档加密密钥。
func (c *Client) RequestFileKey(filePath string, size int64) (*KeyResponse, error) {
	var out KeyResponse
	if err := c.do(http.MethodPost, "/api/agent/file-key", map[string]any{"path": filePath, "size": size}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RequestOpen 申请文档解密授权。status 为 HTTP 状态码。
func (c *Client) RequestOpen(fileID, filePath, reason string) (*KeyResponse, int, error) {
	var out KeyResponse
	err := c.do(http.MethodPost, "/api/agent/open", map[string]any{
		"fileId": fileID, "path": filePath, "reason": reason,
	}, &out)
	if err != nil {
		if apiErr, ok := err.(*APIError); ok {
			return nil, apiErr.Status, err
		}
		return nil, 0, err
	}
	return &out, http.StatusOK, nil
}

// AckScan 确认扫描指令。
func (c *Client) AckScan(scanRequestedAt string) error {
	return c.do(http.MethodPost, "/api/agent/command-ack", map[string]any{"scanRequestedAt": scanRequestedAt}, nil)
}
