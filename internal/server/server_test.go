package server_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"secuguard/internal/cryptox"
	"secuguard/internal/server"
)

type apiClient struct {
	t     *testing.T
	base  string
	token string
}

func newAPI(t *testing.T, base string) *apiClient { return &apiClient{t: t, base: base} }

func (c *apiClient) do(method, path string, body any, agentID, agentKey string) (int, map[string]any) {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if agentID != "" {
		req.Header.Set("X-Agent-Id", agentID)
		req.Header.Set("X-Agent-Key", agentKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func setupServer(t *testing.T) (*apiClient, string) {
	t.Helper()
	t.Setenv("ADMIN_PASSWORD", "")
	dir := t.TempDir()
	app, err := server.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(app.Handler())
	t.Cleanup(ts.Close)
	return newAPI(t, ts.URL), ts.URL
}

func TestAuthAndPolicyFlow(t *testing.T) {
	api, _ := setupServer(t)

	status, _ := api.do(http.MethodPost, "/api/admin/login", map[string]string{"username": "admin", "password": "wrong"}, "", "")
	if status != http.StatusUnauthorized {
		t.Fatalf("错误密码应返回 401，实际 %d", status)
	}

	status, login := api.do(http.MethodPost, "/api/admin/login", map[string]string{"username": "admin", "password": "admin123"}, "", "")
	if status != http.StatusOK {
		t.Fatalf("登录失败：%d %v", status, login)
	}
	api.token = login["token"].(string)

	status, tok := api.do(http.MethodPost, "/api/admin/enroll-tokens", map[string]string{"name": "测试批次"}, "", "")
	if status != http.StatusOK {
		t.Fatalf("创建令牌失败：%d %v", status, tok)
	}
	token := tok["token"].(map[string]any)["token"].(string)

	priv, pub, err := cryptox.GenerateSM2Key()
	if err != nil {
		t.Fatal(err)
	}
	status, enroll := api.do(http.MethodPost, "/api/agent/enroll", map[string]any{
		"token": token, "name": "MAC-TEST", "hostname": "mac-test", "os": "darwin",
		"version": "0.1.0", "backend": "container", "publicKey": pub,
	}, "", "")
	if status != http.StatusOK {
		t.Fatalf("终端接入失败：%d %v", status, enroll)
	}
	agentID := enroll["agentId"].(string)
	agentKey := enroll["agentKey"].(string)

	docs := filepath.Join(t.TempDir(), "docs")
	if err := os.MkdirAll(docs, 0o700); err != nil {
		t.Fatal(err)
	}
	status, pol := api.do(http.MethodPut, "/api/admin/policy", map[string]any{
		"paths": []string{docs}, "allowDecrypt": true,
	}, "", "")
	if status != http.StatusOK {
		t.Fatalf("更新策略失败：%d %v", status, pol)
	}
	v1 := pol["policy"].(map[string]any)["version"].(float64)
	if v1 < 2 {
		t.Fatalf("策略版本应递增，实际 %v", v1)
	}

	status, hb := api.do(http.MethodPost, "/api/agent/heartbeat", map[string]any{
		"hostname": "mac-test", "os": "darwin", "version": "0.1.0", "backend": "container",
		"policyVersion": int(v1), "fileCount": 0,
	}, agentID, agentKey)
	if status != http.StatusOK {
		t.Fatalf("心跳失败：%d %v", status, hb)
	}

	plainPath := filepath.Join(docs, "合同.txt")
	if err := os.WriteFile(plainPath, []byte("国密测试内容"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, keyResp := api.do(http.MethodPost, "/api/agent/file-key", map[string]any{
		"path": plainPath, "size": 18,
	}, agentID, agentKey)
	if status != http.StatusOK {
		t.Fatalf("申请文件密钥失败：%d %v", status, keyResp)
	}
	fileID := keyResp["fileId"].(string)
	wrapped := keyResp["wrappedKey"].(string)
	dek, err := cryptox.SM2Decrypt(priv, wrapped)
	if err != nil {
		t.Fatalf("SM2 解封失败：%v", err)
	}
	if len(dek) != 32 {
		t.Fatalf("DEK 长度异常：%d", len(dek))
	}

	containerPath := plainPath + ".sgc"
	if _, err := cryptox.EncryptFile(plainPath, containerPath, dek, fileID); err != nil {
		t.Fatal(err)
	}

	status, grant := api.do(http.MethodPost, "/api/agent/open", map[string]any{
		"fileId": fileID, "path": containerPath, "reason": "单元测试",
	}, agentID, agentKey)
	if status != http.StatusOK {
		t.Fatalf("授权打开失败：%d %v", status, grant)
	}
	outDEK, err := cryptox.SM2Decrypt(priv, grant["wrappedKey"].(string))
	if err != nil || base64.StdEncoding.EncodeToString(outDEK) != base64.StdEncoding.EncodeToString(dek) {
		t.Fatalf("授权返回的 DEK 不一致：%v", err)
	}

	api.do(http.MethodPut, "/api/admin/policy", map[string]any{"allowDecrypt": false}, "", "")
	status, denied := api.do(http.MethodPost, "/api/agent/open", map[string]any{
		"fileId": fileID, "path": containerPath,
	}, agentID, agentKey)
	if status != http.StatusForbidden {
		t.Fatalf("禁止解密后应返回 403，实际 %d %v", status, denied)
	}

	status, _ = api.do(http.MethodPost, "/api/agent/audit", map[string]any{
		"events": []map[string]any{{"action": "ENCRYPT", "path": containerPath, "result": "success", "detail": "测试"}},
	}, agentID, agentKey)
	if status != http.StatusOK {
		t.Fatalf("上报审计失败：%d", status)
	}
	status, audit := api.do(http.MethodGet, "/api/admin/audit?limit=50", nil, "", "")
	if status != http.StatusOK || audit["total"].(float64) < 3 {
		t.Fatalf("审计列表异常：%d %v", status, audit)
	}

	status, _ = api.do(http.MethodPost, "/api/agent/files", map[string]any{
		"files": []map[string]any{{"path": containerPath, "size": 100, "state": "ENCRYPTED", "digest": "abc"}},
	}, agentID, agentKey)
	if status != http.StatusOK {
		t.Fatalf("上报文件失败：%d", status)
	}
	status, overview := api.do(http.MethodGet, "/api/admin/overview", nil, "", "")
	if status != http.StatusOK {
		t.Fatalf("概览失败：%d", status)
	}
	if overview["files"].(map[string]any)["total"].(float64) != 1 {
		t.Fatalf("文件统计异常：%v", overview["files"])
	}
}
