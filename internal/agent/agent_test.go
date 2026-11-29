//go:build !windows

package agent_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"secuguard/internal/agent"
	"secuguard/internal/cryptox"
	"secuguard/internal/server"
)

func adminRequest(t *testing.T, token, method, url string, body any) map[string]any {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func TestPortableAgentEndToEnd(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "")
	app, err := server.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(app.Handler())
	defer ts.Close()

	login := adminRequest(t, "", http.MethodPost, ts.URL+"/api/admin/login",
		map[string]string{"username": "admin", "password": "admin123"})
	token := login["token"].(string)

	tokResp := adminRequest(t, token, http.MethodPost, ts.URL+"/api/admin/enroll-tokens",
		map[string]string{"name": "E2E"})
	enrollToken := tokResp["token"].(map[string]any)["token"].(string)

	docs := filepath.Join(t.TempDir(), "docs")
	if err := os.MkdirAll(docs, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("SecuGuard 端到端测试文档\n国密 SM4 + SM3\n")
	plainPath := filepath.Join(docs, "报价单.txt")
	if err := os.WriteFile(plainPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	adminRequest(t, token, http.MethodPut, ts.URL+"/api/admin/policy", map[string]any{
		"paths": []string{docs}, "allowDecrypt": true,
	})

	cfgPath := filepath.Join(t.TempDir(), "agent.json")
	if err := agent.Enroll(agent.EnrollOptions{
		Server: ts.URL, Token: enrollToken, Name: "MAC-E2E", ConfigPath: cfgPath,
	}); err != nil {
		t.Fatalf("接入失败：%v", err)
	}
	if err := agent.Run(agent.RunOptions{ConfigPath: cfgPath, Once: true}); err != nil {
		t.Fatalf("运行失败：%v", err)
	}

	if _, err := os.Stat(plainPath); !os.IsNotExist(err) {
		t.Fatal("扫描后明文应被加密并移除")
	}
	containerPath := plainPath + ".sgc"
	if _, err := os.Stat(containerPath); err != nil {
		t.Fatalf("未生成加密容器：%v", err)
	}

	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	client := agent.NewClient(cfg)
	header, err := cryptox.ReadContainerHeader(containerPath)
	if err != nil {
		t.Fatal(err)
	}
	grant, status, err := client.RequestOpen(header.FileID, containerPath, "端到端验证")
	if err != nil || status != http.StatusOK {
		t.Fatalf("申请打开失败：%d %v", status, err)
	}
	dek, err := cryptox.SM2Decrypt(cfg.SM2PrivateKey, grant.WrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "out.txt")
	if _, err := cryptox.DecryptFile(containerPath, outPath, dek); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(outPath)
	if !bytes.Equal(got, content) {
		t.Fatalf("解密内容不一致：%q", got)
	}

	adminRequest(t, token, http.MethodPut, ts.URL+"/api/admin/policy", map[string]any{"allowDecrypt": false})
	err = agent.Open(agent.OpenOptions{ConfigPath: cfgPath, File: containerPath, View: true, Reason: "策略拒绝验证"})
	var denied *agent.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("策略禁止解密时应返回 DeniedError，实际：%v", err)
	}

	audit := adminRequest(t, token, http.MethodGet, ts.URL+"/api/admin/audit?limit=100", nil)
	items := audit["items"].([]any)
	foundEncrypt, foundDeny := false, false
	for _, item := range items {
		ev := item.(map[string]any)
		switch ev["action"] {
		case "ENCRYPT":
			foundEncrypt = true
		case "OPEN_DENY":
			foundDeny = true
		}
	}
	if !foundEncrypt || !foundDeny {
		t.Fatalf("审计缺少关键事件：encrypt=%v deny=%v", foundEncrypt, foundDeny)
	}
}
