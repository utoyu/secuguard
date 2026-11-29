//go:build windows

package agent

import (
	"strconv"
	"strings"
	"testing"

	"secuguard/internal/model"
)

const testDocsDir = `C:\Users\UtoYu\Documents\Trae-CN\temp_20261129_01\secuguard\.verify\docs`

// realEvents 是 2026-11-29 管理员验证脚本在 Windows 11 26300 上采集的真实 4663 记录。
func realEvents() []event4663 {
	probe := testDocsDir + `\audit-probe-104946.txt`
	return []event4663{
		{RecordID: 221598, ObjectName: probe, Process: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, User: "UtoYu", AccessList: "%%4416", AccessMask: "0x1"},
		{RecordID: 221599, ObjectName: probe, Process: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, User: "UtoYu", AccessList: "%%4417\n\t\t%%4418", AccessMask: "0x6"},
		{RecordID: 221600, ObjectName: probe, Process: `C:\Windows\System32\certutil.exe`, User: "UtoYu", AccessList: "%%4416", AccessMask: "0x1"},
		{RecordID: 221601, ObjectName: probe, Process: `C:\Users\UtoYu\Documents\Trae-CN\temp_20261129_01\secuguard\.verify\bin\filewriter.exe`, User: "UtoYu", AccessList: "%%4418", AccessMask: "0x4"},
	}
}

func realPolicy() *model.Policy {
	return &model.Policy{
		Version: 5, Paths: []string{testDocsDir},
		EncryptNewFiles: true, AuditRead: true, AuditWrite: true, AllowDecrypt: true,
	}
}

func TestFilterAuditEventsRealRecords(t *testing.T) {
	policy := realPolicy()
	got := filterAuditEvents(realEvents(), policy, protectedPaths(policy.Paths))
	if len(got) != 4 {
		t.Fatalf("want 4 events (powershell must no longer be filtered), got %d", len(got))
	}
	want := map[int64]string{221598: "FILE_READ", 221599: "FILE_WRITE", 221600: "FILE_READ", 221601: "FILE_WRITE"}
	for _, ev := range got {
		if !strings.Contains(ev.Detail, "RecordId=") {
			t.Fatalf("detail missing RecordId: %s", ev.Detail)
		}
		var rid int64
		v, ok := recordIDFromDetail(ev.Detail)
		if !ok {
			t.Fatalf("parse RecordId from %q", ev.Detail)
		}
		rid = v
		if want[rid] != ev.Action {
			t.Errorf("RecordId %d: want %s, got %s", rid, want[rid], ev.Action)
		}
	}
}

func TestFilterAuditEventsSkipsNoise(t *testing.T) {
	policy := realPolicy()
	events := []event4663{
		{RecordID: 1, ObjectName: testDocsDir, Process: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, AccessList: "%%4423", AccessMask: "0x80"},
		{RecordID: 2, ObjectName: testDocsDir + `\a.txt`, Process: `C:\Tools\secuguard-agent.exe`, AccessList: "%%4418", AccessMask: "0x4"},
		{RecordID: 3, ObjectName: testDocsDir + `\a.txt`, Process: `C:\Windows\System32\cipher.exe`, AccessList: "%%4418", AccessMask: "0x4"},
		{RecordID: 4, ObjectName: `C:\Windows\notepad.exe`, Process: `C:\Windows\notepad.exe`, AccessList: "%%4416", AccessMask: "0x1"},
	}
	if got := filterAuditEvents(events, policy, protectedPaths(policy.Paths)); len(got) != 0 {
		t.Fatalf("want 0 events for root dir / agent / cipher / unprotected path, got %d: %+v", len(got), got)
	}
}

func TestFilterAuditEventsHonorsSwitches(t *testing.T) {
	events := realEvents()
	paths := protectedPaths(realPolicy().Paths)

	noWrite := realPolicy()
	noWrite.AuditWrite = false
	for _, ev := range filterAuditEvents(events, noWrite, paths) {
		if ev.Action == "FILE_WRITE" {
			t.Fatalf("AuditWrite=false must not report FILE_WRITE: %+v", ev)
		}
	}

	noRead := realPolicy()
	noRead.AuditRead = false
	for _, ev := range filterAuditEvents(events, noRead, paths) {
		if ev.Action == "FILE_READ" {
			t.Fatalf("AuditRead=false must not report FILE_READ: %+v", ev)
		}
	}
}

func TestWriteAccessByMask(t *testing.T) {
	cases := []struct {
		mask, list string
		want       bool
	}{
		{"0x4", "%%4418", true},
		{"0x6", "%%4417 %%4418", true},
		{"0x2", "%%4417", true},
		{"0x1", "%%4416", false},
		{"0x80", "%%4423", false},
		{"0x0", "%%4418", true}, // 掩码无效时回落令牌
		{"", "%%4418", true},
		{"", "读取数据", false},
	}
	for _, c := range cases {
		if got := writeAccess(c.mask, c.list); got != c.want {
			t.Errorf("writeAccess(%q, %q)=%v want %v", c.mask, c.list, got, c.want)
		}
	}
}

func TestDescribeAccess(t *testing.T) {
	if got := describeAccess("%%4416"); got != "读取数据" {
		t.Errorf("got %q", got)
	}
	if got := describeAccess("%%4417\n\t%%4418"); got != "写入数据、追加数据" {
		t.Errorf("got %q", got)
	}
	if got := describeAccess(""); got != "未知" {
		t.Errorf("got %q", got)
	}
}

func TestIsPolicyRoot(t *testing.T) {
	paths := protectedPaths([]string{testDocsDir})
	if !isPolicyRoot(paths, strings.ToUpper(testDocsDir+`\`)) {
		t.Fatal("root dir with trailing slash should match")
	}
	if isPolicyRoot(paths, testDocsDir+`\a.txt`) {
		t.Fatal("child file must not match root")
	}
}

func recordIDFromDetail(detail string) (int64, bool) {
	const key = "RecordId="
	idx := strings.Index(detail, key)
	if idx < 0 {
		return 0, false
	}
	rest := detail[idx+len(key):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	v, err := strconv.ParseInt(rest[:end], 10, 64)
	return v, err == nil
}

func TestEncryptedOnDiskProbe(t *testing.T) {
	// 该测试依赖真实文件；仅在本机文件存在时验证属性读取。
	path := testDocsDir + `\plain-a.txt`
	enc, err := encryptedOnDisk(path)
	if err != nil {
		t.Skipf("skip: %v", err)
	}
	if !enc {
		t.Logf("warning: %s is not encrypted on disk", path)
	}
}
