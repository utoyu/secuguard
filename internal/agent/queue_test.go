package agent

import (
	"path/filepath"
	"testing"

	"secuguard/internal/model"
)

func TestAuditQueuePersistAndCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit-queue.json")
	q := NewAuditQueue(nil, path)
	q.AddEvent(model.AuditEvent{
		Action: "FILE_WRITE",
		Path:   `C:\protected\a.txt`,
		Detail: "Windows 安全日志 4663；RecordId=221630；Access=写入数据；AccessMask=0x4",
	})
	q.AddEvent(model.AuditEvent{Action: "POLICY_APPLY", Detail: "策略 v6 生效"})
	if err := q.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got := q.MaxRecordID(); got != 221630 {
		t.Fatalf("MaxRecordID=%d want 221630", got)
	}

	reloaded := NewAuditQueue(nil, path)
	if reloaded.Len() != 2 {
		t.Fatalf("reloaded len=%d want 2", reloaded.Len())
	}
	if got := reloaded.MaxRecordID(); got != 221630 {
		t.Fatalf("reloaded MaxRecordID=%d want 221630", got)
	}
}

func TestAuditQueueCapKeepsNewest(t *testing.T) {
	q := NewAuditQueue(nil, "")
	for i := 0; i < maxQueuedEvents+50; i++ {
		q.AddEvent(model.AuditEvent{Action: "X", Detail: "d"})
	}
	if q.Len() != maxQueuedEvents {
		t.Fatalf("len=%d want %d", q.Len(), maxQueuedEvents)
	}
}
