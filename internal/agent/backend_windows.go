//go:build windows

package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"secuguard/internal/model"
)

func backendName() string { return "windows-efs" }

func defaultScanInterval() time.Duration { return 60 * time.Second }

var (
	advapi32                    = syscall.NewLazyDLL("advapi32.dll")
	procEncryptFile             = advapi32.NewProc("EncryptFileW")
	procFileEncryptionStatus    = advapi32.NewProc("FileEncryptionStatusW")
	errAuditLogUnavailable      error
	lastAuditLogUnavailableTime time.Time
)

const (
	fileSystemNotSupported = 0
	fileSystemSupported    = 1
	fileEncrypted          = 2
	fileSystemDir          = 3
	fileNotEncrypted       = 4
	fileSystemUnknown      = 5
)

const saclScript = `
$ErrorActionPreference = 'Stop'
$p = $env:SG_PATH
$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$acl = Get-Acl -LiteralPath $p -Audit
$rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid,'ReadData,WriteData,AppendData','ContainerInherit,ObjectInherit','None','Success,Failure')
try { $acl.RemoveAuditRuleSpecific($rule) } catch {}
$acl.AddAuditRule($rule)
Set-Acl -LiteralPath $p -AclObject $acl
Write-Output 'ok'
`

const event4663Script = `
$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$after = [long]$env:SG_AFTER
try {
  $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663} -MaxEvents 400 -ErrorAction Stop
} catch {
  Write-Error $_.Exception.Message
  exit 1
}
$out = @()
foreach ($e in $events) {
  if ($e.RecordId -le $after) { continue }
  $x = [xml]$e.ToXml()
  $d = @{}
  foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  $out += [pscustomobject]@{
    RecordId = [long]$e.RecordId
    Time = $e.TimeCreated.ToUniversalTime().ToString('o')
    ObjectName = [string]$d['ObjectName']
    User = [string]$d['SubjectUserName']
    Process = [string]$d['ProcessName']
    AccessList = [string]$d['AccessList']
    AccessMask = [string]$d['AccessMask']
  }
}
if ($out.Count -eq 0) { '[]' } else { $out | ConvertTo-Json -Depth 3 -Compress }
`

func runPowerShell(script string, env map[string]string) ([]byte, error) {
	encoded := base64.StdEncoding.EncodeToString(utf16LE(script))
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return out, errors.New(msg)
	}
	return out, nil
}

func utf16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		buf[i*2] = byte(u)
		buf[i*2+1] = byte(u >> 8)
	}
	return buf
}

func encryptFileEFS(path string) error {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	r, _, callErr := procEncryptFile.Call(uintptr(unsafe.Pointer(ptr)))
	if r == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return fmt.Errorf("EncryptFile 调用失败")
	}
	return nil
}

func encryptionStatus(path string) (uint32, error) {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var status uint32
	r, _, callErr := procFileEncryptionStatus.Call(uintptr(unsafe.Pointer(ptr)), uintptr(unsafe.Pointer(&status)))
	if r == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return 0, callErr
		}
		return 0, fmt.Errorf("FileEncryptionStatus 调用失败")
	}
	return status, nil
}

func prepareBackend(cfg *Config, queue *AuditQueue) error {
	if cfg.Windows == nil {
		cfg.Windows = &WindowsState{}
	}
	// 开启文件系统审计策略（GUID 子类别与系统语言无关）。
	if err := exec.Command("auditpol.exe", "/set", "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}", "/success:enable", "/failure:enable").Run(); err != nil {
		logf("启用文件系统审计策略失败（需管理员权限）：%v", err)
	}
	for _, root := range cfg.PolicyPaths() {
		if err := os.MkdirAll(root, 0o755); err != nil {
			logf("创建保护目录失败 %s：%v", root, err)
			continue
		}
		if err := encryptFileEFS(root); err != nil {
			logf("目录 EFS 标记失败 %s：%v", root, err)
		}
		if out, err := runPowerShell(saclScript, map[string]string{"SG_PATH": root}); err != nil {
			logf("设置目录审计 SACL 失败 %s（需管理员权限）：%v %s", root, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func scanBackend(cfg *Config, client *Client, queue *AuditQueue) (int, error) {
	if cfg.Policy == nil {
		return 0, nil
	}
	var inventory []FileItem
	count := 0
	for _, root := range cfg.Policy.Paths {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if p != root && (strings.HasPrefix(name, ".") || name == "node_modules") {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || strings.HasPrefix(name, "~$") || strings.HasPrefix(name, ".~") ||
				strings.Contains(name, ".tmp-reenc") || name == "Thumbs.db" || name == "desktop.ini" {
				return nil
			}
			st, err := d.Info()
			if err != nil {
				return nil
			}
			state := "PLAINTEXT"
			status, statusErr := encryptionStatus(p)
			if statusErr == nil && (status == fileEncrypted || status == fileSystemDir) {
				state = "EFS"
			}
			if state == "PLAINTEXT" && cfg.Policy.EncryptNewFiles {
				if err := encryptFileEFS(p); err != nil {
					queue.Add("EFS_APPLY", p, "failed", "EFS 透明加密失败："+err.Error())
				} else {
					state = "EFS"
					queue.Add("EFS_APPLY", p, "success", "已应用 NTFS EFS 透明加密")
				}
			}
			inventory = append(inventory, FileItem{
				Path: p, Size: st.Size(), State: state,
				UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			})
			count++
			return nil
		})
	}
	if err := client.PostFiles(inventory); err != nil {
		return count, err
	}
	return count, nil
}

type event4663 struct {
	RecordID   int64  `json:"RecordId"`
	Time       string `json:"Time"`
	ObjectName string `json:"ObjectName"`
	User       string `json:"User"`
	Process    string `json:"Process"`
	AccessList string `json:"AccessList"`
	AccessMask string `json:"AccessMask"`
}

func collectAuditBackend(cfg *Config, queue *AuditQueue) error {
	if cfg.Policy == nil || len(cfg.Policy.Paths) == 0 {
		return nil
	}
	if cfg.Windows == nil {
		cfg.Windows = &WindowsState{}
	}
	if !lastAuditLogUnavailableTime.IsZero() && time.Since(lastAuditLogUnavailableTime) < 10*time.Minute {
		return nil
	}
	out, err := runPowerShell(event4663Script, map[string]string{
		"SG_AFTER": strconv.FormatInt(cfg.Windows.LastRecordID, 10),
	})
	if err != nil {
		if err != errAuditLogUnavailable {
			errAuditLogUnavailable = err
			lastAuditLogUnavailableTime = time.Now()
		}
		return fmt.Errorf("读取安全日志失败（需管理员权限与文件系统审计策略）：%w", err)
	}
	events, err := parseEventJSON(out)
	if err != nil {
		return err
	}
	paths := protectedPaths(cfg.Policy.Paths)
	for _, ev := range events {
		if ev.RecordID > cfg.Windows.LastRecordID {
			cfg.Windows.LastRecordID = ev.RecordID
		}
		if ev.ObjectName == "" || !isProtected(paths, ev.ObjectName) {
			continue
		}
		procLower := strings.ToLower(ev.Process)
		if strings.Contains(procLower, "secuguard-agent") || strings.Contains(procLower, "powershell.exe") ||
			strings.Contains(procLower, "cipher.exe") {
			continue
		}
		access := strings.ToLower(ev.AccessList + " " + ev.AccessMask)
		action := "FILE_READ"
		write := strings.Contains(access, "%%4417") || strings.Contains(access, "%%4418") || strings.Contains(access, "write")
		if write && cfg.Policy.AuditWrite {
			action = "FILE_WRITE"
		} else if !write && !cfg.Policy.AuditRead {
			continue
		}
		queue.AddEvent(model.AuditEvent{
			Action:  action,
			Path:    ev.ObjectName,
			Process: ev.Process,
			User:    ev.User,
			Result:  "success",
			Detail:  fmt.Sprintf("Windows 安全日志 4663；RecordId=%d；Access=%s", ev.RecordID, strings.TrimSpace(ev.AccessList)),
			TS:      ev.Time,
		})
	}
	return nil
}

func parseEventJSON(raw []byte) ([]event4663, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "[]" {
		return nil, nil
	}
	if raw[0] == '{' {
		var single event4663
		if err := json.Unmarshal(raw, &single); err != nil {
			return nil, err
		}
		return []event4663{single}, nil
	}
	var list []event4663
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func protectedPaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		normalized := strings.ToLower(strings.ReplaceAll(filepath.Clean(p), "/", `\`))
		out = append(out, normalized)
	}
	return out
}

func isProtected(paths []string, objectName string) bool {
	obj := strings.ToLower(strings.ReplaceAll(objectName, "/", `\`))
	for _, p := range paths {
		if obj == p || strings.HasPrefix(obj, strings.TrimRight(p, `\`)+`\`) {
			return true
		}
	}
	return false
}

func openDocument(cfg *Config, filePath string, view bool, reason string) error {
	return errors.New("Windows 终端由 NTFS EFS 透明解密，无需手动打开；请直接双击受控文档")
}
