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
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procEncryptFile             = advapi32.NewProc("EncryptFileW")
	procDecryptFile             = advapi32.NewProc("DecryptFileW")
	procFileEncryptionStatus    = advapi32.NewProc("FileEncryptionStatusW")
	procGetFileAttributes       = kernel32.NewProc("GetFileAttributesW")
	procConvertStringSidToSid   = advapi32.NewProc("ConvertStringSidToSidW")
	procInitializeAcl           = advapi32.NewProc("InitializeAcl")
	procAddAuditAccessAceEx     = advapi32.NewProc("AddAuditAccessAceEx")
	procSetNamedSecurityInfo    = advapi32.NewProc("SetNamedSecurityInfoW")
	procLocalFree               = kernel32.NewProc("LocalFree")
	procOpenProcessToken        = advapi32.NewProc("OpenProcessToken")
	procLookupPrivilegeValue    = advapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges   = advapi32.NewProc("AdjustTokenPrivileges")
	procCloseHandle             = kernel32.NewProc("CloseHandle")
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

const (
	fileAttributeEncrypted = 0x4000
	invalidFileAttributes  = 0xFFFFFFFF
)

const (
	seFileObject            = 1
	saclSecurityInformation = 0x00000008
	aclRevision             = 2
	objectInheritAce        = 0x1
	containerInheritAce     = 0x2
	auditAccessMask         = 0x1 | 0x2 | 0x4 // FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA
)

// aclHeader 对应 Win32 ACL 结构，仅用于计算大小与传给 advapi32。
type aclHeader struct {
	AclRevision byte
	Sbz1        byte
	AclSize     uint16
	AceCount    uint16
	Sbz2        uint16
}

// setAuditSACL 在进程内为目录设置 Everyone 的 Success+Failure 审计 SACL。
// 设置 SACL 需要启用 SeSecurityPrivilege（管理员令牌默认持有但未启用）。
func setAuditSACL(path string) error {
	return withSecurityPrivilege(func() error { return applyAuditSACL(path) })
}

const (
	tokenAdjustPrivileges = 0x0020
	tokenQuery            = 0x0008
	sePrivilegeEnabled    = 0x00000002
	errorNotAllAssigned   = syscall.Errno(1300)
)

type luid struct {
	LowPart  uint32
	HighPart int32
}

type tokenPrivilege struct {
	Luid       luid
	Attributes uint32
}

type tokenPrivileges struct {
	PrivilegeCount uint32
	Privileges     [1]tokenPrivilege
}

// withSecurityPrivilege 临时启用 SeSecurityPrivilege 执行 fn，结束后恢复。
func withSecurityPrivilege(fn func() error) error {
	curProc, _ := syscall.GetCurrentProcess()
	var h syscall.Handle
	r, _, callErr := procOpenProcessToken.Call(
		uintptr(curProc), tokenAdjustPrivileges|tokenQuery, uintptr(unsafe.Pointer(&h)))
	if r == 0 {
		return callErr
	}
	defer procCloseHandle.Call(uintptr(h))

	namePtr, err := syscall.UTF16PtrFromString("SeSecurityPrivilege")
	if err != nil {
		return err
	}
	var privLuid luid
	if r, _, callErr = procLookupPrivilegeValue.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&privLuid))); r == 0 {
		return callErr
	}
	enable := tokenPrivileges{PrivilegeCount: 1, Privileges: [1]tokenPrivilege{{Luid: privLuid, Attributes: sePrivilegeEnabled}}}
	if r, _, callErr = procAdjustTokenPrivileges.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&enable)), 0, 0, 0); r == 0 {
		return callErr
	}
	if callErr == errorNotAllAssigned {
		return fmt.Errorf("当前登录令牌不持有 SeSecurityPrivilege：%w", callErr)
	}
	restore := tokenPrivileges{PrivilegeCount: 1, Privileges: [1]tokenPrivilege{{Luid: privLuid}}}
	defer procAdjustTokenPrivileges.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&restore)), 0, 0, 0)
	return fn()
}

func applyAuditSACL(path string) error {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sidStr, err := syscall.UTF16PtrFromString("S-1-1-0")
	if err != nil {
		return err
	}
	var sid *byte
	r, _, callErr := procConvertStringSidToSid.Call(uintptr(unsafe.Pointer(sidStr)), uintptr(unsafe.Pointer(&sid)))
	if r == 0 {
		return callErr
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(sid)))

	// SID 长度：8 字节头 + 4 字节 * 子权威数量。
	subCount := *(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(sid)) + 1))
	sidLen := uintptr(8 + 4*uintptr(subCount))
	aclSize := uintptr(unsafe.Sizeof(aclHeader{})) + 8 + sidLen
	buf := make([]byte, aclSize)
	acl := (*aclHeader)(unsafe.Pointer(&buf[0]))

	if r, _, callErr = procInitializeAcl.Call(uintptr(unsafe.Pointer(acl)), aclSize, aclRevision); r == 0 {
		return callErr
	}
	if r, _, callErr = procAddAuditAccessAceEx.Call(
		uintptr(unsafe.Pointer(acl)), aclRevision, objectInheritAce|containerInheritAce,
		auditAccessMask, uintptr(unsafe.Pointer(sid)), 1, 1); r == 0 {
		return callErr
	}
	ret, _, _ := procSetNamedSecurityInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)), seFileObject, saclSecurityInformation,
		0, 0, 0, uintptr(unsafe.Pointer(acl)))
	if ret != 0 {
		return syscall.Errno(ret)
	}
	return nil
}

const event4663Script = `
$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$after = [long]$env:SG_AFTER
$page = 400
if ($env:SG_PAGE) { $page = [int]$env:SG_PAGE }
$events = @()
# 按 EventRecordID 升序取下一页。注：本机 Get-WinEvent -FilterXPath 报
# "The array bounds are invalid"，改用等价的 FilterXml 查询。
$query = '<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID=4663) and (EventRecordID &gt; ' + $after + ')]]</Select></Query></QueryList>'
try {
  $events = @(Get-WinEvent -FilterXml $query -Oldest -MaxEvents $page -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $_.Exception.Message -match 'No events|未找到|找不到') {
    $events = @()
  } else {
    Write-Error $_.Exception.Message
    exit 1
  }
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

// encryptedOnDisk 通过 FILE_ATTRIBUTE_ENCRYPTED 判断落盘加密状态。
// FileEncryptionStatusW 在部分 Windows 版本上对已加密文件只返回 FILE_SUPPORTS_ENCRYPTION(1)，
// 无法区分明文与已加密，因此以属性位为主判定，状态码仅作兜底。
func encryptedOnDisk(path string) (bool, error) {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attrs, _, callErr := procGetFileAttributes.Call(uintptr(unsafe.Pointer(ptr)))
	if uint32(attrs) == invalidFileAttributes {
		if callErr != nil && callErr != syscall.Errno(0) {
			return false, callErr
		}
		return false, fmt.Errorf("GetFileAttributes 调用失败")
	}
	return uint32(attrs)&fileAttributeEncrypted != 0, nil
}

func decryptFileEFS(path string) error {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	r, _, callErr := procDecryptFile.Call(uintptr(unsafe.Pointer(ptr)))
	if r == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return fmt.Errorf("DecryptFile 调用失败")
	}
	return nil
}

func prepareBackend(cfg *Config, queue *AuditQueue) error {
	if cfg.Windows == nil {
		cfg.Windows = &WindowsState{}
	}
	// 开启文件系统审计策略（GUID 子类别与系统语言无关）。
	if err := exec.Command("auditpol.exe", "/set", "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}", "/success:enable", "/failure:enable").Run(); err != nil {
		logf("启用文件系统审计策略失败（需管理员权限）：%v", err)
	}
	encryptNew := true
	if cfg.Policy != nil {
		encryptNew = cfg.Policy.EncryptNewFiles
	}
	for _, root := range cfg.PolicyPaths() {
		if err := os.MkdirAll(root, 0o755); err != nil {
			logf("创建保护目录失败 %s：%v", root, err)
			continue
		}
		encrypted, _ := encryptedOnDisk(root)
		if encryptNew && !encrypted {
			if err := encryptFileEFS(root); err != nil {
				logf("目录 EFS 标记失败 %s：%v", root, err)
			}
		}
		// EFS 目录继承会绕过“只加密新增文件”开关：关闭时需要去掉目录加密标记，
		// 已加密的历史文件保持加密，此后新建文件为明文。
		if !encryptNew && encrypted {
			if err := decryptFileEFS(root); err != nil {
				logf("目录 EFS 取消标记失败 %s：%v", root, err)
			}
		}
		if err := setAuditSACL(root); err != nil {
			logf("设置目录审计 SACL 失败 %s（需管理员权限）：%v", root, err)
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
			if enc, encErr := encryptedOnDisk(p); encErr == nil && enc {
				state = "EFS"
			} else if status, statusErr := encryptionStatus(p); statusErr == nil && (status == fileEncrypted || status == fileSystemDir) {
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

const (
	auditPageSize         = 400
	maxAuditPagesPerCycle = 20
)

// collectAuditBackend 分页追赶 4663 事件，返回本次可确认的游标。
// 游标只在批量上报成功后由调用方推进并落盘，避免上报失败时丢事件。
func collectAuditBackend(cfg *Config, queue *AuditQueue) (int64, error) {
	if cfg.Windows == nil {
		cfg.Windows = &WindowsState{}
	}
	cursor := cfg.Windows.LastRecordID
	if cfg.Policy == nil || len(cfg.Policy.Paths) == 0 {
		return cursor, nil
	}
	if !lastAuditLogUnavailableTime.IsZero() && time.Since(lastAuditLogUnavailableTime) < 10*time.Minute {
		return cursor, nil
	}
	// 读取起点取“已确认游标 / 待确认游标 / 队列中最大 RecordId”的最大值，避免重启后重复采集。
	after := cursor
	if cfg.Windows.PendingRecordID > after {
		after = cfg.Windows.PendingRecordID
	}
	if qmax := queue.MaxRecordID(); qmax > after {
		after = qmax
	}
	var events []event4663
	for page := 0; page < maxAuditPagesPerCycle; page++ {
		out, err := runPowerShell(event4663Script, map[string]string{
			"SG_AFTER": strconv.FormatInt(after, 10),
			"SG_PAGE":  strconv.Itoa(auditPageSize),
		})
		if err != nil {
			if err != errAuditLogUnavailable {
				errAuditLogUnavailable = err
				lastAuditLogUnavailableTime = time.Now()
			}
			return cursor, fmt.Errorf("读取安全日志失败（需管理员权限与文件系统审计策略）：%w", err)
		}
		batch, err := parseEventJSON(out)
		if err != nil {
			return cursor, err
		}
		if len(batch) == 0 {
			break
		}
		events = append(events, batch...)
		newest := after
		for _, ev := range batch {
			if ev.RecordID > newest {
				newest = ev.RecordID
			}
		}
		if newest <= after {
			break
		}
		after = newest
		if len(batch) < auditPageSize {
			break
		}
	}
	paths := protectedPaths(cfg.Policy.Paths)
	for _, ev := range filterAuditEvents(events, cfg.Policy, paths) {
		queue.AddEvent(ev)
	}
	if len(events) > 0 {
		cfg.Windows.PendingRecordID = after
	}
	return after, nil
}

// filterAuditEvents 把原始 4663 事件过滤并归类，保持纯函数以便回归测试。
func filterAuditEvents(events []event4663, policy *model.Policy, paths []string) []model.AuditEvent {
	out := make([]model.AuditEvent, 0, len(events))
	for _, ev := range events {
		if ev.ObjectName == "" || !isProtected(paths, ev.ObjectName) {
			continue
		}
		// 策略根目录对象本身只产生 SACL/属性访问噪声，不记录。
		if isPolicyRoot(paths, ev.ObjectName) {
			continue
		}
		procLower := strings.ToLower(ev.Process)
		// 只排除代理自身与代理调用的 cipher.exe；不再按 powershell.exe 过滤，
		// 否则用户用 PowerShell 读写受控文档会形成审计盲区。
		if strings.Contains(procLower, "secuguard-agent") || strings.Contains(procLower, "cipher.exe") {
			continue
		}
		isWrite := writeAccess(ev.AccessMask, ev.AccessList)
		action := "FILE_READ"
		if isWrite {
			if !policy.AuditWrite {
				continue
			}
			action = "FILE_WRITE"
		} else if !policy.AuditRead {
			continue
		}
		out = append(out, model.AuditEvent{
			Action:  action,
			Path:    ev.ObjectName,
			Process: ev.Process,
			User:    ev.User,
			Result:  "success",
			Detail: fmt.Sprintf("Windows 安全日志 4663；RecordId=%d；Access=%s；AccessMask=%s",
				ev.RecordID, describeAccess(ev.AccessList), strings.TrimSpace(ev.AccessMask)),
			TS: ev.Time,
		})
	}
	return out
}

// writeAccess 以 AccessMask 位为主判定写操作（0x2 WriteData / 0x4 AppendData），
// AccessList 令牌仅作兼容兜底。
func writeAccess(mask, accessList string) bool {
	if bits, ok := parseAccessMask(mask); ok && bits != 0 {
		return bits&0x6 != 0
	}
	access := strings.ToLower(accessList)
	return strings.Contains(access, "%%4417") || strings.Contains(access, "%%4418") || strings.Contains(access, "write")
}

func parseAccessMask(mask string) (uint32, bool) {
	s := strings.TrimSpace(strings.ToLower(mask))
	if s == "" {
		return 0, false
	}
	s = strings.TrimPrefix(s, "0x")
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

var accessTokenNames = map[string]string{
	"%%4416": "读取数据",
	"%%4417": "写入数据",
	"%%4418": "追加数据",
	"%%4419": "读取扩展属性",
	"%%4420": "写入扩展属性",
	"%%4421": "执行",
	"%%4422": "删除子项",
	"%%4423": "读取属性",
	"%%4424": "写入属性",
	"%%4425": "删除",
	"%%4426": "读取权限",
	"%%4427": "修改权限",
	"%%4428": "修改所有者",
	"%%4429": "同步",
}

// describeAccess 把 4663 的 %%NNNN 访问令牌映射为可读文案。
func describeAccess(accessList string) string {
	parts := strings.Fields(accessList)
	if len(parts) == 0 {
		return "未知"
	}
	names := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, p := range parts {
		name := p
		if zh, ok := accessTokenNames[strings.ToUpper(p)]; ok {
			name = zh
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return strings.Join(names, "、")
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

func isPolicyRoot(paths []string, objectName string) bool {
	obj := strings.TrimRight(strings.ToLower(strings.ReplaceAll(objectName, "/", `\`)), `\`)
	for _, p := range paths {
		if obj == strings.TrimRight(p, `\`) {
			return true
		}
	}
	return false
}

func openDocument(cfg *Config, filePath string, view bool, reason string) error {
	return errors.New("Windows 终端由 NTFS EFS 透明解密，无需手动打开；请直接双击受控文档")
}
