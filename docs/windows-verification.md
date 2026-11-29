# Windows 端可执行验证清单（SecuGuard MVP v0.1.0）

本清单覆盖 macOS 本机无法验证的全部 Windows 行为：EFS 落盘透明加密、安全日志 4663 审计、审计策略、计划任务自启、多用户与卸载。每项给出**操作步骤、命令、预期结果、失败判定**，可直接交给 Windows 测试机执行。

## 0. 通用约定

| 项 | 约定 |
| --- | --- |
| 执行环境 | Windows 10/11 **专业版或企业版**，NTFS 分区，管理员 PowerShell 5.1+ |
| 测试账号 | 安装与日常使用**必须是同一个登录用户**（EFS 密钥随用户） |
| 等待窗口 | 心跳 20s、扫描 60s（Windows 后端），策略变更后**等待 2 分钟**再判定 |
| 证据目录 | 每步输出重定向到 `$EV`（桌面 `sg-verify`），失败时随缺陷单一起提交 |
| 优先级 | P0=阻塞主流程，P1=功能降级/边界，P2=体验与运维 |
| 判定原则 | 只有“预期结果”全部成立才算通过；出现“失败判定”任一条即记缺陷，不要凭印象放过 |

先在一个**全新管理员 PowerShell** 中建立公共变量（后续命令直接复用）：

```powershell
$SG     = "$env:ProgramFiles\SecuGuard"
$Exe    = "$SG\secuguard-agent.exe"
$Cfg    = "$SG\agent.json"
$Root   = "D:\SecureDocs"                 # 与服务端策略中的保护目录保持一致
$Server = "http://10.0.0.10:8080"         # 改成实际服务端地址
$EV     = "$env:USERPROFILE\Desktop\sg-verify"
New-Item -ItemType Directory -Force $EV | Out-Null
```

> 建议顺序：W-01 → W-02 → W-03 → W-04 → W-05 → W-06 → W-07 → W-08 → W-09 → W-10，其余项可穿插执行。

---

## W-01 环境与 EFS 可用性（P0）

**目的**：确认系统具备 EFS 能力，避免把“系统不支持”误判成程序缺陷。

**步骤**

```powershell
Get-ComputerInfo -Property WindowsProductName,WindowsVersion,OsBuildNumber | Format-List

# 分区文件系统（保护目录所在盘）
Get-Volume -DriveLetter D | Select-Object DriveLetter,FileSystemType,FileSystem | Format-List

# EFS 自检：在临时目录加密一个文件
$t = "$env:TEMP\efs-probe"; New-Item -ItemType Directory -Force $t | Out-Null
"probe" | Set-Content "$t\a.txt"
cipher /e "$t\a.txt" | Tee-Object "$EV\w01-cipher.txt"
(Get-Item "$t\a.txt").Attributes
cipher /d "$t\a.txt" | Out-Null
Remove-Item $t -Recurse -Force
```

**预期结果**

- 产品名为 Windows 10/11 专业版或企业版；
- 保护目录所在卷 `FileSystemType` 为 `NTFS`；
- `cipher /e` 返回成功，属性中出现 `Encrypted`。

**失败判定**

- 家庭版，或 `cipher /e` 报“系统不支持加密”/属性无 `Encrypted` → **环境不满足，全部 EFS 项不可执行**，更换系统镜像后重测。
- 保护目录位于 FAT32/exFAT/网络盘 → 环境配置错误，先修正策略目录。

---

## W-02 构建产物完整性（P0）

**目的**：确认 Windows 机上运行的确为本次构建的二进制，且架构匹配。

**步骤**

开发机（macOS）：

```bash
shasum -a 256 dist/secuguard-agent.exe dist/secuguard-agent-arm64.exe
```

Windows 机：

```powershell
Get-FileHash .\dist\secuguard-agent.exe -Algorithm SHA256 | Format-List
([IO.FileInfo]".\dist\secuguard-agent.exe").Length

& ".\dist\secuguard-agent.exe" version
```

**预期结果**

- 两侧 SHA-256 完全一致；
- `version` 输出 `SecuGuard Agent 0.1.0`；
- x64 系统运行 `secuguard-agent.exe`、ARM64 系统运行 `secuguard-agent-arm64.exe` 均无“不是有效的 Win32 应用程序”错误。

**失败判定**

- 哈希不一致（拷贝损坏或被替换）→ 重新分发，不得继续；
- `version` 报架构错误 → 用错架构包；
- 命令无任何输出且退出码非 0 → 记录退出码并停止后续安装。

---

## W-03 服务端连通与接入令牌（P0）

**目的**：排除网络与鉴权问题，避免把连接失败误判为终端缺陷。

**步骤**（在 Windows 上执行）

```powershell
Test-NetConnection -ComputerName ([uri]$Server).Host -Port ([uri]$Server).Port |
  Select-Object ComputerName,RemotePort,TcpTestSucceeded | Format-List

$login = Invoke-RestMethod -Method Post -Uri "$Server/api/admin/login" `
  -ContentType 'application/json' `
  -Body (@{ username = 'admin'; password = 'admin123' } | ConvertTo-Json)
$H = @{ Authorization = "Bearer $($login.token)" }

$tok = Invoke-RestMethod -Method Post -Uri "$Server/api/admin/enroll-tokens" `
  -Headers $H -ContentType 'application/json' `
  -Body (@{ name = 'win-verify' } | ConvertTo-Json)
$EnrollToken = $tok.token.token
$EnrollToken | Set-Content "$EV\enroll-token.txt"
$EnrollToken
```

**预期结果**

- `TcpTestSucceeded` 为 `True`；
- 登录返回 `token`；创建令牌返回以 `enr_` 开头的字符串；
- 管理台“终端接入”页可见该令牌。

**失败判定**

- 端口不通 → 先修网络/防火墙（服务端需放行 8080），不要继续安装；
- 登录 401 → 密码错误或服务端非首次启动（`ADMIN_PASSWORD` 已生效）；
- 创建令牌 401 → Token 未正确放入 `Authorization: Bearer`。

---

## W-04 安装脚本与终端接入（P0）

**目的**：验证安装脚本全链路（复制程序、enroll、写配置、注册任务、启动）。

**前置**：W-01～W-03 通过；`D:\SecureDocs` 已在管理台策略中配置。

**步骤**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-agent-windows.ps1 `
  -ServerUrl $Server -EnrollToken $EnrollToken -AgentName PC-VERIFY 2>&1 |
  Tee-Object "$EV\w04-install.log"

& $Exe status --config $Cfg 2>&1 | Tee-Object "$EV\w04-status.txt"
Get-Content $Cfg -Raw | ConvertFrom-Json |
  Select-Object agentId,name,backend,policyVersion,server |
  Format-List
```

**预期结果**

- 安装日志出现“终端已接入 SecuGuard”，退出码 0；
- `status` 显示：后端 `windows-efs`、服务端为 `$Server`、保护目录包含 `$Root`、`agentId` 非空；
- 配置文件存在，且 `agentKey`、`sm2PrivateKey` 非空；
- 管理台“终端管理”出现 `PC-VERIFY`，状态在线，平台显示 Windows。

**失败判定**

- 安装脚本抛“终端接入失败（退出码 x）” → 保留日志，检查 W-03 令牌是否被服务端重启清空；
- `status` 报“读取配置失败”→ 安装目录/权限问题；
- 配置文件权限允许普通用户读取私钥且无 ACL 限制 → 记为安全缺陷；
- 管理台无该终端或显示离线 → 心跳失败，抓取 W-15 的日志。

---

## W-05 计划任务与登录自启（P0）

**目的**：验证登录自启、以当前用户身份运行、重启后恢复。

**步骤**

```powershell
Get-ScheduledTask -TaskName SecuGuardAgent |
  Select-Object TaskName,State,@{n='User';e={$_.Principal.UserId}},@{n='RunLevel';e={$_.Principal.RunLevel}} |
  Format-List

(Get-ScheduledTask -TaskName SecuGuardAgent).Triggers | Format-List
Get-ScheduledTaskInfo -TaskName SecuGuardAgent |
  Select-Object LastRunTime,LastTaskResult,NumberOfMissedRuns | Format-List

Get-Process secuguard-agent -ErrorAction SilentlyContinue |
  Select-Object Id,ProcessName,StartTime | Format-List
```

然后**注销并重新登录**（或重启），重复上面两条命令。

**预期结果**

- 任务存在，`State` 为 `Ready`/`Running`，`User` 为当前登录用户，`RunLevel` 为 `Highest`；
- 触发器为 `AtLogOn`；
- `LastTaskResult` 为 `0`；
- 登录后存在 `secuguard-agent` 进程，且 `StartTime` 晚于本次登录时间。

**失败判定**

- `LastTaskResult` 非 0（常见 `0x1`、`0x41301`）→ 记录值并检查配置文件路径引号；
- 登录后无进程 → 自启失效（P0）；
- 任务以 SYSTEM 运行而非当前用户 → EFS 密钥归属错误，后续加密会“成功但用户打不开”，判 P0。

---

## W-06 目录 EFS 标记与首轮扫描加密（P0）

**目的**：验证 `prepareBackend` 的目录加密与 `scanBackend` 的 `EncryptFileW` 生效。

**步骤**

```powershell
# 先准备未加密的测试文件
New-Item -ItemType Directory -Force $Root | Out-Null
"hello secuguard" | Set-Content "$Root\plain-a.txt"
"hello secuguard 2" | Set-Content "$Root\plain-b.docx"

# 手动跑一个周期（先停任务，避免并发写配置）
Stop-ScheduledTask -TaskName SecuGuardAgent -ErrorAction SilentlyContinue
& $Exe run --config $Cfg --once 2>&1 | Tee-Object "$EV\w06-once.log"
Start-ScheduledTask -TaskName SecuGuardAgent

# 校验加密状态
Get-ChildItem $Root -File | ForEach-Object {
  [pscustomobject]@{
    Name      = $_.Name
    Encrypted = [bool]($_.Attributes -band [IO.FileAttributes]::Encrypted)
    Size      = $_.Length
  }
} | Format-Table -AutoSize | Tee-Object "$EV\w06-files.txt"

cipher /c "$Root\plain-a.txt" | Tee-Object "$EV\w06-cipher.txt"

# 目录自身的加密标记
(Get-Item $Root).Attributes
```

**预期结果**

- 两个文件 `Encrypted = True`，文件名、大小不变（EFS 不改变路径与可见大小）；
- `cipher /c` 输出 `U` 行显示当前用户可访问，且标明文件已加密；
- 一次运行日志包含“扫描完成，受控文档 2 个”；
- 服务端审计出现 2 条 `EFS_APPLY`，`result=success`。

**失败判定**

- 任一文件 `Encrypted = False`，或审计中 `EFS_APPLY` 为 `failed`（详情含 Win32 错误码）→ P0；
- 文件被改名为 `.sgc`/被删除 → 后端选错，属严重缺陷；
- `run --once` 报“读取配置失败”→ 配置路径或权限问题；
- 目录未标记加密导致**新建文件不继承**（见 W-07）。

**证据**：`w06-once.log`、`w06-files.txt`、`w06-cipher.txt`、服务端审计截图。

---

## W-07 新建/另存文件自动加密与排除规则（P0）

**目的**：验证“落盘即加密”的持续性，以及代码中的排除规则不会误伤或漏管。

**步骤**

```powershell
# 1) 在保护目录中用记事本另存 / 或直接新建
"new file after policy" | Set-Content "$Root\new-after-policy.txt"
Start-Sleep -Seconds 75      # 等待一个扫描周期

# 2) 排除项：不应被扫描处理
"tmp" | Set-Content "$Root\~`$lock.docx"
"tmp" | Set-Content "$Root\.~hidden.docx"
"tmp" | Set-Content "$Root\Thumbs.db"

# 3) 子目录应被扫描并继承加密
New-Item -ItemType Directory -Force "$Root\sub\2026" | Out-Null
"nested" | Set-Content "$Root\sub\2026\nested.txt"
Start-Sleep -Seconds 75

Get-ChildItem $Root -Recurse -File | ForEach-Object {
  [pscustomobject]@{
    Path      = $_.FullName.Replace($Root,'.')
    Encrypted = [bool]($_.Attributes -band [IO.FileAttributes]::Encrypted)
  }
} | Format-Table -AutoSize | Tee-Object "$EV\w07-files.txt"
```

**预期结果**

- `new-after-policy.txt`、`sub\2026\nested.txt` 在下一周期后 `Encrypted = True`；
- `~$lock.docx`、`.~hidden.docx`、`Thumbs.db` 保持未加密且**不出现在**服务端文件清单；
- 服务端审计新增 `EFS_APPLY` 且路径正确。

**失败判定**

- 新建文件 2 个周期后仍未加密 → 继承或扫描失败（P0）；
- 排除文件被加密或出现在清单中 → 排除规则失效（P1，会导致 Office 临时文件污染审计）；
- 子目录内文件未被扫描 → 递归遍历失败（P0）。

---

## W-08 Office / WPS 透明打开（P0）

**目的**：验证用户无感知打开、编辑、保存，以及临时文件行为。

**步骤**

```powershell
# 用真实办公软件打开（示例）
$doc = "$Root\plain-b.docx"
Start-Process -FilePath $doc -Wait      # 用 Word/WPS 打开，编辑后保存并关闭
```

同时另开一个 PowerShell 窗口观察：

```powershell
Get-ChildItem $Root -Force -File |
  Select-Object Name,@{n='Enc';e={[bool]($_.Attributes -band [IO.FileAttributes]::Encrypted)}},Length |
  Format-Table -AutoSize
```

**预期结果**

- 文档打开无任何密码/解密提示，内容正常；
- 编辑保存成功，无“拒绝访问”“文件损坏”；
- 关闭后主文档仍为 `Encrypted = True`；
- 同目录 `~$` 开头的锁文件在关闭后消失（或残留但未加密，不影响判定）。

**失败判定**

- 打开提示输入密码、显示乱码或加密容器错误 → P0；
- 保存失败/文档损坏 → P0，立即停止后续项并保留现场文件；
- 保存后主文档变为未加密 → P0（加密丢失）；
- 关闭后保护目录残留大量未加密的 Office 临时文件（非 `~$`）→ P1，记录文件名与数量。

---

## W-09 审计策略与 SACL（P0）

**目的**：验证 `auditpol` 与目录 SACL 设置成功，这是 4663 采集的前提。

**步骤**

```powershell
auditpol /get /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" |
  Tee-Object "$EV\w09-auditpol.txt"

(Get-Acl -LiteralPath $Root -Audit).Audit |
  Format-List IdentityReference,FileSystemRights,AuditFlags,InheritanceFlags |
  Tee-Object "$EV\w09-sacl.txt"
```

**预期结果**

- `auditpol` 显示“成功”和“失败”均为**启用**（中英文系统输出不同，以“成功/失败”或 `Success and Failure` 为准）；
- SACL 中存在 `Everyone`（`S-1-1-0`）规则，权限包含 `ReadData, WriteData, AppendData`，`AuditFlags` 含 `Success, Failure`，继承含 `ContainerInherit, ObjectInherit`。

**失败判定**

- 子类别未启用，且 `$EV` 中无 `prepareBackend` 的告警 → P0；
- SACL 为空或缺少继承标志 → 新建子目录不会审计（P0）；
- 以非管理员运行安装后 `auditpol` 未生效 → 属预期降级，归入 W-12 记录。

---

## W-10 安全日志 4663 采集与上报（P0）

**目的**：验证事件解析、路径过滤、进程过滤、游标去重、服务端入库全链路。

**步骤**

```powershell
# 1) 触发一次读取和一次写入
Get-Content "$Root\plain-a.txt" | Out-Null
Add-Content "$Root\plain-a.txt" "append-line"
Start-Sleep -Seconds 3

# 2) 看原始事件字段是否与解析代码一致
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663} -MaxEvents 5 |
  ForEach-Object {
    $d = @{}
    ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{
      RecordId = $_.RecordId
      Time     = $_.TimeCreated
      Object   = $d['ObjectName']
      Process  = $d['ProcessName']
      Access   = $d['AccessList']
      Mask     = $d['AccessMask']
      User     = $d['SubjectUserName']
    }
  } | Format-Table -AutoSize | Tee-Object "$EV\w10-events.txt"

# 3) 等待一个采集周期（20s 心跳内完成），再看服务端
Start-Sleep -Seconds 45
$audit = Invoke-RestMethod -Uri "$Server/api/admin/audit?limit=50" -Headers $H
$audit.total
$audit.items | Select-Object ts,action,path,process,user,result |
  Format-Table -AutoSize | Tee-Object "$EV\w10-server-audit.txt"
```

**预期结果**

- 原始事件中 `ObjectName` 为完整 Windows 路径、`ProcessName` 含 `.exe` 全路径、`SubjectUserName` 为当前用户；
- 服务端出现 `FILE_READ`（`plain-a.txt`）与 `FILE_WRITE`（同一文件）；
- 同一 `RecordId` **不会重复入库**（连续两次拉取，总数不重复增长）；
- 审计中**不含** `secuguard-agent.exe`、`powershell.exe`、`cipher.exe` 产生的同类事件。

**失败判定**

- 服务端无新增 `FILE_READ`/`FILE_WRITE` → 采集链路断（P0），查终端 stderr 是否有“读取安全日志失败”；
- 出现 `secuguard-agent.exe` 自身事件刷屏 → 进程过滤失效（P1）；
- 同一事件重复入库 → 游标 `lastRecordId` 未持久化（P1），重启终端后复测；
- `ObjectName` 为设备路径（如 `\Device\HarddiskVolume3\...`）导致路径过滤全部失效 → P0，需兼容映射。

---

## W-11 策略开关生效（P1）

**目的**：验证 `auditRead`/`auditWrite`/`encryptNewFiles` 与策略版本下发。

**步骤**

```powershell
# 关闭写审计、关闭新文件加密
$body = @{ auditRead = $true; auditWrite = $false; encryptNewFiles = $false } | ConvertTo-Json
Invoke-RestMethod -Method Put -Uri "$Server/api/admin/policy" -Headers $H `
  -ContentType 'application/json' -Body $body | Out-Null

Start-Sleep -Seconds 45
& $Exe status --config $Cfg

"should-stay-plain" | Set-Content "$Root\no-encrypt.txt"
Add-Content "$Root\plain-a.txt" "write-while-audit-off"
Start-Sleep -Seconds 90

(Get-Item "$Root\no-encrypt.txt").Attributes
$audit2 = Invoke-RestMethod -Uri "$Server/api/admin/audit?limit=100&action=FILE_WRITE" -Headers $H
$audit2.total
```

**预期结果**

- `status` 中策略版本号递增，保护目录不变；
- 90 秒内 `no-encrypt.txt` **保持未加密**（`encryptNewFiles=false`）；
- 该时间段内无新增 `FILE_WRITE` 事件；
- 服务端出现 `POLICY_APPLY` 审计，详情含新版本号。

**失败判定**

- 版本号不变 → 心跳未拉取策略（P0）；
- 关闭加密后新文件仍被加密 → 策略未生效（P0）；
- 关闭写审计后仍有 `FILE_WRITE` → 开关未生效（P1）。

> 测完记得恢复：`@{encryptNewFiles=$true; auditWrite=$true} | ConvertTo-Json` 再 PUT 一次。

---

## W-12 非管理员用户降级（P1）

**目的**：确认普通用户下加密仍可用、审计失败有可见提示且不崩溃。

**步骤**

1. 用**标准用户**（非管理员）登录；
2. 手动运行一个周期：

```powershell
& $Exe run --config $Cfg --once 2>&1 | Tee-Object "$env:USERPROFILE\Desktop\w12-nonadmin.log"
```

3. 在受控目录新建文件并等待一个周期；
4. 检查服务端审计与终端日志。

**预期结果**

- 进程不崩溃、不退出循环；
- 日志出现“启用文件系统审计策略失败（需管理员权限）”或“读取安全日志失败（需管理员权限与文件系统审计策略）”；
- 新建文件在 `encryptNewFiles=true` 时**仍被加密**（EFS 不需要管理员）；
- 服务端有 `AGENT_ERROR` 或采集告警可追溯，无进程反复重启。

**失败判定**

- 非管理员下进程直接退出/panic → P1；
- 加密失败且无任何日志 → P1；
- 日志每 20 秒重复刷同一条安全日志错误 → 违反 10 分钟退避，记 P1。

---

## W-13 多用户共用电脑与 EFS 隔离（P1）

**目的**：验证 EFS 密钥随用户，其他账号无法读取密文。

**步骤**

```powershell
# 用户 A（加密文件所有者）执行
cipher /c "$Root\plain-a.txt" | Tee-Object "$EV\w13-cipherA.txt"

# 切换到用户 B（非授权），尝试读取
Get-Content "$Root\plain-a.txt"
```

**预期结果**

- 用户 A 可正常读取；
- 用户 B 读取被拒绝（`Access is denied`），或内容不可解密；
- 用户 B 在管理台看到的是同一台终端，但审计中的 `user` 为 B（若 B 触发了事件）。

**失败判定**

- 用户 B 能读到明文 → P0 级安全缺陷（EFS 未真正生效或文件未加密）。

---

## W-14 大文件、长路径、网络盘（P1）

**目的**：验证边界场景不损坏数据、不卡死。

**步骤**

```powershell
# 1) 1GB 文件
$f = fsutil file createnew "$Root\big-1g.bin" 1073741824
cipher /e "$Root\big-1g.bin"
cipher /c "$Root\big-1g.bin" | Select-Object -First 8

# 2) 超过 260 字符路径
$long = "$Root\" + ("d" * 120) + "\" + ("e" * 120)
New-Item -ItemType Directory -Force "\\?\$long" | Out-Null
"long" | Set-Content "\\?\$long\long.txt"
Start-Sleep -Seconds 90
Get-ChildItem "\\?\$long" -File | Select-Object FullName,Length

# 3) 网络盘（映射为 Z:）
New-Item -ItemType Directory -Force Z:\SecureDocs | Out-Null
"network" | Set-Content Z:\SecureDocs\net.txt
cipher /e Z:\SecureDocs\net.txt
```

**预期结果**

- 1GB 文件加密/打开耗时合理（无分钟级卡顿），`cipher /c` 显示已加密；
- 长路径文件被扫描到（服务端清单出现）或至少不导致扫描中断；
- 网络盘：`cipher /e` 明确报“不支持”类错误，代理**不崩溃**，服务端无 `EFS_APPLY` 无限重试刷屏。

**失败判定**

- 大文件加密后无法读取/大小异常 → P0；
- 长路径导致整个扫描周期中断、其他文件不再加密 → P1；
- 网络盘导致代理崩溃或每周期重复报错不止（无去重）→ P1。

> 网络盘 EFS 不受支持属**预期限制**，不算缺陷；只要失败可见、不阻塞其他目录即可。

---

## W-15 重启、断网与配置持久化（P1）

**目的**：验证游标、扫描时间、文件计数落盘，断网不丢审计。

**步骤**

```powershell
# 断网前记录
& $Exe status --config $Cfg
Get-Content $Cfg -Raw | ConvertFrom-Json |
  Select-Object policyVersion,lastScanAt,fileCount,@{n='cur';e={$_.windows.lastRecordId}} |
  Format-List

# 触发一次读事件，然后立即禁用网卡（模拟断网）
Get-Content "$Root\plain-a.txt" | Out-Null
Disable-NetAdapter -Name "以太网" -Confirm:$false
Start-Sleep -Seconds 60

# 恢复网络，等待重试
Enable-NetAdapter -Name "以太网" -Confirm:$false
Start-Sleep -Seconds 60

# 重启电脑后再次检查
Restart-Computer -Force
```

重启后：

```powershell
& $Exe status --config $Cfg
Get-Process secuguard-agent -ErrorAction SilentlyContinue | Select-Object Id,StartTime
Get-Content $Cfg -Raw | ConvertFrom-Json |
  Select-Object policyVersion,lastScanAt,fileCount,@{n='cur';e={$_.windows.lastRecordId}} |
  Format-List
$audit3 = Invoke-RestMethod -Uri "$Server/api/admin/audit?limit=200" -Headers $H
($audit3.items | Where-Object { $_.path -like "*plain-a.txt*" }).Count
```

**预期结果**

- 断网期间日志提示“上报审计失败（本地保留 N 条）”，N 不为 0；
- 恢复网络后审计补报成功，服务端出现断网期间的 `FILE_READ`；
- 重启后计划任务重新拉起进程，`lastScanAt`/`fileCount`/`lastRecordId` 均非空且未被清零；
- 不出现重复上报的历史审计（同一事件不重复入库）。

**失败判定**

- 断网期间审计丢失（恢复后服务端无记录）→ P1；
- 重启后进程未启动 → P0（回到 W-05）；
- `windows.lastRecordId` 每次重启归零，导致历史 4663 重复上报 → P1。

---

## W-16 卸载与密文处理（P2）

**目的**：确认卸载不损坏数据、解密路径可执行。

**步骤**

```powershell
Stop-ScheduledTask -TaskName SecuGuardAgent
Unregister-ScheduledTask -TaskName SecuGuardAgent -Confirm:$false
Get-Process secuguard-agent -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item "$SG" -Recurse -Force

# 密文仍在，用户仍可打开
Get-Content "$Root\plain-a.txt"
(Get-Item "$Root\plain-a.txt").Attributes

# 需要明文时（不可逆，先备份）
cipher /d /s:$Root
(Get-Item "$Root\plain-a.txt").Attributes
```

**预期结果**

- 卸载后文件仍为密文，原用户仍可正常打开（EFS 密钥未被删除）；
- 任务、进程、安装目录均已清除；
- `cipher /d /s:` 后文件属性不再含 `Encrypted`，内容完整；
- 服务端该终端在超时后变为离线，历史审计保留。

**失败判定**

- 卸载后文件无法打开（密钥随卸载被删）→ P0，属数据事故；
- 卸载残留进程仍在扫描 → P1；
- `cipher /d` 报错或内容损坏 → P0。

---

## W-17 管理台与 CSV 导出（P2）

**目的**：验证 Windows 数据在管理台可检索、可导出。

**步骤**

浏览器打开 `$Server`，登录后依次检查总览、终端管理、审计日志、文件清单、加密策略；并在审计页导出 CSV：

```powershell
Invoke-WebRequest -Uri "$Server/api/admin/audit/export.csv" -Headers $H `
  -OutFile "$EV\audit.csv"
(Import-Csv "$EV\audit.csv").Count
(Import-Csv "$EV\audit.csv" | Where-Object { $_.动作 -eq 'EFS_APPLY' }).Count
```

**预期结果**

- 终端平台标签显示 Windows；文件清单含 `D:\SecureDocs\...` 路径与 `EFS` 状态；
- 审计页可按动作、结果、关键词筛选，能查到 `EFS_APPLY`、`FILE_READ`、`FILE_WRITE`、`POLICY_APPLY`；
- CSV 中文表头无乱码（BOM），行数与接口 `total` 一致（上限 5000）。

**失败判定**

- CSV 乱码 → P2；
- 筛选无结果但接口有数据 → P2 前端缺陷；
- 平台标签错误（如显示 macOS）→ P2。

---

## 已知非缺陷现象（避免误判）

| 现象 | 说明 |
| --- | --- |
| `secuguard-agent.exe open <文件>` 报“由 NTFS EFS 透明解密，无需手动打开” | Windows 后端的正确行为，不算失败 |
| 加密文件夹本身属性不显示 `E` | EFS 只对文件生效，目录仅作继承标记 |
| Office 同目录出现 `~$xxx.docx` | 应用锁文件，扫描显式跳过；关闭后应消失 |
| 4663 中看不到 `secuguard-agent.exe`/`powershell.exe`/`cipher.exe` 事件 | 代码显式过滤，属预期 |
| 非管理员下审计采集失败 | 预期降级，加密仍应工作 |
| 网络盘 `cipher /e` 失败 | EFS 不支持网络共享，属预期限制 |
| 策略变更后 1～2 分钟内才生效 | 心跳 20s + 扫描 60s，非实时 |

---

## 结果记录表

| 编号 | 项 | 优先级 | 结果（通过/失败/阻塞） | 证据文件 | 缺陷编号/备注 |
| --- | --- | --- | --- | --- | --- |
| W-01 | 环境与 EFS 可用性 | P0 | | w01-cipher.txt | |
| W-02 | 构建产物完整性 | P0 | | 哈希对照 | |
| W-03 | 服务端连通与令牌 | P0 | | enroll-token.txt | |
| W-04 | 安装与接入 | P0 | | w04-install.log / w04-status.txt | |
| W-05 | 计划任务与自启 | P0 | | 任务截图 | |
| W-06 | 目录加密与首轮扫描 | P0 | | w06-*.txt | |
| W-07 | 新建文件与排除规则 | P0 | | w07-files.txt | |
| W-08 | Office/WPS 透明打开 | P0 | | 操作录屏 | |
| W-09 | 审计策略与 SACL | P0 | | w09-*.txt | |
| W-10 | 4663 采集与上报 | P0 | | w10-*.txt | |
| W-11 | 策略开关生效 | P1 | | 策略截图 | |
| W-12 | 非管理员降级 | P1 | | w12-nonadmin.log | |
| W-13 | 多用户隔离 | P1 | | w13-cipherA.txt | |
| W-14 | 大文件/长路径/网络盘 | P1 | | 命令输出 | |
| W-15 | 重启与断网恢复 | P1 | | 配置前后对照 | |
| W-16 | 卸载与密文处理 | P2 | | 属性截图 | |
| W-17 | 管理台与 CSV | P2 | | audit.csv | |

**放行标准**：P0 全部通过，P1 无“数据损坏 / 明文泄露 / 进程崩溃”类缺陷，P2 允许带已知问题上线试点。
