<#
.SYNOPSIS
  安装 SecuGuard Windows 终端：复制程序、接入服务端、注册登录自启动任务。

.DESCRIPTION
  需在 Windows 10/11 专业版（NTFS，支持 EFS）上，以目标登录用户的管理员 PowerShell 运行。
  EFS 密钥与登录用户绑定，因此安装与运行都应使用实际使用文档的账号。

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\install-agent-windows.ps1 `
    -ServerUrl http://10.0.0.10:8080 -EnrollToken enr_xxx -AgentName PC-001
#>
param(
  [Parameter(Mandatory = $true)][string]$ServerUrl,
  [Parameter(Mandatory = $true)][string]$EnrollToken,
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$InstallDir = "$env:ProgramFiles\SecuGuard",
  [string]$AgentExe = ""
)

$ErrorActionPreference = 'Stop'

if (-not $AgentExe) {
  foreach ($candidate in @(".\dist\secuguard-agent.exe", (Join-Path $PSScriptRoot "..\dist\secuguard-agent.exe"))) {
    if (Test-Path $candidate) {
      $AgentExe = (Resolve-Path $candidate).Path
      break
    }
  }
}
if (-not $AgentExe -or -not (Test-Path $AgentExe)) {
  throw "未找到 secuguard-agent.exe。请先在开发机执行 scripts/build.sh，把 dist/ 与 scripts/ 一起拷贝到 Windows，或用 -AgentExe 指定路径。"
}

$principalUser = "$env:USERDOMAIN\$env:USERNAME"
Write-Host "==> 安装目录：$InstallDir"
Write-Host "==> 运行账号：$principalUser（EFS 密钥随该用户）"

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$targetExe = Join-Path $InstallDir 'secuguard-agent.exe'
Copy-Item $AgentExe $targetExe -Force

$configPath = Join-Path $InstallDir 'agent.json'
Write-Host "==> 接入服务端 $ServerUrl"
& $targetExe enroll --server $ServerUrl --token $EnrollToken --name $AgentName --config $configPath
if ($LASTEXITCODE -ne 0) {
  throw "终端接入失败（退出码 $LASTEXITCODE），请检查服务端地址与接入令牌。"
}

Write-Host "==> 收紧配置文件权限（含 SM2 私钥）"
$userSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
& icacls.exe $configPath /inheritance:r /grant:r "*${userSid}:(F)" "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "收紧配置文件 ACL 失败（icacls 退出码 $LASTEXITCODE）。"
}

Write-Host "==> 注册登录自启动任务"
$action = New-ScheduledTaskAction -Execute $targetExe -Argument "run --config `"$configPath`"" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $principalUser
$principal = New-ScheduledTaskPrincipal -UserId $principalUser -LogonType Interactive -RunLevel Highest
try {
  Register-ScheduledTask -TaskName 'SecuGuardAgent' -Action $action -Trigger $trigger -Principal $principal -Force `
    -Description 'SecuGuard 文档透明加密与审计代理' -ErrorAction Stop | Out-Null
} catch {
  throw "注册登录自启动任务失败（需管理员权限）：$($_.Exception.Message)"
}

try {
  Start-ScheduledTask -TaskName 'SecuGuardAgent' -ErrorAction Stop
} catch {
  throw "启动计划任务 SecuGuardAgent 失败：$($_.Exception.Message)"
}

$task = Get-ScheduledTask -TaskName 'SecuGuardAgent' -ErrorAction Stop
if ($task.State -notin @('Ready', 'Running')) {
  throw "计划任务状态异常：$($task.State)"
}
Start-Sleep -Seconds 2
if (-not (Get-Process secuguard-agent -ErrorAction SilentlyContinue)) {
  Write-Warning '计划任务已注册并启动，但暂未观察到 secuguard-agent 进程，请在「任务计划程序」中确认。'
}

Write-Host ""
Write-Host "安装完成。"
Write-Host "  - 代理程序：$targetExe"
Write-Host "  - 配置文件：$configPath"
Write-Host "  - 计划任务：SecuGuardAgent（登录时自动运行）"
Write-Host "  - 保护目录在管理台「加密策略」中下发；终端会在一个扫描周期内应用。"
Write-Host "  - 验证：对保护目录内文档右键 → 属性 → 高级，「加密内容以便保护数据」应为勾选状态。"
Write-Host "  - 审计：打开文档后，管理台「审计日志」应出现「读取文件」事件（依赖文件系统审计策略，需管理员权限）。"
