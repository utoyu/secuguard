# SecuGuard 进度与验证记录

> 按 [prd.md](prd.md) §7 的里程碑 M0–M3 组织。所有"已验证"均为**真机可复现**并附证据文件；未验证项如实标注，不按完成计。
> 关联：[prd.md](prd.md)（范围与验收）、[architecture.md](architecture.md)（目标架构）、[architecture-roadmap.md](architecture-roadmap.md)（下一步路径）。

## 1. 当前基线

| 项 | 值 |
|---|---|
| 代码基线 | `66c3843`（`7fdc9e3` 修复 + 管理员验证证据归档） |
| 所处阶段 | **M1 已完成**（A12/A13 除外）；M2 尚未启动 |
| 验证环境 | Windows 11 Pro build 26300，zh-CN / ACP 936，NTFS，LongPathsEnabled=1；Office 未安装（使用 WPS 11.1） |
| 自动化测试 | `go vet` 无告警；`go test ./...` 全绿 |
| 测试环境状态 | 验证用计划任务、测试账号、`.verify` 与实验目录均已清理，机器无残留 |

## 2. 里程碑总览（对齐 PRD §7）

| 里程碑 | 目标 | 状态 | 说明 |
|---|---|---|---|
| **M0 闭环跑通** | 服务端 + 管理台 + Windows/macOS 终端可运行 | ✅ 已完成 | 仓库 MVP、单测、demo |
| **M1 Windows 实机验证与修复** | 在真实 Windows 验证 EFS/审计/自启/多用户并修复阻塞缺陷 | ✅ 已完成（A12/A13 例外） | 14 条验收中 12 条通过，1 条部分、1 条未验 |
| **M2 试点准备** | 安全基线、RBAC、密钥演练、灰度回滚、补齐 A12/A13 | ⏳ 未开始 | 见 §5 |
| **M3 目标架构收敛** | Minifilter、gRPC/mTLS、PostgreSQL、外发与设备管控 | ⏳ 未开始 | 见 §6 |

## 3. M0 交付（已完成）

- 服务端与管理台：登录、策略、终端、审计检索、文件清单、接入令牌、CSV 导出；
- Windows 终端：EFS 落盘加密、4663 审计、登录自启动安装脚本；
- macOS 终端：`.sgc` 容器 + 授权打开 + 审计；
- 国密：SM4-CTR + HMAC-SM3 容器、SM2 密钥封装、PBKDF2-HMAC-SM3 口令派生；
- 端到端 demo、`go test ./...`、交叉编译脚本。

## 4. M1 验收结果（PRD §6 的 A1–A14）

| # | 验收项 | 状态 | 证据 |
|---|---|---|---|
| A1 | 保护目录内文件落盘为密文 | ✅ 已闭环 | 文件属性含"加密"；`cipher /c` 仅列授权用户（windows-admin-verification-result-20261129.txt） |
| A2 | 新建/子目录自动继承加密 | ✅ 已闭环 | 目录打标后新建文件/子目录立即加密，不等扫描（同上） |
| A3 | 加密不损坏文件 | ✅ 已闭环 | 1.1 GB 加密→解密→SHA256 与原文一致 |
| A4 | 重复扫描不重复加密 | ✅ 已闭环 | `EFS_APPLY` 连续多轮稳定 50 条，零增长 |
| A5 | 用户读写可审计 | ✅ 已闭环 | PowerShell 读写受控文件，管理台出现 FILE_READ/FILE_WRITE（4 条探针全入库） |
| A6 | 审计不重复、不丢 | ✅ 已闭环 | 两轮采集新增 0、无重复 RecordId；断网后队列落盘并补报 |
| A7 | 写操作类型判定正确 | ✅ 已闭环 | `0x1→FILE_READ`、`0x4/0x6→FILE_WRITE` |
| A8 | 审计策略与会话权限 | ✅ 已闭环 | auditpol + SACL 生效；非管理员降级有单行日志且不崩溃 |
| A9 | 多用户隔离 | ✅ 已闭环 | 第二账号读对照明文成功、读密文被拒（windows-efs-isolation-result-20261129.txt） |
| A10 | 登录自启动 | ✅ 已闭环 | 2026-11-29 21:21 重启：两任务自动触发，进程启动晚于开机，服务端在线（windows-autostart-result-20261129.txt） |
| A11 | 大文件/长路径 | ✅ 已闭环 | 1.1 GB 与 327 字符路径均处理成功 |
| A12 | 网络盘（SMB） | ⏳ **未验证** | 无真实共享服务器；本机回环 `\\localhost\C$` 不具代表性 |
| A13 | 大规模审计（>8000 条/轮） | 🟡 **部分验证** | 分页追赶已实现并单轮验证；未做事件洪峰压测 |
| A14 | 安装脚本可靠 | ✅ 已闭环 | 失败返回非 0 且明确报错；BOM 修复；私钥 ACL 收紧 |

### 4.1 其他已闭环工程项（不占 A 编号）

| 项 | 结论 |
|---|---|
| 策略热更新 | 版本变更后同轮生效，无需重启代理（目录标记 + SACL 重做） |
| `encryptNewFiles=false` | 取消目录加密标记，新文件保持明文；历史密文保留；再开启恢复继承 |
| 非管理员降级 | 加密可用；auditpol 1314 / SACL 缺权限时单行告警，进程不崩溃 |
| 审计详情可读化 | `%%4416/4417/4418` 映射为"读取/写入/追加数据"并保留 `AccessMask` |
| 审计过滤收敛 | 仅排除代理自身与 `cipher.exe`，跳过策略根目录对象；PowerShell 用户行为不再漏采 |
| 办公软件兼容 | WPS 新建/编辑/保存/重开无异常；`~$` 锁文件继承加密并被扫描跳过 |

## 5. M2 试点准备（未开始）

| 工作项 | 状态 | 出口条件 |
|---|---|---|
| 补齐 A12：真实 SMB 共享目录加密与审计 | ⏳ 未开始 | 有 SMB 环境，按 `windows-verification.md` W-14 复测 |
| 补齐 A13：事件洪峰压测（>8000 条/轮） | ⏳ 未开始 | 不丢不重，追赶不超过 2 个周期 |
| 传输安全：反向代理 TLS、强制改口令 | ⏳ 未开始 | 抓包无明文口令；默认口令无法登录 |
| `master.key` 备份/恢复演练 | ⏳ 未开始 | 一次完整恢复演练通过 |
| 最小 RBAC（管理员 / 审计只读） | ⏳ 未开始 | 审计员不可改策略，操作留痕 |
| 灰度与回滚脚本 | ⏳ 未开始 | 单机回滚 10 分钟内完成，密文不丢 |
| 可观测（结构化日志 + 关键指标） | ⏳ 未开始 | 可定位 80% 常见故障 |

> M2 不做驱动替换；仅把加解密后端抽象为 `CryptoBackend`，为 M3 换内核预留替换点。

## 6. M3 目标架构收敛（未开始）

| 方向 | 现状 | 计划 |
|---|---|---|
| Windows Minifilter 透明加密 | 未开始（当前为 EFS） | 选型见 [encryption-kernel-selection.md](encryption-kernel-selection.md)：外购内核优先，自研为备选 |
| 通信 gRPC/HTTP2 + mTLS | JSON/HTTP 20s 轮询 | 服务端双协议并存一个版本后切换 |
| 存储 PostgreSQL + 分区 + Redis | 单节点 JSON | 提供 JSON→PG 导入工具，接口不变 |
| 密钥 RK→EMK→UK→DEK + KMS/HSM | 主密钥包裹 + SM2 | 新格式用新体系，旧文件保留读取兼容层 |
| 审计完整性（哈希链、只追加） | 未实现 | 先落库后加链，链校验任务独立 |
| 外发 / USB / 打印 / 水印 / DLP / 密级 | 未实现 | 按 [architecture-roadmap.md](architecture-roadmap.md) M4 排序 |
| macOS FileProvider / ESF | `.sgc` 容器 | M4 后评估 |

## 7. 本轮修复记录（提交 `7fdc9e3`）

| 类别 | 内容 |
|---|---|
| EFS | 属性位判定替代 `FileEncryptionStatusW` 语义；`EncryptFileW` 幂等；`encryptNewFiles=false` 取消目录标记 |
| 审计 | 移除 `powershell.exe` 过滤；AccessMask 判写；令牌文案映射；`FilterXml` 分页；游标成功后推进；队列落盘 |
| 策略 | 版本变更即重做目录标记与 SACL |
| SACL | 进程内 `SetNamedSecurityInfoW` + 临时启用 `SeSecurityPrivilege`，去掉对 PowerShell 的依赖 |
| 安装 | UTF-8 BOM；任务注册/启动失败即报错退出；`icacls` 收紧私钥 ACL |
| 测试 | 新增基于真机 4663 记录的过滤/判写/文案回归、队列与游标测试 |

## 8. 残余风险（未消除）

1. **EFS 无进程级边界**：同账号任意进程可读明文，防不住主动另存/拷贝（M3 前靠制度）。
2. **服务端明文 HTTP + 默认口令**：仅限内网；试点前必须改口令并置于 TLS 之后。
3. **`master.key` 单点**：丢失即无法解密，需纳入备份演练。
4. **审计队列上限 1000 条**：长时间断网会丢最旧事件。
5. **安装目录 ACL**：仅收紧了 `agent.json`，`%ProgramFiles%\SecuGuard` 依赖系统默认权限。
6. **审计依赖管理员**：普通用户终端只能加密，不能采集 4663。
7. **AI 生成代码合规**：加密/驱动部分需人工评审与真机验收（prd.md §10）。

## 9. 证据索引

| 文件 | 内容 |
|---|---|
| [windows-admin-verification-result-20261129.txt](windows-admin-verification-result-20261129.txt) | 管理员脚本输出：auditpol、SACL 回读、4663 原始字段、两轮去重、计划任务 |
| [windows-efs-isolation-result-20261129.txt](windows-efs-isolation-result-20261129.txt) | 多用户隔离：对照明文 READ、密文 DENIED、`cipher /c` 仅 UtoYu |
| [windows-autostart-result-20261129.txt](windows-autostart-result-20261129.txt) | 重启自启：任务触发、进程晚于开机、服务端在线 |
| [windows-verification.md](windows-verification.md) | 逐条验证步骤与判定方法（W-xx 用例） |

## 10. 复现方式

```powershell
# 服务端
.\dist\secuguard-server.exe --host 127.0.0.1 --port 8090 --data .\data

# 安装并接入（管理员）
powershell -ExecutionPolicy Bypass -File .\scripts\install-agent-windows.ps1 `
  -ServerUrl http://127.0.0.1:8090 -EnrollToken <令牌> -AgentName PC-001

# 验证矩阵见 docs/windows-verification.md；管理员项需提升权限执行
```
