# SecuGuard 密控（MVP）

面向办公室电脑的文档加密与审计软件，目标形态对标迅软类终端安全产品。本期交付一个可运行的最小闭环：

- **服务端 + 管理台**：Go 实现，内置 Web 管理台，策略下发、终端管理、审计检索、文件清单、接入令牌。
- **Windows 客户端**：NTFS EFS 落盘透明加密 + 安全日志 4663 文件读写审计 + 登录自启动任务。
- **macOS 客户端**：国密容器加密（`.sgc`）+ 服务端授权打开 + 审计；含应用退出后回写加密。
- **默认国密**：文档加密 SM4-CTR + HMAC-SM3，终端密钥交换 SM2，口令派生 PBKDF2-HMAC-SM3。
- **审计闭环**：加密、授权打开、拒绝打开、文件读写、策略变更、终端接入全部入库可检索、可导出 CSV。

> 本机（macOS）已验证服务端、管理台、macOS 客户端、国密实现与完整协议闭环；Windows 客户端已于 2026-11-29 在 Windows 11 26300 真机完成验证（EFS、SACL/auditpol、4663、多用户隔离、大文件/长路径、重启自启），仅「真实网络盘」「高并发审计」待补，详见 [验证矩阵](#验证矩阵) 与 [docs/progress.md](docs/progress.md)。
>
> 整体技术方案与 10 项定稿决策见 [docs/architecture.md](docs/architecture.md)，产品定义见 [docs/prd.md](docs/prd.md)。本 README 描述的是**可运行的 MVP 实现**；MVP 与目标架构的差异集中列在 [MVP 与目标架构](#mvp-与目标架构)。

## 快速开始（macOS 本机）

依赖：Go 1.27+。本机脚本默认使用 `~/.local/go1.27.4/bin`，如 `go` 已在 PATH 中可忽略；也可通过 `GO_BIN_DIR` 覆盖。

```bash
cd /Users/uto.yu/Trae/加密监控软件
go test ./...          # 单元测试 + 服务端/终端端到端测试
./scripts/demo.sh      # 一键演示：加密 → 授权打开 → 禁止解密 → 审计
```

演示脚本会：

1. 在 `.demo/data` 启动服务端（端口 8090），在 `.demo/docs` 放入两份示例文档；
2. 注册 macOS 终端并执行一个扫描周期，把文档替换为 `.sgc` 加密容器；
3. 授权打开其中一份文档（只读输出），随后在管理台把策略改为「禁止解密」；
4. 再次打开被拒绝并记录审计，最后打印最近审计事件。

管理台：<http://127.0.0.1:8090>，账号 `admin` / `admin123`。如需演示后保留服务端：

```bash
KEEP_SERVER=1 ./scripts/demo.sh
```

日常启动：

```bash
./scripts/build.sh                 # 构建服务端 + macOS 终端 + Windows 终端(exe)
./dist/secuguard-server --port 8080 --data data
go build -o dist/secuguard-agent ./cmd/agent
./dist/secuguard-agent enroll --server http://127.0.0.1:8080 --token <令牌> --name MAC-001
./dist/secuguard-agent run --config agent.json
./dist/secuguard-agent open --config agent.json --view "<文档>.sgc"
```

> `open` 的参数需放在文件路径之前（Go flag 解析规则）。

首次启动会生成 `data/master.key`（主密钥）与 `data/session.key`。管理员密码可用 `ADMIN_PASSWORD` 环境变量覆盖，**必须在首次启动前设置**：

```bash
ADMIN_PASSWORD='<强密码>' ./dist/secuguard-server --port 8080 --data data
```

## 目录结构

```
cmd/server                 服务端入口（管理台 + API）
cmd/agent                  终端入口（Windows / macOS 同一代码库）
internal/cryptox           SM2 / SM3 / SM4 封装、容器格式、口令派生
internal/model             数据模型
internal/store             JSON 存储、主密钥、管理员引导
internal/server            HTTP API、认证、静态管理台（embed）
internal/server/web        管理台前端（零依赖 HTML/CSS/JS）
internal/agent             终端核心、Windows EFS 后端、macOS 容器后端
scripts/demo.sh            macOS 端到端演示
scripts/build.sh           服务端 / macOS / Windows 交叉编译
scripts/install-agent-windows.ps1  Windows 安装与自启动任务
docs/architecture.md        整体技术方案、10 项定稿决策、目标架构与路线图
docs/prd.md                 产品需求文档（目标、范围、功能、验收、里程碑）
docs/progress.md            进度与验证记录（按 M0–M3 里程碑组织，A1–A14 逐条状态与证据）
```

## 架构

```mermaid
flowchart LR
  subgraph 终端
    A[SecuGuard Agent<br/>Windows: EFS + 4663<br/>macOS: .sgc 容器]
  end
  subgraph 服务端[Go 服务端]
    API[管理 API / 终端 API]
    Vault[主密钥 + DEK 保管]
    DB[(db.json)]
    UI[管理台静态资源]
  end
  A -- 心跳/策略/审计/文件清单 --> API
  API --> Vault
  API --> DB
  Browser[管理员浏览器] --> UI
  Browser --> API
```

- 终端每 20 秒心跳并拉取策略；策略版本变化后立即重新扫描。
- 文档加密密钥（DEK）由服务端随机生成并以主密钥包裹保存；下发时使用终端 **SM2 公钥**封装，终端私钥仅保存在本地配置文件（0600）。
- 审计事件在终端侧批量上报，失败时本地保留重试（上限 1000 条）。

### 加密与密钥

- 容器格式：`SGC2` + fileId + 64KiB 分块，SM4-CTR 逐块加密，每块附 HMAC-SM3 标签（AAD 绑定 fileId、块序号），可检测截断与篡改。
- 密钥层级：`主密钥(32B) → 包裹 DEK(32B) → SM4 密钥(16B)/HMAC 密钥(32B)`，均通过 SM3 派生。
- 终端授权打开：SM2（GB/T 32918.4，C1C3C2）封装 DEK，服务端不向终端返回明文密钥以外的任何凭据。
- 管理员口令：PBKDF2-HMAC-SM3（60000 次迭代，随机盐）。

## Windows 客户端部署

前置条件：Windows 10/11 **专业版或企业版**、NTFS 分区（EFS 支持）、以实际使用文档的登录用户运行。

1. 在 macOS 开发机构建：`./scripts/build.sh`，产物在 `dist/secuguard-agent.exe`（amd64）与 `dist/secuguard-agent-arm64.exe`。
2. 将 `dist/` 与 `scripts/` 拷贝到 Windows，管理员 PowerShell 执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-agent-windows.ps1 `
  -ServerUrl http://<服务端IP>:8080 `
  -EnrollToken <接入令牌> `
  -AgentName PC-001
```

3. 安装脚本会：复制程序到 `%ProgramFiles%\SecuGuard`、完成终端接入、注册「登录时运行」的计划任务（当前用户、最高权限）、启动代理。
4. 在管理台「加密策略」配置 `D:\SecureDocs` 之类的保护目录并保存；终端在一个扫描周期内应用策略并对文件应用 EFS 加密。
5. 验证：文件属性 → 高级 →「加密内容以便保护数据」已勾选；用 Office/WPS 打开无感解密；管理台审计页出现「读取文件 / 写入文件」。

卸载（保留密文）：停止并删除计划任务 `SecuGuardAgent`，删除安装目录；若需解密文件，在 Windows 上以原用户执行 `cipher /d /s:<目录>`。

## 验证矩阵

| 能力 | macOS 本机 | Windows 真机（2026-11-29） |
|---|---|---|
| Go 构建 / `go vet` / 单元测试 | ✅ | ✅ 本机编译 + `go test ./...` 全绿 |
| SM3 / SM4 标准向量 | ✅ | — |
| 容器加密、分块 HMAC、防篡改 | ✅ | — |
| SM2 密钥封装 / 解封 | ✅ | ✅ 终端接入使用 |
| 服务端 API（登录、策略、令牌、审计、文件） | ✅ | ✅ |
| 终端接入 → 心跳 → 策略生效 | ✅ | ✅ 策略 v2→v7 逐版生效 |
| 加密 → 授权打开 → 禁止解密 → 审计 | ✅ | —（Windows 走 EFS，无授权打开） |
| 管理台登录 / 总览 / 审计 / 策略页 | ✅（浏览器实测） | ✅ 接口；页面渲染待浏览器实测 |
| CSV 导出 | ✅（接口） | ✅ 接口（UTF-8 BOM）；浏览器下载待验 |
| EFS 落盘透明加密与继承 | — | ✅ 含新建文件/子目录立即继承、WPS 文档 |
| `FileEncryptionStatusW` / `EncryptFileW` 行为 | — | ✅ 改属性位判定后 EFS_APPLY 零增长；`~$` 临时文件跳过 |
| SACL 设置、`auditpol` 审计策略 | — | ✅ 进程内 `SetNamedSecurityInfoW`（启用 `SeSecurityPrivilege`），中英文系统均通过 |
| 安全日志 4663 字段解析与去重 | — | ✅ 含 PowerShell 事件、AccessMask 判写、分页追赶 |
| 登录自启动任务、重启后恢复 | — | ✅ 重启实测：两个 AtLogOn/Highest 任务自动触发，代理进程启动时间晚于开机时间，服务端自动恢复并显示终端在线 |
| 非管理员用户、多用户共用电脑 | — | ✅ 非管理员降级可用；第二账号读取密文被拒（对照明文可读） |
| 大文件（>1GB） | — | ✅ 1.1 GB 加解密 SHA256 一致 |
| 长路径 | — | ✅ 327 字符路径 |
| 网络盘 | — | ⏳ 无真实 SMB 环境，未验证 |

## 已知限制（MVP）

- **Windows 透明加密基于 EFS**：安全边界是「登录用户」，无法按进程放行/阻断；EFS 密钥不集中托管，管理员无法在员工离职后解密（可后续引入 DRA 数据恢复代理）。Windows 家庭版不支持 EFS。
- **Windows 审计依赖安全日志**：需管理员权限与文件系统审计策略；普通用户下加密仍可用，但 4663 采集会失败并在日志中提示。轮询间隔 20 秒，不是实时内核级审计。当前代理为控制台程序，登录自启动时会显示一个窗口，试点阶段将改为无窗口构建/系统服务。
- **macOS 不是内核级透明加密**：受控目录内文件被替换为 `.sgc` 容器，需显式「授权打开」；打开期间临时明文存在于系统临时目录，应用退出后清理；不支持进程级管控、截屏/打印/U 盘管控。
- **服务端为单节点 JSON 存储**：适合 MVP 与内网小规模验证，不适合生产规模；默认 HTTP，请置于内网或反向代理 TLS 之后；`data/master.key` 必须与数据一起备份，丢失将无法解密已加密文档。
- **未实现**：外发包（离线打开）、审批流、水印/截屏管控、USB 管控、进程白名单、报表与多租户。外发场景已按 [architecture.md](docs/architecture.md) 的 D5 决策（完全离线打开、接受无实时审计）预留设计。
- **Android 本期不纳入**：透明加密需要 DPC / Android Enterprise Work Profile 或自研安全容器，另行评估。

## 合规提示

本产品属于员工行为监控类软件。落地前必须完成：员工知情与书面告知、内部制度与用途限定、最小化采集（仅工作目录与必要审计字段）、审计数据访问权限与留存周期、遵守《个人信息保护法》《网络安全法》等适用法规。默认策略只保护管理员配置的工作目录，不采集个人文件内容。

## 测试

```bash
go test ./...                 # 含服务端 API 测试与 agent 端到端测试
GOOS=windows GOARCH=amd64 go build ./cmd/agent   # Windows 编译检查
```

## MVP 与目标架构

`docs/architecture.md` 定义的是**目标架构**；本仓库是为了尽快跑通闭环而做的 MVP 实现。两者差异如下，均需在试点/二期收敛：

| 维度 | 目标架构（architecture.md） | MVP 实现（本仓库） | 收敛计划 |
|---|---|---|---|
| Windows 透明加密 | Minifilter 驱动（明确否决 EFS） | NTFS EFS + 4663 审计，**仅作原型验证** | M1 换 minifilter；EFS 不作为交付形态 |
| macOS 透明加密 | ESF + FileProvider 加密域 | `.sgc` 容器 + 授权打开（architecture 的降级方案 I） | M2 评估 FileProvider 迁移成本，补 ESF 访问控制 |
| 文件加密算法 | SM4-GCM（默认） | SM4-CTR + 每块 HMAC-SM3（等价 AEAD 构造） | M1 切 SM4-GCM，容器格式升版 |
| 密钥体系 | RK→EMK→UK→DEK 四层，DEK 随文件头、KMS/HSM | 服务端主密钥包裹 DEK，SM2 封装下发，DEK 不随文件 | M1 引入 UK/EMK 分层与密钥托管 |
| 终端通信 | gRPC over HTTP/2 + mTLS 长连接 | JSON/HTTP 短轮询 + 终端密钥 + SM2 封装 | M1 换 gRPC/mTLS，保留现有鉴权模型 |
| 服务端存储 | PostgreSQL + Redis + 审计分区 | 单节点 JSON + 内存索引 | M1 迁 PostgreSQL，接口不变 |
| 管理台前端 | React 18 + Ant Design Pro | 零依赖原生 JS（由 Go embed 托管） | 按业务复杂度决定是否迁移 |
| 外发包 | 离线打开、SM2 签名、可缺省在线增强 | 未实现 | M2 按 D5 实现 |
| 移动端 | 明确排除 | 未实现 | 维持排除 |

## 下一步

1. Windows 内核 minifilter：进程级透明解密、防另存/截屏/打印、集中密钥托管（替代 EFS 限制）。
2. macOS FSKit / EndpointSecurity 透明层，替代容器 + 授权打开。
3. 外发包（`.sgx`）与离线阅读器：SM4 + 口令派生，打开不依赖服务端，仅记录制作审计（接受实时审计缺失）。
4. 审批流、外发管控、水印、USB/打印管控、报表与告警。
5. 服务端 PostgreSQL + 多节点、RBAC、TLS/国密证书、审计防篡改。
