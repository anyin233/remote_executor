# Remote Executor — 设计文档

- 日期：2026-04-27
- 状态：设计已确认，待实现
- 语言：Python，uv 管理依赖

## 1. 目标与非目标

### 目标
- 在任意可访问公网的设备上跑长时间实验，**不再受本地 ↔ 远端 ssh 断开影响**
- 通过公网中转的"管理端 → 服务端 → 客户端"三段架构分发 shell 命令
- 命令产生的 stdout / stderr / 声明的输出文件全部回收到服务端
- 管理端可实时跟随日志、随时取消正在运行的任务
- 同一台物理机可并行启动多个 worker 实例，各自独立维护工作目录
- **强认证**：管理端用户登录强制 password + TOTP，且**每条 ctl→server 请求都必须用用户预先注册的 SSH 私钥签名**，server 验签通过后方可执行

### 非目标
- 不做交互式 shell（需要 stdin 实时回话的请继续用 ssh + tmux）
- 不做大规模调度 / 资源匹配 / 队列优先级（worker 显式命名指派即可）
- 不做集群级监控、指标系统（如有需要外接 Prometheus 等）
- 不做跨用户权限矩阵（先支持单租户多用户，后续按需扩展）

## 2. 架构总览

```
┌────────────┐   HTTPS    ┌────────────────┐   HTTPS poll  ┌──────────────┐
│ controller │ ─────────▶ │     server     │ ◀──────────── │   worker(s)  │
│  (ctl)     │ ◀───────── │ (FastAPI+SQLite│ ─────────────▶│  (执行端)    │
└────────────┘            │ + blob store)  │               └──────────────┘
                          └────────────────┘
```

- **controller (`ctl`)**：管理端 CLI，工程师在本机使用。提交任务、tail 日志、取消任务、查询状态、拉取产物。
- **server**：唯一公网组件。维护 worker 注册表、任务队列、日志/产物存储、用户与 token、审计日志。
- **worker**：跑在实验机上的常驻进程。每 3s HTTP poll server 拉任务，串行执行，把日志增量与产物上传回 server。

通信协议统一为 HTTPS + JSON（文件用 multipart 或 chunked）。所有 worker 与 ctl 都是 server 的 client，没有任何反向连接，彻底回避 NAT/防火墙问题。

## 3. 组件详细设计

### 3.1 Server

职责：
1. 用户/Worker 凭据管理（密码、TOTP、SSH 公钥注册表）
2. **每条 ctl→server 请求的 SSH 签名验证**（详见 §7.2）
3. 任务收发与生命周期推进
4. 日志增量缓冲与 long-poll 转发
5. 产物存储与 TTL/配额清理
6. 审计日志（含每条请求的签名 key fingerprint，提供不可抵赖性）

技术栈：
- FastAPI + uvicorn（async I/O，OpenAPI 自动生成）
- SQLite（WAL 模式，单实例足以支撑数百 worker、数千任务/天）
- 本地文件系统存储 blob，按 `<data_dir>/blobs/<task_id>/...` 组织
- TLS：生产用 Let's Encrypt（要求绑定域名）；开发/内网用自签证书 + 客户端 TOFU pin 指纹（首次连接保存到本地 `~/.config/remote-executor/known_hosts`）
- 启动：`remote-executor server run --config server.toml`

### 3.2 Worker

职责：
1. 启动时用注册码换取持久 worker token
2. 每 3 秒 poll server `/v1/worker/poll`，附带 worker token、当前状态（IDLE / BUSY）、心跳时间
3. 收到任务后串行执行，过程中：
   - 增量上传 stdout/stderr（每 2s 或 64KB 触发一次 flush）
   - 在 poll 响应中接收取消信号 → 给子进程 group 发 SIGTERM，10s 后 SIGKILL
4. 任务完成后：
   - 按 `collect` 通配符列表收集文件，校验大小/数量阈值
   - 解析末尾 `__PWD__:<path>` 标记更新自身 pwd 状态
   - 上传产物 + 终态信息（exit_code、final_pwd、收集文件清单、错误原因）
5. 持久化最少状态到 `<worker_data_dir>/state.json`：`pwd`、`worker_token`、`server_url`、最近 N 个任务记录索引（用于断电恢复）

启动：`remote-executor worker run --name lab-server-exp1 --workdir /home/me/exp1`

每个 worker 实例 = 一个具名工作上下文。同机多 worker 用不同 `--name` 与不同 `--workdir` 启动，server 端用 `(worker_name)` 唯一标识。

### 3.3 Controller (`ctl`)

CLI 子命令（详见 §10）：

```
remote-executor ctl login                       # 用户名+密码+TOTP，换 12h session
remote-executor ctl worker list
remote-executor ctl submit <worker> -c "<cmd>"  # 单条命令
remote-executor ctl submit <worker> -f run.sh   # 提交脚本
  [--collect "outputs/*.log,results/**/*.json"] # 声明回收
  [--timeout 3600]                              # 任务级超时（秒）
remote-executor ctl tail <task_id>              # 实时跟随日志
remote-executor ctl cancel <task_id>
remote-executor ctl status <task_id>
remote-executor ctl pull <task_id> [--out ./]   # 下载产物到本地
remote-executor ctl fetch <worker> --path /abs/dir --glob "*.ckpt"
                                                # 不依赖任务，按需拉文件
```

## 4. 任务模型

### 4.1 任务对象（核心字段）

```jsonc
{
  "task_id": "tsk_01HXY...",
  "worker_name": "lab-server-exp1",
  "submitter": "alice",
  "kind": "command" | "script",
  "payload": "python train.py --epochs 100",  // 或脚本全文
  "collect": ["outputs/*.log", "results/**/*.json"],
  "limits": {
    "max_total_size_bytes": 104857600,  // 默认 100 MB
    "max_files": 1000,
    "timeout_sec": null                  // null = 无超时
  },
  "state": "QUEUED",
  "submitted_at": "2026-04-27T10:00:00Z",
  "started_at": null,
  "finished_at": null,
  "exit_code": null,
  "final_pwd": null,
  "artifacts": [],   // [{path, size, sha256}, ...]
  "error": null      // 收集超限 / 超时 / 取消等原因
}
```

### 4.2 状态机

```
QUEUED ──▶ RUNNING ──▶ COMPLETED
              │   ├──▶ FAILED      (exit_code != 0)
              │   ├──▶ TIMEOUT     (limits.timeout_sec 触发)
              │   ▼
           CANCELLING ──▶ CANCELLED
```

- `QUEUED → RUNNING`：worker 拉到任务并开始执行
- `RUNNING → CANCELLING`：用户调用 cancel，server 标记，worker 下次 poll 拿到信号
- `CANCELLING → CANCELLED`：worker 已 SIGTERM/SIGKILL 子进程并完成清理上传

### 4.3 PWD 持久化机制

worker 执行任务时使用包装：
```bash
bash -c "cd '$STORED_PWD' && ( <user_payload> ); rc=$?; printf '\n__RE_PWD__:%s\n' \"$(pwd)\"; exit $rc"
```

- 用户脚本里的 `cd` 自然在子 shell 里生效
- 末尾打印的 `__RE_PWD__:<path>` 由 worker 解析（从输出末端正则提取）后更新内存与磁盘的 pwd
- 解析失败（脚本异常崩溃）时保留原 pwd 不变
- 此标记被流式日志器在最终上传前剥除，用户的 stdout 视图里看不到这行

## 5. 通信协议

### 5.1 Worker ↔ Server

| 端点 | 方法 | 说明 |
|---|---|---|
| `/v1/worker/init` | POST | 用一次性注册码换取持久 worker token |
| `/v1/worker/poll` | POST | 心跳 + 拉取下一个任务或取消信号；body 带 `{worker_token, current_task_id?, status}` |
| `/v1/worker/log` | POST | 上传日志增量；body `{task_id, seq, stream, data_b64}` |
| `/v1/worker/finish` | POST | 上报任务终态；触发产物上传流程 |
| `/v1/worker/blob` | POST (multipart) | 分块上传产物文件 |
| `/v1/worker/fetch` | POST (multipart) | 响应 `ctl fetch` 的按需文件拉取 |

### 5.2 Controller ↔ Server

**所有 ctl→server 请求**（除 `/v1/auth/challenge` 外）都必须携带以下 4 个签名头，详见 §7.2：

```
X-RE-Timestamp:        <unix epoch seconds>
X-RE-Nonce:            <128-bit random, base64url>
X-RE-Key-Fingerprint:  SHA256:<base64url of ssh key fingerprint>
X-RE-Signature:        <base64 ssh signature of canonical request>
```

| 端点 | 方法 | 说明 |
|---|---|---|
| `/v1/auth/challenge` | POST | 取一次性 challenge（用于 login 阶段证明 SSH 私钥所有权） |
| `/v1/auth/login` | POST | 用户名 + 密码 + TOTP + challenge 签名 → 12h session token（绑定本次使用的 key fingerprint） |
| `/v1/auth/logout` | POST | 失效 session |
| `/v1/workers` | GET | 列出 worker、在线状态、当前 pwd、当前任务 |
| `/v1/tasks` | POST | 提交任务 |
| `/v1/tasks/{id}` | GET | 查询任务 |
| `/v1/tasks/{id}/cancel` | POST | 取消 |
| `/v1/tasks/{id}/log` | GET | long-poll 拉日志增量 (`?since_seq=N`) |
| `/v1/tasks/{id}/artifacts/{name}` | GET | 下载产物 |
| `/v1/workers/{name}/fetch` | POST | 触发按需文件回收任务 |

### 5.3 日志增量协议

- worker 把 stdout/stderr 各自维护一个单调递增的 `seq`（字节偏移）
- 每次 flush 上传 `(stream, seq, bytes)`，server 顺序写入 blob 文件并维护 `(task_id, stream) → 当前 seq` 索引
- ctl `tail` 用 `GET /v1/tasks/{id}/log?since_seq=...&stream=stdout`，long-poll 至多 25s 或有新内容即返回

## 6. 文件回收

### 6.1 任务声明式收集

- 任务提交时 `collect` 字段是 glob 列表，**未声明则不收集任何文件**（仅 stdout/stderr）
- glob 解析在 worker 端用 Python `pathlib.Path.glob` / `glob.glob(recursive=True)`
- 限额：默认 `max_total_size = 100 MB`、`max_files = 1000`，可任务级覆盖
- 超限处理：**整体失败**，`error = "collect quota exceeded"`，不上传任何产物，stdout/stderr 仍保留

### 6.2 按需拉取

`ctl fetch <worker> --path <abs_path> --glob <pattern>`：

- 等价于在 server 上创建一个不执行任何命令的"拉取任务"
- worker 收到后只做文件收集（仍受 limits 约束），上传完成
- 返回 `task_id`，可走相同的 `pull` 命令下载

### 6.3 服务端保留策略

- **TTL**：默认 7 天，到期物理删除 blob，DB 行保留并标记 `purged=true`（保留审计能力）
- **软配额**：server 配置 `data_dir.soft_quota_bytes`（默认 50 GB），超过时按 LRU（最后访问时间）逐个清理已 ≥1 天的任务产物，直到回到阈值的 90%
- **硬保护**：当 server 磁盘可用空间 < 5%，拒绝新的 worker blob 上传，任务标记为 `FAILED: server_storage_full`

## 7. 安全模型

### 7.1 四类凭据

| 类型 | 颁发 | 存储 | 用途 |
|---|---|---|---|
| Worker token | server 上 `token issue --worker <name>` 生成一次性注册码（10 分钟有效），worker `init` 时换发持久 token | server: SQLite (`workers.token_hash`)，worker: 本地 0600 权限文件 | 所有 worker→server 请求的 `Authorization: Bearer` |
| User credential | `user create --name alice` → 设置密码 + 自动生成 TOTP secret + 10 个恢复码 | server: SQLite (`users.password_hash`, `totp_secret_enc`, `recovery_codes_hash`) | 登录第一/第二因子 |
| **User SSH public key** | 用户在 server 上注册自己的 SSH 公钥（一个用户可有多把） | server: SQLite (`user_pubkeys: user_id, fingerprint, pubkey_pem, label, added_at, revoked_at`) | **每条 ctl→server 请求的签名验证**（详见 §7.2） |
| Session token | 登录成功后颁发，绑定到本次登录用的 key fingerprint | server: SQLite + ttl=12h；ctl: `~/.config/remote-executor/session` 0600 | 标识当前登录会话；session 失效后所有签名请求一律拒绝 |

- 密码：argon2id
- TOTP：RFC 6238，30s 步长，6 位
- 恢复码：每个一次性，用于 TOTP 设备丢失
- Token 全部以 hash 存库，泄露 DB 不直接等于泄露 token；SSH 私钥永远不离开用户机器（server 只存公钥）

### 7.2 SSH 私钥请求签名（强制）

**威胁动机**：Session token 是 bearer credential，一旦被窃（恶意代理、日志泄露、终端被植入）即可冒充用户。叠加请求级 SSH 签名后，攻击者必须同时拿到用户的 SSH 私钥（通常驻留在 `ssh-agent` / 1Password / Yubikey 中）才能伪造请求。

#### 注册公钥

```
remote-executor server user pubkey add    --user alice --label laptop --pub ~/.ssh/id_ed25519.pub
remote-executor server user pubkey list   --user alice
remote-executor server user pubkey revoke --user alice --fingerprint SHA256:...
```

- 接受算法：`ssh-ed25519`（首选）、`rsa-sha2-512` (≥ 3072 位)；拒绝 `ssh-dss`、`ssh-rsa` (SHA-1)
- 用户至少注册 1 把公钥才能登录；可注册多把（笔记本 / 台式 / CI runner 各一）

#### 登录流程

1. ctl `POST /v1/auth/challenge` → server 返回 `{challenge, expires_at}`（128-bit 随机，60s TTL，一次性）
2. ctl 收集：用户名 + 密码 + 当前 TOTP code + 用 SSH 私钥对 challenge 的签名 + 使用的 key fingerprint
3. ctl `POST /v1/auth/login` 提交以上信息
4. server 校验：
   - 密码（argon2id）
   - TOTP code（30s 滑窗，允许 ±1 步）
   - challenge 仍有效且未被使用过
   - fingerprint 属于该用户且未 revoke
   - SSH 签名对 challenge 校验通过
5. 全部通过 → 颁发 12h session token，token 内部绑定 `(user_id, key_fingerprint)`

#### 每条业务请求签名

- **Canonical string**（待签明文，逐字节序列化）：
  ```
  RE-V1\n
  <HTTP_METHOD>\n
  <REQUEST_PATH_WITH_QUERY>\n
  <X-RE-Timestamp>\n
  <X-RE-Nonce>\n
  <SHA256(BODY) hex, 空 body 用 64 个 '0'>\n
  ```
- ctl 用 `ssh-agent` 协议（`SSH_AUTH_SOCK`）请求 agent 对该字符串签名 — 与用户已有的 git 签名链路完全一致，**无需新建密钥/无需新工具**
- 签名结果（SSH wire format）base64 后塞到 `X-RE-Signature`
- server 校验顺序：
  1. `X-RE-Timestamp` 在 `now ± 60s` 范围内（防慢速重放）
  2. `(user_id, X-RE-Nonce)` 不在最近 5 分钟的 nonce 缓存（SQLite 表，TTL 索引清理）— 防快速重放
  3. session token 仍有效，且其绑定的 fingerprint == `X-RE-Key-Fingerprint`（防换 key 攻击）
  4. fingerprint 属于该用户、未 revoke、算法在白名单
  5. 用对应公钥验签 canonical string
- 任一步失败 → `401 Unauthorized` + 审计 log（含 fingerprint、原因），不返回具体错误细节给 ctl

#### 实现要点

- ctl 端用 [`paramiko`](https://www.paramiko.org/) 的 agent client 或直接走 `SSH_AUTH_SOCK` 协议；优先支持 1Password 的 `op-ssh-sign`、`ssh-agent`、`gpg-agent` 通用入口
- server 端用 `cryptography` 库解析 SSH 公钥与签名（`load_ssh_public_key`、`Ed25519PublicKey.verify`）
- nonce 缓存表 `nonces(user_id, nonce, expires_at)`，主键 `(user_id, nonce)`，过期由后台定时清理
- 由于签名涉及 body hash，**不能在中间代理改写 body**；server 配置文件需明确告知运维"严禁在反代加 body 修改/压缩重写"

### 7.3 TLS

- 生产：必须 HTTPS。推荐 Let's Encrypt + 域名
- 开发/内网：自签证书 + TOFU。worker/ctl 首次连接时把 server cert 的 SHA-256 fingerprint 写到 `~/.config/remote-executor/known_hosts`，之后每次连接 pin 校验，不匹配则拒绝并报警（类似 ssh）

### 7.4 审计日志

server 端 `audit_log` 表，每条记录：

```
ts | actor (user|worker) | action | target | key_fingerprint | metadata_json
```

记录的事件：login（含失败）、submit、cancel、fetch、user/worker 创建与吊销、token 颁发与失效、配额清理、**所有签名验证失败**（含失败原因：bad_sig / replay / clock_skew / unknown_fp / revoked_fp）。`key_fingerprint` 字段对每条管理端请求都填充，提供命令的不可抵赖证据。

### 7.5 命令限制（可选未来项）

设计上不强制做命令白名单——本工具的预设是"可信内部团队跑实验"。如未来要支持半信任用户，再加 `forbidden_pattern` 配置和提交前正则校验。

## 8. 失败与恢复

| 场景 | 行为 |
|---|---|
| Worker 进程崩溃 | 重启后从 `state.json` 恢复 pwd 与 worker_token，下次 poll 时若 server 仍持有未结束任务，server 会标记该任务为 `FAILED: worker_restart`；丢失的日志/产物不可恢复 |
| Worker 网络断 | poll 失败按指数退避重试（上限 60s）。已运行的本地任务**继续跑**，恢复网络后日志增量补传、最终 finish 上报 |
| Server 重启 | SQLite 持久化全部状态。`RUNNING` 任务保持原状，等下次 worker poll 时双方同步 |
| Server 宕机 | worker 的 poll 会失败，本地任务继续；ctl tail 会断流，重连后从 `since_seq` 续读 |
| Worker 离线 | 30s 无 poll 视为离线；超过 5 分钟仍离线且当前有 RUNNING 任务，server 标记 `task.error = "worker_lost"`（但不强制改成 FAILED——等 worker 回来时双方协商决定） |
| 取消超时 | SIGTERM 后 10s 内进程未退出 → SIGKILL；如 KILL 也未生效（罕见，僵尸态），worker 把任务标 `CANCELLED` 并附 `error = "kill_timeout"`，进程信息记入审计 |

## 9. 配置

### 9.1 Server 配置（`server.toml`）

```toml
[server]
bind = "0.0.0.0:8443"
data_dir = "/var/lib/remote-executor"
public_url = "https://re.example.com"

[tls]
mode = "letsencrypt"            # letsencrypt | self_signed | provided
domain = "re.example.com"
# cert_file = "..."             # 当 mode = provided 时
# key_file  = "..."

[storage]
soft_quota_bytes = 53687091200   # 50 GiB
default_ttl_days = 7
hard_min_free_pct = 5

[security]
session_ttl_hours = 12
totp_issuer = "RemoteExecutor"
worker_register_code_ttl_sec = 600
```

### 9.2 Worker 配置（CLI 参数 + `~/.config/remote-executor/worker.toml`）

```toml
[worker]
name = "lab-server-exp1"
server_url = "https://re.example.com"
workdir = "/home/me/exp1"
poll_interval_sec = 3
log_flush_sec = 2
log_flush_bytes = 65536
state_file = "~/.local/state/remote-executor/lab-server-exp1.json"
```

## 10. CLI 完整列表

```
remote-executor server run [--config FILE]
remote-executor server user create        --name NAME
remote-executor server user passwd        --name NAME
remote-executor server user revoke        --name NAME
remote-executor server user pubkey add    --user NAME --label LABEL --pub FILE
remote-executor server user pubkey list   --user NAME
remote-executor server user pubkey revoke --user NAME --fingerprint FP
remote-executor server token issue        --worker NAME
remote-executor server token revoke       --worker NAME
remote-executor server gc                 # 手动触发 TTL/配额清理
remote-executor server audit tail [-n N]

remote-executor worker run    [--name N --server URL --workdir DIR]
remote-executor worker init   --server URL --code CODE --name N --workdir DIR
remote-executor worker status

remote-executor ctl login [--ssh-key PATH | --ssh-fingerprint FP]
                                            # 当 ssh-agent 中有多把已注册公钥时显式选择
remote-executor ctl worker list
remote-executor ctl submit WORKER (-c "cmd" | -f script.sh) [--collect GLOB[,GLOB...]] [--timeout SEC] [--max-size BYTES] [--max-files N]
remote-executor ctl tail TASK_ID [--stream stdout|stderr|both]
remote-executor ctl cancel TASK_ID
remote-executor ctl status TASK_ID
remote-executor ctl pull TASK_ID [--out DIR]
remote-executor ctl fetch WORKER --path PATH --glob GLOB [--out DIR]
remote-executor ctl logout
```

## 11. 项目结构（建议）

```
remote_executor/
├── pyproject.toml          # uv 管理
├── README.md
├── docs/
│   └── plans/
│       └── 2026-04-27-remote-executor-design.md
├── src/remote_executor/
│   ├── __init__.py
│   ├── cli.py              # 顶层 typer/click 入口
│   ├── server/
│   │   ├── app.py          # FastAPI app
│   │   ├── routes/         # /v1/auth, /v1/worker, /v1/tasks ...
│   │   ├── db.py           # SQLite schema + 迁移
│   │   ├── storage.py      # blob 读写、TTL/配额 GC
│   │   ├── auth.py         # password、TOTP、session、token
│   │   └── audit.py
│   ├── worker/
│   │   ├── runner.py       # 主循环、子进程管理、日志流式上传
│   │   ├── pwd_state.py
│   │   └── config.py
│   ├── ctl/
│   │   ├── client.py       # 同步 HTTP client + TOFU
│   │   └── commands.py     # 各 CLI 子命令
│   └── shared/
│       ├── models.py       # pydantic 模型，三端共用
│       ├── constants.py
│       └── tofu.py         # 证书指纹 pin 实现
└── tests/
    ├── unit/
    └── e2e/                # 起本地 server + worker 跑端到端
```

## 12. 依赖（候选）

| 用途 | 库 |
|---|---|
| HTTP server | fastapi, uvicorn[standard] |
| HTTP client | httpx |
| CLI | typer 或 click |
| 模型/校验 | pydantic v2 |
| DB | sqlite3 (stdlib) + sqlalchemy 可选 |
| 密码哈希 | argon2-cffi |
| TOTP | pyotp |
| **SSH key 解析与签名验证** | cryptography（公钥解析 + Ed25519/RSA verify） |
| **SSH agent 签名（ctl 端）** | paramiko 的 agent client，或直连 `SSH_AUTH_SOCK` |
| TLS（自签 + LE） | cryptography, certbot 外置或 acme.sh |
| 测试 | pytest, pytest-asyncio, httpx mock |

## 13. 测试策略

- **单元**：pwd 解析、glob 匹配、配额计算、状态机迁移、TOTP 校验、TOFU 指纹
- **协议**：FastAPI TestClient 模拟 worker poll/log/finish 全流程
- **端到端**：tests/e2e 起真实 uvicorn server + 一个本地 worker subprocess + ctl 调用，验证：
  - 提交简单命令、stdout 流式回传、产物收集、pull 下载
  - 提交多步脚本、`cd` 后 pwd 持久
  - 取消长任务，确认 SIGTERM/SIGKILL 路径
  - worker 中途断网（用代理注入失败）后恢复
  - TTL/配额清理触发
- **安全**：错误密码/错误 TOTP 拒绝、token revoke 后立即生效、过期注册码拒绝；**SSH 签名校验全套**（缺签名头、时间戳超窗、nonce 重放、key fingerprint 不属于该用户、用错 key、被 revoke 的 key、伪造签名）一律拒绝并写审计日志

## 14. 开放问题 / 后续可扩展

不在 v1 范围内，但设计已为之留口：

1. **结构化进度**：worker 解析约定的 `__RE_PROGRESS__:<json>` 标记并上报，ctl 可显示进度条
2. **多用户权限矩阵**：用户↔worker 的 ACL（目前所有登录用户对所有 worker 等权）
3. **Webhook**：任务完成时回调外部 URL
4. **跨 server 联邦**：多个 server 互相同步元数据，应对地理分布
5. **WebSocket 流式**：替换 long-poll 拉日志，降低延迟（HTTP 已能满足体验，YAGNI）
6. **OIDC / SSO**：替换密码+TOTP 登录
