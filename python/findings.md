# Findings

## 设计文档关键约束（来自 docs/plans/2026-04-27-remote-executor-design.md）

### 通信
- HTTPS + JSON
- Worker 3s poll，无反向连接
- ctl 业务请求**逐条 SSH 签名**（X-RE-Timestamp / Nonce / Key-Fingerprint / Signature 四头）
- canonical string 格式严格固定（见设计文档 §7.2）

### 任务模型
- 状态机：QUEUED → RUNNING → COMPLETED/FAILED/TIMEOUT；RUNNING → CANCELLING → CANCELLED
- pwd 持久化：包装命令打印 `__RE_PWD__:<path>`，worker 解析后持久化到 state.json
- collect glob，未声明则不收集
- 默认 limits：max_total_size=100MB, max_files=1000, timeout=null

### 安全
- 密码 argon2id；TOTP RFC 6238 30s/6 位；恢复码一次性
- SSH 公钥仅接受 ssh-ed25519 / rsa-sha2-512 (≥3072 位)
- nonce 5 分钟去重
- 时间戳 ±60s
- session 12h，绑定 (user_id, key_fingerprint)
- 全部 token hash 入库

### 协议端点摘要
- Worker: /v1/worker/{init, poll, log, finish, blob, fetch}
- ctl auth: /v1/auth/{challenge, login, logout}
- ctl 业务: /v1/workers, /v1/tasks (POST/GET), /v1/tasks/{id}/{cancel,log,artifacts/{name}}, /v1/workers/{name}/fetch

### 文件回收
- TTL 默认 7d；purged 标记保留审计
- 软配额 50GB，LRU；硬保护 5% 可用空间

## 实现注意点

- canonical body hash：空 body 用 `'0' * 64`，否则 sha256 hex
- Worker 包装 shell：`bash -c "cd '$STORED_PWD' && ( <user_payload> ); rc=$?; printf '\\n__RE_PWD__:%s\\n' \"$(pwd)\"; exit $rc"`
- worker 失活阈值：30s 无 poll 视为离线
- 数据库 WAL；SQLite stdlib

## 测试中的 SSH 签名方案

由于真实 ssh-agent 难在 CI 中模拟，在 ctl 侧定义 `Signer` 抽象：
- `AgentSigner`（生产）：通过 SSH_AUTH_SOCK 协议
- `KeySigner`（测试 + 用户允许时）：直接持有私钥（ed25519）走 SSHSIG 签名

服务端只需校验签名，不关心来源。
