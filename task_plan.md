# Task Plan: Remote Executor 实现

## Goal
按照 `docs/plans/2026-04-27-remote-executor-design.md` 实现 remote-executor 三段架构（server / worker / ctl）的 v1，使用 Python（uv 管理），全程严格 TDD，每步原子化提交，最后跑完整端到端集成测试。

## Current Phase
Phase 1

## Phases

### Phase 1: 项目骨架 + 依赖
- [ ] uv init 项目，配置 pyproject.toml
- [ ] 创建 src/remote_executor 子包骨架（server/worker/ctl/shared）
- [ ] 配置 pytest, ruff
- [ ] 添加 .gitignore
- [ ] 提交：chore: init project skeleton with uv
- **Status:** in_progress

### Phase 2: shared 模型 + 协议常量（TDD）
- [ ] tests: pydantic 模型 round-trip（Task, TaskState, Limits, Artifact, LogChunk, WorkerHeartbeat 等）
- [ ] 实现 src/remote_executor/shared/models.py、constants.py
- [ ] 提交：feat(shared): add core pydantic models and constants
- **Status:** pending

### Phase 3: server DB schema + 迁移（TDD）
- [ ] tests: schema 创建、users / workers / tasks / pubkeys / sessions / nonces / audit / artifacts 表
- [ ] 实现 src/remote_executor/server/db.py（sqlite3 stdlib + WAL）
- [ ] 提交：feat(server): add sqlite schema and bootstrap
- **Status:** pending

### Phase 4: server 认证子系统（TDD）
- [ ] tests: argon2 密码 / TOTP / 恢复码 / session token 颁发与失效 / SSH 公钥指纹解析
- [ ] tests: SSH 签名 canonical string 构造与验证（ed25519 + rsa-sha2-512）
- [ ] tests: nonce 重放、时间戳窗口、fingerprint 不一致拒绝
- [ ] 实现 server/auth.py + server/signing.py
- [ ] 提交：feat(server): add password/totp/ssh-signature auth
- **Status:** pending

### Phase 5: server FastAPI 路由（TDD）
- [ ] tests via TestClient: /v1/auth/{challenge,login,logout}
- [ ] tests via TestClient: /v1/workers, /v1/tasks (POST/GET/cancel/log/artifacts)
- [ ] tests: /v1/worker/{init,poll,log,finish,blob,fetch}
- [ ] 实现 server/app.py + server/routes/*
- [ ] 提交：feat(server): add http api routes
- **Status:** pending

### Phase 6: server 任务状态机 + blob 存储（TDD）
- [ ] tests: 状态机迁移 QUEUED→RUNNING→COMPLETED/FAILED/TIMEOUT/CANCELLED
- [ ] tests: blob 写入、按 task 组织、TTL/quota GC
- [ ] 实现 server/storage.py + 状态机 helpers
- [ ] 提交：feat(server): add task state machine and blob storage
- **Status:** pending

### Phase 7: server 审计日志（TDD）
- [ ] tests: audit_log 写入路径覆盖（login 成功/失败、submit、cancel、签名失败原因）
- [ ] 实现 server/audit.py + 钩入路由
- [ ] 提交：feat(server): add audit logging
- **Status:** pending

### Phase 8: worker 主循环（TDD）
- [ ] tests: pwd_state 解析 `__RE_PWD__:<path>`、剥除标记、解析失败保留旧值
- [ ] tests: glob collect + 限额计算
- [ ] tests: 子进程启动 / SIGTERM / SIGKILL（用 sleep 真实子进程）
- [ ] tests: poll/log/finish 用 httpx mock
- [ ] 实现 worker/runner.py、pwd_state.py、collector.py、config.py
- [ ] 提交：feat(worker): add main loop with pwd persistence and collector
- **Status:** pending

### Phase 9: ctl 客户端（TDD）
- [ ] tests: TOFU known_hosts 写入与 pin 校验
- [ ] tests: ssh-agent 签名头构造（用临时 sshd-style 测试 key + 模拟 agent socket）
- [ ] tests: login / submit / tail / cancel / pull / fetch（httpx mock）
- [ ] 实现 ctl/client.py、ctl/commands.py、ctl/agent.py
- [ ] 提交：feat(ctl): add cli with ssh-agent signing and tofu
- **Status:** pending

### Phase 10: 顶层 CLI 入口
- [ ] cli.py: typer 子命令树 server/worker/ctl
- [ ] tests: typer CliRunner smoke test 各子命令
- [ ] 提交：feat(cli): wire top-level entry point
- **Status:** pending

### Phase 11: 端到端集成测试
- [ ] tests/e2e: 启动真 uvicorn server + 真 worker subprocess + ctl 调用
- [ ] e2e 用例：
  - submit echo / 流式 stdout / collect 文件 / pull
  - cd 后 pwd 持久（连续两个任务）
  - cancel 长任务 SIGTERM 路径
  - bad TOTP 拒绝、签名缺失/重放/换 fp 拒绝
  - TTL/quota GC 触发
- [ ] 提交：test(e2e): full end-to-end coverage
- **Status:** pending

### Phase 12: 收尾
- [ ] README 启动指南
- [ ] 跑全套 pytest，确认绿
- [ ] 提交：docs: add quickstart README
- **Status:** pending

## Key Questions
1. 测试中如何模拟 ssh-agent？→ 直接用 cryptography 生成 ed25519 key，自己实现 SSH wire format 签名（不通过 agent），ctl 端开抽象 `Signer` 接口便于注入。
2. e2e 是否使用 LE TLS？→ 使用自签证书 + TOFU，避免外部依赖。
3. SQLite 并发？→ WAL + 短事务，单进程 uvicorn 即可，先不做异步连接池。
4. ssh 签名 namespace？→ 使用 SSH SIG protocol（"file" namespace 或自定义 "remote-executor"），便于复现。决定用 SSHSIG with namespace="remote-executor".

## Decisions Made
| Decision | Rationale |
|----------|-----------|
| 用 stdlib sqlite3，不引入 SQLAlchemy | 单文件 SQLite 写入路径少；schema 简单；少一层抽象易调试。|
| ctl signer 抽象成接口 | 测试时注入内存 signer；生产用 ssh-agent；解耦 |
| canonical string 严格按设计文档 | 与文档一致，避免实现漂移 |
| SSHSIG namespace "remote-executor@v1" | 与 git/openssh 习惯一致，避免明文裸签 |
| typer 作为 CLI 框架 | 类型友好，子命令树清晰 |
| 不在提交信息中加任何 AI 共著者 | 用户明确要求 |

## Errors Encountered
| Error | Attempt | Resolution |
|-------|---------|------------|
|       | 1       |            |

## Notes
- 全程使用 uv（按用户全局规则 `/uv`）
- 提交格式：semantic commit（feat/fix/docs/test/refactor/chore），不带 Co-Authored-By
- 每完成一个 phase 必更新 progress.md 与本文件
- 错误必记录到 Errors 表
