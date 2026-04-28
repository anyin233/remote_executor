# remote-executor

> ## ⚠️ 免责声明 / Disclaimer
>
> 本项目实现的是**任意 shell 命令的远程执行**。使用者必须对所有使用行为承担
> **全部法律责任**，包括但不限于：未经授权访问、超出授权范围的使用、违反目标主机
> 所在法域相关法律法规（含《计算机信息系统安全保护条例》《网络安全法》以及目标系统
> 所属国家／地区的同类法律）的行为。**在部署或使用本工具前，请确保你已取得对所有
> 相关主机、网络以及数据的明确合法授权。** 作者与贡献者对因使用、误用或滥用本工具
> 所产生的任何直接或间接损失、纠纷与法律后果**概不负责**。
>
> *This project performs **remote execution of arbitrary shell commands**. Users
> assume **full legal responsibility** for all usage; the authors and
> contributors disclaim any liability for damages, disputes, or legal
> consequences arising from use, misuse, or abuse of this software. Use only
> with explicit, lawful authorization for every system, network, and dataset
> involved.*

A public-relay command executor for long-running experiments. The model is
**ctl → server → worker(s)** over HTTPS: every component connects out, so no
NAT/firewall holes are needed on the worker boxes.

See [docs/plans/2026-04-27-remote-executor-design.md](docs/plans/2026-04-27-remote-executor-design.md)
for the full design (auth model, protocol, state machine, etc.).

## Install (development)

```bash
uv sync --extra dev
uv run pytest          # runs the full unit + e2e suite (~155 tests)
uv run remote-executor --help
```

## Quick start (local, no TLS)

```bash
DATA=/tmp/re-demo
remote-executor server user create --name alice --data-dir $DATA
remote-executor server user pubkey add --user alice --pub ~/.ssh/id_ed25519.pub --data-dir $DATA
CODE=$(remote-executor server token issue --worker lab-w1 --data-dir $DATA | awk '{print $NF}')
remote-executor server run --bind 127.0.0.1:8000 --config /dev/null

# in another shell, on the worker box:
mkdir -p ~/exp1
remote-executor worker init --server http://127.0.0.1:8000 --code "$CODE" --name lab-w1 --workdir ~/exp1
remote-executor worker run --name lab-w1

# in another shell, on your laptop:
remote-executor ctl login --server http://127.0.0.1:8000 --username alice
remote-executor ctl worker list
TID=$(remote-executor ctl submit lab-w1 -c "echo hello && hostname")
remote-executor ctl tail "$TID"
remote-executor ctl status "$TID"
```

## Layout

```
src/remote_executor/
├── cli.py           # top-level typer entry
├── server/          # FastAPI app + sqlite + auth + storage + audit
├── worker/          # main loop, executor (PG + SIGTERM/SIGKILL),
│                    # collector, pwd persistence
├── ctl/             # CtlClient, KeyFileSigner / AgentSigner, CLI
└── shared/          # pydantic models, canonical signing, TOFU
```

## Authentication summary

### ctl → server

Every business request must carry **all** of:

- `Authorization: Bearer <session_token>`
- `X-RE-Timestamp` (±60 s window)
- `X-RE-Nonce` (5-min one-shot)
- `X-RE-Key-Fingerprint` (must match the session-bound fp)
- `X-RE-Signature` (SSH-wire ed25519 / rsa-sha2-512 signature over the
  canonical request bytes)

The four headers are produced by either ``KeyFileSigner`` (loaded private key)
or ``AgentSigner`` (talks to ``SSH_AUTH_SOCK`` — the recommended path).

### server → worker

Every task assignment is **signed** by a per-server ed25519 *task-signing
key*. The worker pins the server's public key during ``worker init`` and
verifies every task before executing the payload:

```
poll response  =>  SignedTask{ task, signature_b64, server_key_fingerprint }
```

The canonical bytes covered by the signature are immutable task fields
(``task_id``, ``worker_name``, ``kind``, ``payload``, ``collect``,
``limits``, ``fetch_path``) — server-mutated state (``state``, timestamps,
exit code) is excluded by design so the signature stays stable.

A worker that receives a task whose signature does not verify, or which is
addressed to a different ``worker_name``, marks the task ``FAILED`` with
``error="bad_task_signature: ..."`` and never executes the payload.

The worker also generates its own ed25519 keypair on first ``init`` and
uploads the public part to the server (``workers.client_pubkey``); this is
reserved for future worker→server reverse-direction signing and audit.

## Per-worker command queue (ordered)

Each worker has a strictly monotonic ``worker_seq`` (1, 2, 3, ...). Every
task assigned to that worker gets the next id; the id is part of the
signed canonical bytes. The worker persists ``last_task_seq`` in
``state.json`` and rejects any task whose seq is ``<= last_task_seq``,
guaranteeing ordered, replay-free execution.

``next_queued_for_worker`` peeks at the lowest-``worker_seq`` ``QUEUED``
task and atomically transitions it to ``RUNNING``, so submission order
== execution order.

## Controller message inbox (errors + state changes)

Each user has a per-user message queue. Server-side hooks enqueue:

- ``task_state``  — terminal transitions (COMPLETED, FAILED, CANCELLED, TIMEOUT)
- ``worker_error`` — worker reported an error (quota exceeded, kill timeout,
  bad task signature, out-of-order seq, …)

Each message carries: ``task_id``, ``worker_name``, ``error`` (short reason),
and a ``payload`` with ``state``, ``exit_code``, ``final_pwd``, and
``task_payload`` (the original command). Drain via:

```bash
remote-executor ctl events           # one shot, marks read
remote-executor ctl events --watch   # long-poll loop
remote-executor ctl events --all     # include already-read
```

Endpoints (signed): ``GET /v1/messages?since_id=N&long_poll=true`` and
``POST /v1/messages/ack`` (with ``{ids: [...]}``).

## Tests

- `tests/unit/`   — 168+ unit + integration tests (FastAPI TestClient)
- `tests/e2e/`    — full-process: real uvicorn + worker subprocess + ctl

Run only the e2e suite with ``uv run pytest tests/e2e``.
