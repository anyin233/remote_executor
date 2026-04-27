# Project skills for remote-executor

Three self-contained skills for any Claude Code agent working with this
project. They are auto-discovered from `.claude/skills/<name>/SKILL.md`.

| Skill | Use when |
|---|---|
| [`remote-executor-deploy-server`](./remote-executor-deploy-server/SKILL.md) | Standing up the relay: uvicorn boot, user creation with TOTP+SSH pubkey, worker register codes |
| [`remote-executor-deploy-worker`](./remote-executor-deploy-worker/SKILL.md) | Bringing up a worker on a target host — either the agent runs locally on the host or reaches it over SSH |
| [`remote-executor-send-command`](./remote-executor-send-command/SKILL.md) | Sending commands via ctl: login, submit, tail, cancel, pull, drain the message inbox for errors |

Each SKILL.md is meant to be read top-to-bottom — they include the exact
commands, expected outputs, verification checks, and troubleshooting
tables an agent needs to operate without further guidance.
