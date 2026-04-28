# Production deployment

The loopback walkthrough in [quickstart.md](quickstart.md) gets you
running, but skips three things you need in production: a real TLS
endpoint on the server, persistent service supervision (systemd), and
the firewall posture that lets the public-relay model actually mean
"workers don't need an inbound port."

## Topology

```
                          public DNS + cert
                                  │
                           (443/HTTPS in)
                                  ▼
   ┌────────────────────┐   ┌──────────────────┐
   │ ctl on your laptop │ ─▶│ dragoon-server   │
   └────────────────────┘   │  (public host)   │
                            └──────────────────┘
                                    ▲
                                    │ outbound 443 only
                  ┌─────────────────┼─────────────────┐
                  │                 │                 │
            ┌─────────────┐  ┌─────────────┐   ┌─────────────┐
            │ worker A    │  │ worker B    │   │ worker C    │
            │ (lab-eu1)   │  │ (lab-us1)   │   │ (home-pi)   │
            └─────────────┘  └─────────────┘   └─────────────┘
```

The server is the **only** host with an inbound port open. Workers
sit behind whatever NAT/firewall they happen to be in — they only need
outbound HTTPS to reach the server.

## Server host

### 1. User and directories

```bash
sudo useradd --system --create-home --home /var/lib/dragoon dragoon
sudo install -d -o dragoon -g dragoon -m 0750 \
    /var/lib/dragoon/srv \
    /etc/dragoon \
    /var/log/dragoon
```

### 2. Install the binary

Pick one:

```bash
# As root, system-wide:
sudo cargo install --root /usr/local dragoon-server

# Or build from source on a beefy box and scp the binary:
cargo build --release -p dragoon-server
scp target/release/dragoon-server root@server:/usr/local/bin/
```

Workers don't need `dragoon-server`; ctl users don't need either of
the other two.

### 3. Server config

`/etc/dragoon/server.toml`:

```toml
[server]
data_dir   = "/var/lib/dragoon/srv"
bind_host  = "127.0.0.1"
bind_port  = 8765
public_url = "https://dragoon.example.com"   # what clients see

[storage]
soft_quota_bytes = 53687091200      # 50 GiB; warn above this
default_ttl_days = 30               # auto-expire artifacts older than this
hard_min_free_pct = 5               # refuse uploads below this much free disk

[security]
session_ttl_hours              = 12
totp_issuer                    = "dragoon (example.com)"
worker_register_code_ttl_sec   = 600   # 10 minutes; default is 3600
```

The `[storage]` and `[security]` sections are optional — sane defaults
apply if you omit them.

Tighten permissions:

```bash
sudo chown root:dragoon /etc/dragoon/server.toml
sudo chmod 0640 /etc/dragoon/server.toml
```

### 4. TLS termination

Dragoon's HTTP layer is plaintext — terminate TLS in front of it. Any
of these work:

#### Option A: nginx reverse proxy

`/etc/nginx/sites-available/dragoon`:

```nginx
server {
    listen 443 ssl http2;
    server_name dragoon.example.com;

    ssl_certificate     /etc/letsencrypt/live/dragoon.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/dragoon.example.com/privkey.pem;

    # workers stream large logs; bump these so big payloads don't
    # get truncated mid-flight
    client_max_body_size  256m;
    proxy_request_buffering off;
    proxy_buffering         off;
    proxy_read_timeout      120s;
    proxy_send_timeout      120s;

    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

#### Option B: caddy

`/etc/caddy/Caddyfile`:

```caddy
dragoon.example.com {
    reverse_proxy 127.0.0.1:8765 {
        flush_interval -1     # disable buffering for log streams
    }
}
```

Caddy auto-provisions Let's Encrypt certs; nginx needs `certbot` first.

#### Option C: Cloudflare Tunnel (zero inbound ports)

If you don't want to expose any inbound ports at all — useful when the
server runs in a home lab, behind CGNAT, or on a host you can't easily
get a public IP for — `cloudflared` builds an outbound tunnel from
your server to Cloudflare's edge, and Cloudflare terminates TLS on
your behalf. The server stays bound to `127.0.0.1` and the firewall
stays fully closed.

You'll need a domain on Cloudflare (free plan is fine).

Install `cloudflared`:

```bash
# Debian/Ubuntu
curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | \
    sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared $(lsb_release -cs) main" | \
    sudo tee /etc/apt/sources.list.d/cloudflared.list
sudo apt update && sudo apt install cloudflared

# or arch / nix / a static binary from
# https://github.com/cloudflare/cloudflared/releases
```

Authenticate, create the tunnel, point DNS at it:

```bash
sudo cloudflared tunnel login                       # opens a browser
sudo cloudflared tunnel create dragoon              # prints a UUID + creds path
sudo cloudflared tunnel route dns dragoon dragoon.example.com
```

The `create` step writes a credentials file to
`/root/.cloudflared/<UUID>.json` (or `~/.cloudflared/<UUID>.json`).
Move it where you want and reference it from the config:

```bash
sudo install -d -o cloudflared -g cloudflared -m 0750 /etc/cloudflared
sudo mv /root/.cloudflared/<UUID>.json /etc/cloudflared/
sudo chown cloudflared:cloudflared /etc/cloudflared/<UUID>.json
sudo chmod 0600 /etc/cloudflared/<UUID>.json
```

`/etc/cloudflared/config.yml`:

```yaml
tunnel: <UUID>
credentials-file: /etc/cloudflared/<UUID>.json

# Edge connection tuning. Defaults are fine for ctl traffic; the
# `connectTimeout` matters because worker long-polls hold connections
# for tens of seconds.
originRequest:
  connectTimeout: 30s
  noHappyEyeballs: true        # IPv6 fallback isn't needed for loopback
  # leave `disableChunkedEncoding` at its default (false) so `tail`
  # streams without buffering the whole response

ingress:
  - hostname: dragoon.example.com
    service: http://127.0.0.1:8765
  - service: http_status:404
```

Run it under systemd:

```bash
sudo cloudflared service install
sudo systemctl enable --now cloudflared.service
```

(`service install` reads the config you just wrote and generates the
unit file. If you want full control instead, write your own unit that
calls `cloudflared tunnel --config /etc/cloudflared/config.yml run`.)

Update `server.toml` so the `public_url` matches the hostname clients
actually see:

```toml
[server]
public_url = "https://dragoon.example.com"
```

In this mode you also want to **skip Section 6 below** (the inbound
443 firewall rule) — Cloudflare handles ingress, and opening 443 is
strictly worse since it gives an attacker a fallback target if the
tunnel is healthy.

Three caveats specific to dragoon over Cloudflare Tunnel:

1. **Free-plan body limit** — Cloudflare Free caps request bodies at
   100 MB. If a worker collects a tarball larger than that, the
   upload will fail at the edge with HTTP 413 before reaching the
   server. Either cap `--max-size` on `dragoon-ctl submit`, or move
   to a paid tier (200 MB on Pro, 500 MB on Business, 500 MB or
   bespoke on Enterprise). Logs are streamed in chunks and aren't
   affected.
2. **Idle timeouts** — Cloudflare's edge will close idle HTTP
   connections after ~100s. The worker's long-poll loop already runs
   well below that ceiling (`--poll-interval 3` by default), so this
   is fine in practice. Don't lower the worker poll interval *and*
   raise `originRequest.connectTimeout` past 90s without testing.
3. **No client IP in logs** — server-side audit entries see Cloudflare
   edge IPs, not the original ctl IP. If you need real client IPs,
   enable [Cloudflare Access policies](https://developers.cloudflare.com/cloudflare-one/identity/)
   and trust the `Cf-Connecting-IP` header at the dragoon-server
   layer (out of scope here).

### 5. systemd unit

`/etc/systemd/system/dragoon-server.service`:

```ini
[Unit]
Description=dragoon remote-executor server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=dragoon
Group=dragoon
ExecStart=/usr/local/bin/dragoon-server run --config /etc/dragoon/server.toml
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/dragoon /var/log/dragoon
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictNamespaces=true
RestrictRealtime=true

# Logging
StandardOutput=append:/var/log/dragoon/server.log
StandardError=append:/var/log/dragoon/server.log

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now dragoon-server.service
sudo systemctl status dragoon-server.service
```

### 6. Firewall

```bash
# allow only HTTPS (and SSH for ops)
sudo ufw default deny incoming
sudo ufw allow OpenSSH
sudo ufw allow 443/tcp
sudo ufw enable
```

Port 8765 stays bound to `127.0.0.1` — never expose it directly.

If you used **Option C (Cloudflare Tunnel)** above, drop the
`allow 443/tcp` line — `cloudflared` doesn't need any inbound ports,
and leaving 443 closed gives you the strongest posture (an attacker
can't bypass the tunnel). The complete rule set in that mode is just:

```bash
sudo ufw default deny incoming
sudo ufw allow OpenSSH
sudo ufw enable
```

## Bootstrap users and workers

Once the server is up, do this **on the server host** (the admin
subcommands talk to the SQLite DB directly, not through HTTP):

```bash
# create a user
sudo -u dragoon dragoon-server user create \
    --name alice --data-dir /var/lib/dragoon/srv

# (save the TOTP secret + recovery codes that print here)

# upload alice's public key
sudo -u dragoon dragoon-server user pubkey add \
    --user alice \
    --pub /tmp/alice_id_ed25519.pub \
    --data-dir /var/lib/dragoon/srv

# issue a registration code per worker (one-shot, 10-min TTL)
sudo -u dragoon dragoon-server token issue \
    --worker lab-eu1 --data-dir /var/lib/dragoon/srv
```

Hand the registration code to the worker operator over a secure
channel. Each code is single-use.

## Worker host

### 1. User and directories

On every execution box:

```bash
sudo useradd --system --create-home --home /var/lib/dragoon dragoon
sudo install -d -o dragoon -g dragoon -m 0750 \
    /var/lib/dragoon/wd \
    /etc/dragoon
```

### 2. Install the binary

The simplest path: `cargo install dragoon-worker` on the host. If the
host has no Rust toolchain (a Pi, a minimal container), build a static
musl binary on the server and ship it:

```bash
# on a beefy build host
cargo install --git https://github.com/cydia2001/dragoon --root /tmp/build dragoon-worker \
    --target x86_64-unknown-linux-musl
scp /tmp/build/bin/dragoon-worker root@worker:/usr/local/bin/

# or use the workspace's xtask:
cargo xtask deploy-worker --host root@worker
# detects uname -sm, picks the right musl target, scps + installs
```

See `cargo xtask doctor --triple <T>` if a particular target's musl
linker isn't on PATH.

### 3. Register

On the worker host, with the code you got from the server admin:

```bash
sudo -u dragoon dragoon-worker init \
    --server https://dragoon.example.com \
    --code   <one-shot-code> \
    --name   lab-eu1 \
    --workdir    /var/lib/dragoon/wd \
    --state-file /var/lib/dragoon/state.json
```

After this `init`, the registration code is consumed. The worker now
holds:

- a permanent worker identity and token in `state.json`;
- the server's task-signing public key, **TOFU-pinned**. The worker
  will refuse any task whose signature doesn't verify against this
  exact key. To rotate, you have to re-init.

Back up `state.json` like any other secret — losing it means
re-registering.

### 4. systemd unit

`/etc/systemd/system/dragoon-worker.service`:

```ini
[Unit]
Description=dragoon remote-executor worker (%i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=dragoon
Group=dragoon
ExecStart=/usr/local/bin/dragoon-worker run \
    --name %i \
    --state-file /var/lib/dragoon/%i.state.json \
    --workdir    /var/lib/dragoon/%i.wd \
    --server     https://dragoon.example.com
Restart=on-failure
RestartSec=5

# Don't lock down the FS — payloads need to write/read arbitrary
# directories *inside* the workdir. The worker spawns each task
# in its own setsid'd process group, so you DO want at least:
NoNewPrivileges=false      # tasks may want sudo; up to you
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Note this is a **template unit** (`@`) — enable one instance per
worker name:

```bash
sudo cp dragoon-worker.service /etc/systemd/system/dragoon-worker@.service
sudo systemctl daemon-reload
sudo systemctl enable --now dragoon-worker@lab-eu1.service
```

For the workdir, plan for: artifacts created by tasks, fetched files,
and the `pwd_state` cache. 5 GiB per worker is generous.

## Multi-worker setup

You can run an arbitrary number of workers against one server. Each
needs:

- a unique `--name` (used as the routing key in the per-worker queue);
- its own one-shot registration code (`dragoon-server token issue`);
- its own `state.json` (private — not shared between workers).

To list registered workers from the controller:

```bash
dragoon-ctl worker list
```

To target a specific one:

```bash
dragoon-ctl submit lab-us1 -c "uname -a"
```

Tasks for offline workers stay queued — when the worker reconnects, it
drains the queue in submit order (the per-worker monotonic
`worker_seq` enforces this; out-of-order tasks are rejected).

## Backups and disaster recovery

| What | Where | Why it matters |
|---|---|---|
| Server SQLite DB | `<data_dir>/dragoon.db` | Users, sessions, workers, task history |
| Server task-signing key | `<data_dir>/keys/task_signing.ed25519` | Lose this → every worker has to re-init |
| Server artifact store | `<data_dir>/artifacts/` | All collected files; large |
| Worker state | `<state-file>` per worker | Worker token + pinned server key |

Backup cadence we recommend:

- **DB + signing key**: nightly. They're tiny.
- **Artifact store**: depends on retention; bigger jobs are easier to
  re-run than to back up. The `default_ttl_days` setting auto-expires
  old artifacts so this directory doesn't grow unbounded.
- **Worker state**: backup once after `init` and again after any
  manual re-register. It rarely changes after that.

If you lose the server signing key, every worker must re-init against
the new key (TOFU pinning means they won't trust the new key
otherwise). If you lose a worker state file, run `init` again with a
fresh code — the server treats it as a new worker.

## Log rotation

The `StandardOutput=append:/var/log/dragoon/...` lines in the systemd
unit grow without bound. Add `/etc/logrotate.d/dragoon`:

```
/var/log/dragoon/*.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```

Server-side audit log entries (auth events, signed-request rejects)
are stored inside the SQLite DB, not the file logs — see
`dragoon-server audit --tail N` to read them.

## Health checks

The server exposes no health endpoint by design (it would be one
unauthenticated surface to defend). Instead:

```bash
# Is the controller still authenticated and is the server reachable?
dragoon-ctl worker list

# Per-worker liveness: any worker not seen for >5 minutes is suspect.
# `last_seen` is in the worker list output.
```

For uptime monitoring, the cheapest thing is to point a black-box
probe at `https://<host>/v1/auth/challenge?username=monitor` and
require an HTTP 200 — challenge generation is a public endpoint, so
this stays safe.

## Upgrades

Patch versions (`v0.1.x` → `v0.1.y`): roll the server, then the
workers, then ctl users. Wire format and SQLite schema are stable
within a minor.

Minor / major bumps: read the CHANGELOG. Server schema migrations are
forward-only; back up the DB first.

## When something goes wrong

| Symptom | First thing to check |
|---|---|
| ctl: `bad_signature` | Local clock skew (server enforces ±60 s); SSH key fingerprint mismatch; session expired (`dragoon-ctl logout && login`). |
| Worker offline | `journalctl -u dragoon-worker@<name>`; outbound 443 from the worker host; server reachability. |
| `bad_task_signature` in worker logs | Server signing key was rotated without re-init. Run `dragoon-worker init` against a fresh code. |
| Tasks stuck in `QUEUED` | Worker process is dead or wedged. Restart the unit. |
| Disk filling up | `default_ttl_days` not set, or set too high. Lower it and run the server's nightly cleanup (it's automatic on each tick). |

For deeper inspection: `dragoon-server audit --tail 100` shows recent
auth and signed-request events with the rejection reasons.
