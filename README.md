# nisse

Fast, low-RAM, opinionated self-hosted runtime for deploying public single-binary + SQLite web apps inside hardened, air-gapped **gVisor** sandboxes on a Linux VPS.

## Features (Phase 1 MVP)

- **Single Rust binary** (`nisse`) combining the HTTPS reverse proxy, automatic Let's Encrypt TLS (`rustls-acme` with live SAN reload and `:80` → HTTPS `308` redirect), shared authentication (`https://auth.<domain>`), healthcheck supervisor, SQLite backup/rollback engine, and SSH CLI.
- **Shared authentication & private-by-default apps**: single sign-on across all apps using `Argon2id` (64 MiB + 256-bit host pepper), 30-day sliding sessions, per-IP/subnet rate limiting + adaptive self-hosted Proof-of-Work (`altcha`), CLI-generated one-time invite/reset URLs, and per-user app access grants.
- **Simple domain routing (`app name === subdomain`)**: app `notes` serves `notes.<domain>`, the reserved `auth` subdomain hosts sign-in/account links (`https://auth.<domain>`), and the special app slug **`www`** serves the apex `<domain>` while returning a `308 Permanent Redirect` from `www.<domain>` → `<domain>`.
- **Hardened gVisor isolation** (`runsc --platform=systrap --network=none --host-uds=create --directfs=false --oci-seccomp=true`):
  - Runs on any Linux VPS without `/dev/kvm` or Docker.
  - Air-gapped sandboxes (`--network=none`) receive incoming HTTP/WebSocket traffic exclusively over per-app Unix domain sockets (`/run/nisse/app.sock`).
  - Minimal read-only distroless base rootfs, dropped capabilities, `noexec` `/data` and `/tmp`, non-root UID `1000`, and cgroups v2 memory/CPU/PID limits.
- **Safe stop-and-swap deploys & instant rollbacks**:
  - Snapshots `/data/app.db` online via `VACUUM INTO` (`.db.zst`) before every deploy.
  - Boots the new binary in an isolated test sandbox against a cloned copy of `app.db` and checks `GET /health` before touching the live app.
  - Rolls back binary-only or binary + pre-deploy SQLite snapshot in one command.

## Install

```bash
cargo install nisse
# Optional: one-command static site packer for HTML/CSS/JS folders
cargo install nisse-static-site-wrapper
```

Or build from source:

```bash
cargo build --release -p nisse -p nisse-static-site-wrapper -p notes
```

## DNS Setup

Before running `nisse serve --domain example.com`, point your domain at your VPS:

| Type | Name | Value | Purpose |
| :--- | :--- | :--- | :--- |
| `A` | `@` | `<VPS IPv4>` | Apex domain IPv4 (`example.com`, served by app `www`) |
| `A` | `*` | `<VPS IPv4>` | Subdomains IPv4 (`www` redirect + every `<slug>.example.com` app) |
| `AAAA` | `@` | `<VPS IPv6>` | Apex domain IPv6 (`example.com`, served by app `www`) |
| `AAAA` | `*` | `<VPS IPv6>` | Subdomains IPv6 (`www` redirect + every `<slug>.example.com` app) |

- **DNS proxies (e.g. Cloudflare):** Use **DNS-only** (proxy disabled) so Let's Encrypt TLS-ALPN-01 reaches `nisse` directly on port `443`.

Verify propagation before starting `nisse`:

```bash
dig +short example.com www.example.com test.example.com
```

## Quickstart (on a Linux VPS)

> `nisse` runs as `root` (or via `sudo`) so it can bind ports `80`/`443` and enforce cgroups v2 limits + UID `1000` inside gVisor sandboxes.

```bash
# 1. Install verified gVisor (runsc) and build the minimal distroless base rootfs
sudo nisse setup
sudo nisse doctor

# 2. Start the HTTPS daemon in the background (Let's Encrypt TLS on :443 + HTTP :80 -> HTTPS 308)
sudo nisse serve --domain example.com

# 3. Create your first admin user (open the printed one-time invite URL in a browser)
sudo nisse user create --admin

# 4. Pack a static site directory into a single binary and deploy as `www` (make it public)
nisse-static-site-wrapper ./examples/static-site -o ./blog
sudo nisse app create www
sudo nisse config set www access=public
sudo nisse deploy www ./blog

# 5. Inspect status, logs, and verify the live app
sudo nisse ps
curl -i https://example.com/health
sudo nisse logs www -f
```

For `systemd` auto-start across reboots, see [deploy/nisse.service](deploy/nisse.service) (uses `--foreground`).

## CLI Reference

| Command | Description |
| :--- | :--- |
| `nisse setup` | Download verified `runsc` and build the RO distroless base rootfs |
| `nisse doctor` | Verify kernel, cgroups v2, hardened `runsc`, and base rootfs |
| `nisse serve --domain D [--foreground]` | Start HTTPS daemon (`:443` Let's Encrypt, `:80` → HTTPS `308`, supervisor, local IPC) |
| `nisse shutdown` | Stop the background `nisse` daemon and all running app sandboxes |
| `nisse app create <slug>` / `delete <slug>` | Register or delete an app |
| `nisse config show <slug>` | View per-app config (`access`, `memory_mb`, `cpu_millicores`) |
| `nisse config set <slug> access=public\|private memory_mb=256` | Update app visibility or resource limits |
| `nisse user create [--admin]` | Generate a single-use 24h invite URL (`https://auth.<domain>/invite/...`) |
| `nisse user reset-password <username>` | Revoke sessions and generate a single-use 1h password reset URL |
| `nisse user delete <username>` | Delete user and immediately revoke all sessions |
| `nisse user list` / `set-admin <username> true\|false` | List users or change admin role |
| `nisse access grant\|revoke\|list <slug> [username]` | Manage per-user access grants on private apps |
| `nisse deploy <slug> <binary>` | Snapshot DB, verify `/health` on cloned DB, and cut over |
| `nisse ps` | Show apps, status, release, RAM, request counts, and URLs |
| `nisse start\|stop\|restart <slug>` | Control app lifecycle |
| `nisse releases <slug>` | List release history and pre-deploy backups |
| `nisse rollback <slug> [release_id] [--restore-data]` | Roll back to a previous release (and optionally its SQLite snapshot) |
| `nisse logs <slug> [-f] [-n 100]` | View or follow app stdout/stderr logs |
| `nisse backup create\|list\|restore <slug>` | Create, list, or restore `.db.zst` SQLite snapshots |

## Building Apps for `nisse`

See [docs/app-development.md](docs/app-development.md), [`examples/static-site`](examples/static-site), and [`examples/notes`](examples/notes).

## License

`nisse` is licensed under [AGPL-3.0-only](LICENSE). Examples under `examples/` are MIT-licensed; apps you build and deploy on `nisse` may use any license you choose.
