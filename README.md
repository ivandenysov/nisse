# nisse

Fast, low-RAM, opinionated self-hosted runtime for deploying public single-binary + SQLite web apps inside hardened, air-gapped **gVisor** sandboxes.

## Features (Phase 1 MVP)

- **Single Rust binary** (`nisse`) combining the reverse proxy, automatic Let's Encrypt TLS (`rustls-acme` with live SAN reload and `:80` → HTTPS `308` redirect), healthcheck supervisor, SQLite backup/rollback engine, and SSH CLI.
- **Simple domain routing (`app name === subdomain`)**: app `notes` serves `notes.<domain>`, and the special app slug **`www`** serves the apex `<domain>` while returning a `308 Permanent Redirect` from `www.<domain>` → `<domain>`.
- **Hardened gVisor isolation** (`runsc --platform=systrap --network=none --host-uds=create --directfs=false --oci-seccomp=true`):
  - Runs on any Linux host (Cloud VPS, Mac Mini Linux VM, Raspberry Pi, old laptop).
  - Air-gapped sandboxes (`--network=none`) receive incoming HTTP/WebSocket traffic exclusively over per-app Unix domain sockets (`/run/nisse/app.sock`).
  - Minimal read-only distroless base rootfs, dropped capabilities, `noexec` `/data` and `/tmp`, and cgroups v2 memory/CPU/PID limits.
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

## Quickstart

```bash
# 1. Install verified gVisor (runsc) and build the minimal distroless base rootfs
sudo nisse setup
sudo nisse doctor

# 2. Start the HTTPS daemon (Let's Encrypt TLS on :443 + HTTP -> HTTPS 308 on :80)
sudo nisse serve --domain ivand.net --acme-email you@example.com
```

In a second terminal:

```bash
# 3. Pack a static site directory into a single binary and deploy as `www` (apex domain)
nisse-static-site-wrapper ./examples/static-site -o ./blog
sudo nisse app create www
sudo nisse deploy www ./blog

# 4. Inspect status, logs, and test the live app
sudo nisse ps
curl -i https://ivand.net/health
sudo nisse logs www -f
```

For production Linux servers, see [deploy/nisse.service](deploy/nisse.service).

## CLI Reference

| Command | Description |
| :--- | :--- |
| `nisse setup` | Download verified `runsc` and build the RO distroless base rootfs |
| `nisse doctor` | Verify kernel, cgroups v2, hardened `runsc`, and base rootfs |
| `nisse serve --domain D [--acme-email E]` | Run HTTPS proxy on `:443` (Let's Encrypt), `:80` → HTTPS `308` redirect, supervisor, and local IPC socket |
| `nisse app create <slug>` / `delete <slug>` | Register or delete an app |
| `nisse config show <slug>` | View per-app resource limits (`memory_mb`, `cpu_millicores`) |
| `nisse config set <slug> memory_mb=256 cpu_millicores=500` | Update per-app resource limits |
| `nisse deploy <slug> <binary>` | Snapshot DB, verify `/health` on cloned DB, and cut over |
| `nisse ps` | Show apps, status, release, RAM, request counts, and URLs |
| `nisse start\|stop\|restart <slug>` | Control app lifecycle |
| `nisse releases <slug>` | List release history and pre-deploy backups |
| `nisse rollback <slug> [release_id] [--restore-data]` | Roll back to a previous release (and optionally its SQLite snapshot) |
| `nisse logs <slug> [-f] [-n 100]` | View or follow app stdout/stderr logs |
| `nisse backup create\|list\|restore <slug>` | Create, list, or restore `.db.zst` SQLite snapshots |

## Building Apps for `nisse`

See [docs/app-development.md](docs/app-development.md), [`examples/static-site`](examples/static-site), and [`examples/notes`](examples/notes).
