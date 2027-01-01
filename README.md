# nisse

Fast, low-RAM, opinionated self-hosted runtime for deploying public single-binary + SQLite web apps inside hardened, air-gapped **gVisor** sandboxes.

## Features (Phase 1 MVP)

- **Single Rust binary** (`nisse`) combining the reverse proxy, automatic Let's Encrypt TLS (`rustls-acme`), healthcheck supervisor, SQLite backup/rollback engine, and SSH CLI.
- **Hardened gVisor isolation** (`runsc --platform=systrap --network=none --host-uds=create --directfs=false --oci-seccomp=true`):
  - Runs on any Linux host (Cloud VPS, Mac Mini Linux VM, Raspberry Pi, old laptop).
  - Air-gapped sandboxes (`--network=none`) receive incoming HTTP/WebSocket traffic exclusively over per-app Unix domain sockets (`/run/nisse/app.sock`).
  - Minimal read-only distroless base rootfs, dropped capabilities, `noexec` `/data` and `/tmp`, and cgroups v2 memory/CPU/PID limits.
- **Safe stop-and-swap deploys & instant rollbacks**:
  - Snapshots `/data/app.db` online via `VACUUM INTO` (`.db.zst`) before every deploy.
  - Boots the new binary in an isolated test sandbox against a cloned copy of `app.db` and checks `GET /health` before touching the live app.
  - Rolls back binary-only or binary + pre-deploy SQLite snapshot in one command.

## Quickstart

```bash
# 1. Build nisse and the starter example app
cargo build --release -p nisse -p notes

# 2. Install verified gVisor (runsc) and build the minimal distroless base rootfs
./target/release/nisse setup
./target/release/nisse doctor

# 3. Start the daemon (HTTP on :8080 locally, or add --domain example.com --tls for HTTPS)
./target/release/nisse serve --port 8080
```

In a second terminal:

```bash
# 4. Register an app and deploy the compiled binary
./target/release/nisse app create notes
./target/release/nisse deploy notes ./target/release/notes

# 5. Inspect status, logs, and test the live app
./target/release/nisse ps
curl -H 'Host: notes.localhost:8080' http://127.0.0.1:8080/health
./target/release/nisse logs notes -f
```

## CLI Reference

| Command | Description |
| :--- | :--- |
| `nisse setup` | Download verified `runsc` and build the RO distroless base rootfs |
| `nisse doctor` | Verify kernel, cgroups v2, hardened `runsc`, and base rootfs |
| `nisse serve [--port 8080] [--domain D --tls]` | Run reverse proxy, healthcheck supervisor, and local IPC socket |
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

See [docs/app-development.md](docs/app-development.md) and [`examples/notes`](examples/notes).
