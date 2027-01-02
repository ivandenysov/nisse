# Developing `nisse`-Compatible Apps

A `nisse` app is a single Linux executable compiled for the target host architecture (`aarch64` or `x86_64`) with any frontend assets embedded inside the binary and persistent state stored in SQLite.

## Runtime Contract

Hardcode these fixed paths and behaviors in your app binary:

| Requirement | Fixed Value |
| :--- | :--- |
| **Executable location** | `/app/server` (mounted read-only) |
| **HTTP listen socket** | Unix domain socket `/run/nisse/app.sock` |
| **Healthcheck endpoint** | `GET /health` returning HTTP `2xx` |
| **SQLite database** | `/data/app.db` |
| **Temporary files** | `/tmp` (32 MiB in-memory `tmpfs`) |
| **Graceful shutdown** | Handle `SIGTERM`, drain requests, checkpoint/close SQLite, exit `0` |

### 1. Listening on `/run/nisse/app.sock`

Remove any stale socket file on startup, bind `/run/nisse/app.sock`, and set mode `0660` (so the host reverse proxy can connect cleanly):

```rust
let sock = std::path::Path::new("/run/nisse/app.sock");
let _ = std::fs::remove_file(sock);
let listener = tokio::net::UnixListener::bind(sock)?;
std::fs::set_permissions(sock, std::os::unix::fs::PermissionsExt::from_mode(0o660))?;
```

In Go:

```go
os.Remove("/run/nisse/app.sock")
ln, err := net.Listen("unix", "/run/nisse/app.sock")
os.Chmod("/run/nisse/app.sock", 0660)
```

### 2. SQLite Conventions

Open `/data/app.db` with WAL mode and a busy timeout, and run idempotent `CREATE TABLE IF NOT EXISTS` / schema migrations on startup:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
```

- **Pre-deploy check**: Before stopping the live version during `nisse deploy`, `nisse` clones `/data/app.db` into an isolated test sandbox, starts the new binary, and probes `GET /health`. Verify your DB connection inside `GET /health` (e.g. `SELECT 1`) so broken migrations abort the deploy before touching production.
- **Clean shutdown**: On `SIGTERM`, finish in-flight requests and run `PRAGMA wal_checkpoint(TRUNCATE);` before exiting. `nisse` waits up to 5 seconds during deploy cutover.

### 3. Embedding Frontend Assets

Keep the deployment a single binary by embedding HTML/CSS/JS directly:

- **Rust**: `include_str!("index.html")` / `include_bytes!(...)` (or `rust-embed` for a built Vite/React `dist/` directory).
- **Go**: `//go:embed dist/*` with `embed.FS`.

### 4. Sandbox Environment

Every app runs inside a hardened gVisor (`runsc --platform=systrap`) sandbox:

- **Filesystem**: `/` and `/app/server` are read-only. Only `/data` and `/tmp` (32 MiB) are writable, and both are mounted `noexec,nosuid,nodev`.
- **Libraries**: The base rootfs includes the host's core `libc`/dynamic loader and CA certificates. Static binaries (Go `CGO_ENABLED=0`, Rust `musl`) and standard dynamically linked binaries built for the host Linux distro both work; bundle SQLite statically (e.g., `rusqlite` with `features = ["bundled"]` or pure-Go `modernc.org/sqlite`).
- **Networking**: Sandboxes run with `--network=none` and serve incoming HTTP requests exclusively over `/run/nisse/app.sock`.
- **Logging**: Write logs to `stdout` / `stderr`; `nisse` timestamps, rotates, and persists them to `nisse logs <slug> [-f]`.

### 5. Authentication & User Identity Headers

`nisse` manages shared authentication and per-app access control at the reverse proxy (`https://auth.<domain>`). Apps receive verified user headers whenever a signed-in user makes a request (and all client-supplied `X-Nisse-*` headers are stripped before forwarding):

| Header | Example | Notes |
| :--- | :--- | :--- |
| `X-Nisse-User` | `alice` | Authenticated username |
| `X-Nisse-User-Id` | `usr_9f3c...` | Stable unique user ID |
| `X-Nisse-Role` | `admin` or `user` | Platform role (`admin` has access to all apps) |

- Private apps (the default for new apps) require sign-in plus either admin role or an explicit `nisse access grant <slug> <username>` before any request reaches your binary.
- Public apps (`nisse config set <slug> access=public`) allow anonymous requests (with no `X-Nisse-*` headers) and attach verified `X-Nisse-*` headers when the visitor is signed in.
- The `nisse_session` SSO cookie is stripped from inbound `Cookie` headers before forwarding, and upstream `Set-Cookie` headers may only set host-only app cookies.

## Packaging a Static Site

To deploy any folder of static assets (HTML, CSS, JS, images, nested folders) as a single `nisse` binary with zero Rust code, install [`nisse-static-site-wrapper`](../crates/nisse-static-site-wrapper) and run one command:

```bash
cargo install nisse-static-site-wrapper
nisse-static-site-wrapper ./path/to/site -o ./blog

sudo nisse app create www
sudo nisse deploy www ./blog
```

`nisse-static-site-wrapper` packs the directory into a self-contained Linux ELF binary matching the host CPU architecture (`aarch64` or `x86_64`). When `nisse` runs it inside gVisor, it loads the embedded files into memory, sets MIME types via `mime_guess`, supports `ETag` (`304 Not Modified`), handles directory index URLs (`/post` → `308` `/post/` → `post/index.html`), serves optional `404.html`, and responds `200 OK` on `/health`.

## Reference Examples

- [`examples/static-site`](../examples/static-site) — Sample static HTML/CSS directory packaged with `nisse-static-site-wrapper`.
- [`examples/notes`](../examples/notes) — Minimal Rust + SQLite web app with embedded HTML/JS:

```bash
cargo build --release -p notes
sudo nisse app create notes
sudo nisse deploy notes target/release/notes
```
