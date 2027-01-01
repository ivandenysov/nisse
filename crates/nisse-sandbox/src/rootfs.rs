use anyhow::{bail, Context, Result};
use nisse_core::DataPaths;
use sha2::{Digest, Sha512};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tokio::process::Command;
use tracing::info;

/// Finds an available `runsc` binary: prefers `<data_root>/bin/runsc`, then `$PATH`.
pub fn find_runsc(paths: &DataPaths) -> Option<PathBuf> {
    let managed = paths.runsc_path();
    if managed.is_file() {
        return Some(managed);
    }
    for candidate in ["/usr/local/bin/runsc", "/usr/bin/runsc"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            let p = Path::new(dir).join("runsc");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Downloads and SHA-512 verifies the official gVisor `runsc` binary for the current
/// Linux CPU architecture into `<data_root>/bin/runsc`.
pub async fn ensure_runsc(paths: &DataPaths, force_download: bool) -> Result<PathBuf> {
    paths.ensure_base_dirs()?;
    if !force_download {
        if let Some(existing) = find_runsc(paths) {
            info!(path = %existing.display(), "using existing runsc binary");
            return Ok(existing);
        }
    }

    let arch = match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        other => bail!("unsupported architecture '{other}' for gVisor runsc"),
    };

    let base_url = format!("https://storage.googleapis.com/gvisor/releases/release/latest/{arch}");
    let archive_url = format!("{base_url}/gvisor.tar.zstd");
    let sha_url = format!("{base_url}/gvisor.tar.zstd.sha512");

    let tmp_archive = paths.bin_dir().join("gvisor.tar.zstd");
    let tmp_sha = paths.bin_dir().join("gvisor.tar.zstd.sha512");

    info!(url = %archive_url, "downloading official gVisor release archive");
    curl_download(&archive_url, &tmp_archive).await?;
    curl_download(&sha_url, &tmp_sha).await?;

    let sha_text = fs::read_to_string(&tmp_sha)
        .with_context(|| format!("failed to read {}", tmp_sha.display()))?;
    let expected_hash = sha_text
        .split_whitespace()
        .next()
        .context("malformed gvisor.tar.zstd.sha512 file")?
        .to_lowercase();

    let actual_hash = sha512_file(&tmp_archive)?;
    if actual_hash != expected_hash {
        let _ = fs::remove_file(&tmp_archive);
        let _ = fs::remove_file(&tmp_sha);
        bail!(
            "gVisor archive SHA-512 verification failed: expected {expected_hash}, got {actual_hash}"
        );
    }

    let extract_res = extract_gvisor_archive(&tmp_archive, &paths.bin_dir());
    let _ = fs::remove_file(&tmp_archive);
    let _ = fs::remove_file(&tmp_sha);
    extract_res?;

    let dest = paths.runsc_path();
    if !dest.is_file() {
        bail!("`runsc` binary not found after extracting gVisor archive");
    }
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;

    info!(path = %dest.display(), "installed verified gVisor runsc");
    Ok(dest)
}

fn extract_gvisor_archive(archive_path: &Path, dst_dir: &Path) -> Result<()> {
    let file = fs::File::open(archive_path)?;
    let decoder = zstd::stream::Decoder::new(file)?;
    let mut archive = tar::Archive::new(decoder);

    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel_path = entry.path()?.into_owned();
        // Guard against path traversal in archive entries
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("unsafe path '{}' in gVisor archive", rel_path.display());
        }
        let target = dst_dir.join(&rel_path);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.header().entry_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = fs::File::create(&target)?;
            std::io::copy(&mut entry, &mut out)?;
            if let Ok(mode) = entry.header().mode() {
                fs::set_permissions(&target, fs::Permissions::from_mode(mode | 0o755))?;
            } else {
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    Ok(())
}

async fn curl_download(url: &str, dest: &Path) -> Result<()> {
    let status = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--output",
            dest.to_str().context("non-utf8 download path")?,
            url,
        ])
        .status()
        .await
        .context("failed to invoke curl to download runsc")?;
    if !status.success() {
        bail!("curl failed downloading {url} (exit {status})");
    }
    Ok(())
}

fn sha512_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Builds a minimal, shell-less, read-only distroless base rootfs at
/// `<data_root>/runtime-base/` containing only the host dynamic linker/libc and CA certs.
pub fn build_distroless_base(paths: &DataPaths) -> Result<PathBuf> {
    let base = paths.runtime_base_dir();
    if base.exists() {
        fs::remove_dir_all(&base)
            .with_context(|| format!("failed to clear old runtime-base at {}", base.display()))?;
    }

    // Create minimal directory tree + mountpoints
    for rel in [
        "app",
        "data",
        "dev",
        "etc/ssl/certs",
        "proc",
        "run/nisse",
        "sys",
        "tmp",
        "lib",
        "usr",
    ] {
        fs::create_dir_all(base.join(rel))?;
    }
    // Create placeholder file so OCI can bind-mount a single binary directly at /app/server
    fs::write(base.join("app/server"), b"")?;
    fs::set_permissions(base.join("app/server"), fs::Permissions::from_mode(0o555))?;
    fs::set_permissions(base.join("tmp"), fs::Permissions::from_mode(0o1777))?;

    // Copy minimal C runtime loader & core shared libraries from host so both
    // static binaries and dynamically linked binaries built for this Linux distro work cleanly.
    let (lib_subdir, ld_link_path, core_libs): (&str, &str, &[&str]) =
        match std::env::consts::ARCH {
            "aarch64" => (
                "lib/aarch64-linux-gnu",
                "lib/ld-linux-aarch64.so.1",
                &[
                    "ld-linux-aarch64.so.1",
                    "libc.so.6",
                    "libm.so.6",
                    "libgcc_s.so.1",
                    "libstdc++.so.6",
                    "libpthread.so.0",
                    "libdl.so.2",
                    "librt.so.1",
                    "libresolv.so.2",
                ],
            ),
            "x86_64" => (
                "lib/x86_64-linux-gnu",
                "lib64/ld-linux-x86-64.so.2",
                &[
                    "ld-linux-x86-64.so.2",
                    "libc.so.6",
                    "libm.so.6",
                    "libgcc_s.so.1",
                    "libstdc++.so.6",
                    "libpthread.so.0",
                    "libdl.so.2",
                    "librt.so.1",
                    "libresolv.so.2",
                ],
            ),
            other => bail!("unsupported architecture '{other}'"),
        };

    let target_lib_dir = base.join(lib_subdir);
    fs::create_dir_all(&target_lib_dir)?;
    if let Some(parent) = base.join(ld_link_path).parent() {
        fs::create_dir_all(parent)?;
    }

    // Copy dynamic linker directly to its exact expected ELF interpreter path
    let host_ld = Path::new("/").join(ld_link_path);
    if host_ld.exists() {
        let canonical = fs::canonicalize(&host_ld)?;
        fs::copy(&canonical, base.join(ld_link_path))?;
        fs::set_permissions(base.join(ld_link_path), fs::Permissions::from_mode(0o755))?;
    }

    // Copy each core shared lib if present on host (search common Debian/Ubuntu/Alpine/Fedora paths)
    let search_dirs = [
        format!("/{lib_subdir}"),
        "/usr/lib/aarch64-linux-gnu".to_string(),
        "/usr/lib/x86_64-linux-gnu".to_string(),
        "/lib64".to_string(),
        "/usr/lib64".to_string(),
        "/lib".to_string(),
        "/usr/lib".to_string(),
    ];

    for lib_name in core_libs {
        for dir in &search_dirs {
            let candidate = Path::new(dir).join(lib_name);
            if candidate.exists() {
                if let Ok(canonical) = fs::canonicalize(&candidate) {
                    let dst = target_lib_dir.join(lib_name);
                    fs::copy(&canonical, &dst)?;
                    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
                    // Also mirror into /lib for non-multiarch distros
                    let flat_dst = base.join("lib").join(lib_name);
                    if !flat_dst.exists() {
                        let _ = fs::copy(&canonical, &flat_dst);
                        let _ = fs::set_permissions(&flat_dst, fs::Permissions::from_mode(0o755));
                    }
                    break;
                }
            }
        }
    }

    // Symlink /usr/lib -> ../lib so lookups in /usr/lib resolve cleanly too
    std::os::unix::fs::symlink("../lib", base.join("usr/lib"))?;

    // Copy CA bundle if present on host
    for ca_candidate in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        if Path::new(ca_candidate).is_file() {
            fs::copy(ca_candidate, base.join("etc/ssl/certs/ca-certificates.crt"))?;
            break;
        }
    }

    // Minimal /etc identity & resolver files (no shell)
    fs::write(
        base.join("etc/passwd"),
        "root:x:0:0:root:/:/sbin/nologin\nnisse:x:1000:1000:nisse:/:/sbin/nologin\n",
    )?;
    fs::write(
        base.join("etc/group"),
        "root:x:0:\nnisse:x:1000:\n",
    )?;
    fs::write(base.join("etc/hosts"), "127.0.0.1 localhost\n")?;
    fs::write(base.join("etc/nsswitch.conf"), "hosts: files\n")?;

    info!(path = %base.display(), "built minimal distroless runtime-base");
    Ok(base)
}

pub fn runtime_base_is_ready(paths: &DataPaths) -> bool {
    let base = paths.runtime_base_dir();
    base.join("app/server").exists()
        && base.join("data").is_dir()
        && base.join("run/nisse").is_dir()
        && base.join("etc/passwd").is_file()
        && !base.join("bin/sh").exists()
}
