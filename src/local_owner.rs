//! Owner and isolated bridge transports. Socket checks complement bearer authentication.
//! A process with the owner's UID is still inside the trust boundary.
use anyhow::{Result, ensure};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
};
use tokio::net::{UnixListener, UnixStream};

fn check(dir: &Path, socket: bool) -> Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    let m = fs::symlink_metadata(dir)?;
    ensure!(
        m.is_dir() && m.uid() == uid && m.mode() & 0o777 == 0o700,
        "owner directory must be private (0700) and owned by this user"
    );
    if socket {
        let m = fs::symlink_metadata(dir.join("owner.sock"))?;
        ensure!(
            m.file_type().is_socket() && m.uid() == uid && m.mode() & 0o777 == 0o600,
            "unsafe owner socket"
        );
    }
    Ok(())
}

/// Call only after acquiring the wallet instance lock.
pub fn bind(dir: &Path) -> Result<UnixListener> {
    check(dir, false)?;
    let path = dir.join("owner.sock");
    if path.try_exists()? || path.is_symlink() {
        check(dir, true)?;
        ensure!(
            matches!(std::os::unix::net::UnixStream::connect(&path),Err(e) if e.kind()==std::io::ErrorKind::ConnectionRefused),
            "owner listener already active"
        );
        fs::remove_file(&path)?;
    }
    // Publish only after restricting permissions. Avoid changing process-wide umask.
    let stage = tempfile::Builder::new()
        .prefix(".s")
        .rand_bytes(5)
        .tempdir_in(dir)?;
    let tmp = stage.path().join("s");
    let listener = UnixListener::bind(&tmp)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(tmp, path)?;
    Ok(listener)
}
pub async fn send(
    dir: &Path,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
    owner_proof: Option<&str>,
) -> Result<serde_json::Value> {
    use anyhow::Context;
    use http_body_util::{BodyExt, Full, Limited};
    use hyper::{Request, body::Bytes};
    check(dir, true).context(crate::owner_cli::OwnerUnavailable)?;
    let stream = UnixStream::connect(dir.join("owner.sock"))
        .await
        .context(crate::owner_cli::OwnerUnavailable)?;
    ensure!(
        stream.peer_cred()?.uid() == rustix::process::geteuid().as_raw(),
        "owner listener UID mismatch"
    );
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let data = body
        .map(serde_json::to_vec)
        .transpose()?
        .unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header("host", "127.0.0.1:8091")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(proof) = owner_proof {
        builder = builder.header("x-signet-owner-proof", proof);
    }
    let req = builder.body(Full::new(Bytes::from(data)))?;
    let res = sender.send_request(req).await?;
    let status = res.status();
    let bytes = Limited::new(res.into_body(), 16 * 1024 * 1024)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("incomplete or oversized owner response"))?
        .to_bytes();
    if !status.is_success() {
        return Err(crate::owner_cli::OwnerStatus(status.as_u16()).into());
    }
    if bytes.is_empty() {
        return Ok(serde_json::json!({"ok":true}));
    }
    Ok(serde_json::from_slice(&bytes)?)
}
/// Publish a bridge socket in a pre-provisioned, setgid per-wallet directory.
/// The worker can traverse this directory but cannot replace its contents.
#[cfg(target_os = "linux")]
pub fn bind_bridge(path: &Path) -> Result<UnixListener> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing bridge directory"))?;
    ensure!(
        path == dir.join("bridge.sock"),
        "expected a bridge.sock path"
    );
    let uid = rustix::process::geteuid().as_raw();
    ensure!(
        dir.is_absolute() && dir.canonicalize()? == dir,
        "use a canonical bridge directory"
    );
    for parent in dir.ancestors() {
        let m = fs::symlink_metadata(parent)?;
        ensure!(
            m.is_dir() && (m.uid() == uid || m.uid() == 0) && m.mode() & 0o022 == 0,
            "unsafe bridge path"
        );
    }
    let m = dir.metadata()?;
    ensure!(
        m.uid() == uid && m.mode() & 0o7777 == 0o2750,
        "expected wallet-owned 2750 bridge directory"
    );
    let path = dir.join("bridge.sock");
    if path.try_exists()? || path.is_symlink() {
        let old = fs::symlink_metadata(&path)?;
        ensure!(
            old.file_type().is_socket()
                && old.uid() == uid
                && matches!(std::os::unix::net::UnixStream::connect(&path),Err(e) if e.kind()==std::io::ErrorKind::ConnectionRefused),
            "unsafe or active bridge socket"
        );
        fs::remove_file(&path)?;
    }
    let stage = tempfile::Builder::new()
        .prefix(".b")
        .rand_bytes(5)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)?;
    let tmp = stage.path().join("s");
    let listener = UnixListener::bind(&tmp)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o660))?;
    ensure!(
        tmp.metadata()?.gid() == m.gid(),
        "bridge socket group mismatch"
    );
    fs::rename(tmp, path)?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn private_listener_and_stale_recovery() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
        let l = bind(p)?;
        check(p, true)?;
        assert!(bind(p).is_err());
        drop(l);
        drop(bind(p)?);
        fs::remove_file(p.join("owner.sock"))?;
        std::os::unix::fs::symlink("absent", p.join("owner.sock"))?;
        assert!(bind(p).is_err());
        fs::set_permissions(p, fs::Permissions::from_mode(0o755))?;
        assert!(check(p, false).is_err());
        Ok(())
    }
}
