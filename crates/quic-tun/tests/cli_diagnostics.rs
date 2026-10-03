mod common;

use std::{process::Stdio, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use common::{
    identity, psk, resolver, shutdown, spawn_server_with_mode_override, test_server_tls_with_pin,
    TestResult,
};
use nsp_quic_tun::ModeOverride;
use tokio::{net::UdpSocket, process::Command};

#[tokio::test]
async fn binary_reports_client_warnings_on_stderr() -> TestResult<()> {
    let (tls, pin) = test_server_tls_with_pin()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let server = spawn_server_with_mode_override(
        "127.0.0.1:0".parse()?,
        upstream.local_addr()?,
        tls,
        resolver(vec![(psk(13), identity(13))]),
        ModeOverride::ForceDatagram,
        Arc::new(|| Some(1500)),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    let child = Command::new(env!("CARGO_BIN_EXE_nsp-quic-tun"))
        .args(["client", "--remote", &server_addr.to_string()])
        .args(["--sni", "localhost", "--pin", &hex::encode(pin)])
        .args(["--psk", &B64.encode(psk(13)), "--local", "127.0.0.1:0"])
        .args(["--mode", "stream"])
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await??;
    let stderr = String::from_utf8_lossy(&output.stderr);

    if output.status.success() {
        return Err(format!("expected a failing exit, stderr: {stderr}").into());
    }
    if !stderr.contains("QUIC tunnel mode mismatch") {
        return Err(format!("expected the mismatch warning on stderr, got: {stderr}").into());
    }

    shutdown(server).await
}

#[tokio::test]
async fn closed_stderr_does_not_stop_the_client() -> TestResult<()> {
    let (tls, _) = test_server_tls_with_pin()?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let server = spawn_server_with_mode_override(
        "127.0.0.1:0".parse()?,
        upstream.local_addr()?,
        tls,
        resolver(vec![(psk(14), identity(14))]),
        ModeOverride::ForceDatagram,
        Arc::new(|| Some(1500)),
    )
    .await?;
    let server_addr = server
        .local_addr()
        .ok_or("listener not bound after readiness")?;

    // A wrong pin keeps the client reconnecting and logging warnings.
    let mut child = Command::new(env!("CARGO_BIN_EXE_nsp-quic-tun"))
        .args(["client", "--remote", &server_addr.to_string()])
        .args(["--sni", "localhost", "--pin", &hex::encode([0_u8; 32])])
        .args(["--psk", &B64.encode(psk(14)), "--local", "127.0.0.1:0"])
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    drop(child.stderr.take());
    tokio::time::sleep(Duration::from_millis(1500)).await;

    if let Some(status) = child.try_wait()? {
        return Err(format!("client exited after its stderr closed: {status}").into());
    }

    child.kill().await?;
    shutdown(server).await
}
