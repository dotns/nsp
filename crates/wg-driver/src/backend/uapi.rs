//! Read-only WireGuard UAPI socket for the userspace device.
//!
//! `wg show` reads a userspace WireGuard device through the
//! [configuration protocol] on `/var/run/wireguard/<interface>.sock`.
//! The socket answers `get` from the device and refuses `set`: peers
//! come only from the database through the reconciler, and a `wg set`
//! would drift from it.
//!
//! [configuration protocol]: https://www.wireguard.com/xplatform/#configuration-protocol

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nsplane_uapi::Uapi;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

/// Where `wg` looks for userspace devices.
const SOCK_DIR: &str = "/var/run/wireguard";

/// `errno` answered to a `set`: EPERM.
const SET_REFUSED: i32 = 1;
/// `errno` answered to anything but `get` and `set`: EINVAL.
const UNKNOWN_REQUEST: i32 = 22;

/// The device side of the socket: its configuration in the text format.
#[async_trait]
pub(crate) trait DeviceConfig: Send + Sync + 'static {
    /// The `get` response, `None` once the device is gone.
    async fn get(&self) -> Option<String>;
}

#[async_trait]
impl DeviceConfig for Uapi {
    async fn get(&self) -> Option<String> {
        let mut request: &[u8] = b"get=1\n\n";
        let mut reply = Vec::new();
        // `false`: the engine is gone.
        if !self.handle_request(&mut request, &mut reply).await.ok()? {
            return None;
        }
        let mut config = String::from_utf8(reply).ok()?;
        // The blank line that ends a response; `serve` writes its own.
        config.pop();
        Some(config)
    }
}

/// A listening UAPI socket; dropping it stops it and removes the file.
pub(crate) struct UapiSocket {
    path: PathBuf,
    accept: JoinHandle<()>,
}

impl UapiSocket {
    /// Serve `device` on `/var/run/wireguard/<interface>.sock`.
    pub(crate) fn bind(interface: &str, device: impl DeviceConfig) -> std::io::Result<Self> {
        Self::bind_at(
            &Path::new(SOCK_DIR).join(format!("{interface}.sock")),
            Arc::new(device),
        )
    }

    fn bind_at(path: &Path, device: Arc<dyn DeviceConfig>) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        // A socket left by a previous run of this interface.
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let accept = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&device)));
            }
        });
        Ok(Self {
            path: path.to_owned(),
            accept,
        })
    }
}

impl Drop for UapiSocket {
    fn drop(&mut self) {
        self.accept.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Answer the requests of one connection until the client hangs up.
async fn serve(stream: impl AsyncRead + AsyncWrite, device: Arc<dyn DeviceConfig>) {
    let (read, mut write) = tokio::io::split(stream);
    let mut lines = BufReader::new(read).lines();
    let mut operation: Option<String> = None;
    while let Ok(Some(line)) = lines.next_line().await {
        // A request is its lines up to an empty one; the first names it.
        if !line.is_empty() {
            operation.get_or_insert(line);
            continue;
        }
        let Some(op) = operation.take() else {
            continue;
        };
        let reply = match op.as_str() {
            "get=1" => match device.get().await {
                Some(config) => config,
                None => return,
            },
            "set=1" => format!("errno={SET_REFUSED}\n"),
            _ => format!("errno={UNKNOWN_REQUEST}\n"),
        };
        if write
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::net::UnixStream;

    use super::*;

    const CONFIG: &str = "listen_port=51820\npublic_key=0101\nerrno=0\n";

    #[derive(Default)]
    struct FakeDevice {
        gets: AtomicUsize,
    }

    #[async_trait]
    impl DeviceConfig for FakeDevice {
        async fn get(&self) -> Option<String> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            Some(CONFIG.to_owned())
        }
    }

    /// Send `request` on a fresh connection served by `device` and read
    /// the reply up to the blank line that ends it.
    async fn exchange(device: Arc<dyn DeviceConfig>, request: &str) -> String {
        let (mut client, server): (DuplexStream, DuplexStream) = tokio::io::duplex(4096);
        tokio::spawn(serve(server, device));
        client.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        while !reply.ends_with(b"\n\n") {
            let mut byte = [0u8; 1];
            if client.read(&mut byte).await.unwrap() == 0 {
                break;
            }
            reply.push(byte[0]);
        }
        String::from_utf8(reply).unwrap()
    }

    #[tokio::test]
    async fn get_is_answered_by_the_device() {
        let device = Arc::new(FakeDevice::default());
        let reply = exchange(device.clone(), "get=1\n\n").await;
        assert_eq!(reply, format!("{CONFIG}\n"));
        assert_eq!(device.gets.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn set_is_refused_without_reaching_the_device() {
        let device = Arc::new(FakeDevice::default());
        let reply = exchange(
            device.clone(),
            "set=1\npublic_key=0202\nallowed_ip=10.0.0.9/32\n\n",
        )
        .await;
        assert_eq!(reply, "errno=1\n\n");
        assert_eq!(device.gets.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn the_socket_serves_until_dropped_and_then_goes_away() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wireguard").join("wgt0.sock");
        let device = Arc::new(FakeDevice::default());
        let socket = UapiSocket::bind_at(&path, device.clone()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_all(b"get=1\n\n").await.unwrap();
        let mut reply = vec![0u8; CONFIG.len() + 1];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, format!("{CONFIG}\n").as_bytes());

        drop(socket);
        assert!(!path.exists());
    }
}
