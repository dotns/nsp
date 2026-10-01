//! ipset management for split-tunnel policy sets.

use std::{
    path::Path,
    process::{Output, Stdio},
};

use async_trait::async_trait;
use ipnetwork::Ipv4Network;
use tokio::{io::AsyncWriteExt, process::Command};

use crate::policy::spawn_with_retry;

/// Stable name of the production ipset that policy-routing mangle rules match against.
pub const PRIMARY_SET_NAME: &str = "nsp_cn";

/// Suffix appended to `PRIMARY_SET_NAME` for the temporary set used by the swap path.
pub const TEMP_SET_SUFFIX: &str = "_new";

const DEFAULT_IPSET_PATH: &str = "/usr/sbin/ipset";
const HASH_NET_TYPE: &str = "hash:net";

/// Default ipset create options.
///
/// This matches the PLAN-009 layout:
/// `hash:net family inet hashsize 8192 maxelem 65536`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct IpSetCreateOpts {
    /// Address family passed to ipset create. Defaults to `inet`.
    pub family: &'static str,
    /// Initial hash table size. Defaults to `8192`.
    pub hashsize: u32,
    /// Maximum number of entries. Defaults to `65536`.
    pub maxelem: u32,
}

impl Default for IpSetCreateOpts {
    fn default() -> Self {
        Self {
            family: "inet",
            hashsize: 8192,
            maxelem: 65_536,
        }
    }
}

/// Errors returned by the ipset manager.
#[derive(Debug, thiserror::Error)]
pub enum IpSetError {
    /// The ipset binary could not be found.
    #[error("ipset CLI not found on PATH")]
    NotInstalled,
    /// ipset returned a non-zero status not covered by a typed variant.
    #[error("ipset command failed: {0}")]
    Command(String),
    /// The named set does not exist.
    #[error("set {name} does not exist")]
    NotFound { name: String },
    /// The named set already exists.
    #[error("set {name} already exists")]
    AlreadyExists { name: String },
    /// Local I/O failed while spawning or talking to ipset.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Manager for `hash:net` ipsets used by split-tunnel routing.
#[async_trait]
pub trait IpSetManager: Send + Sync {
    /// Create an empty `hash:net` ipset.
    ///
    /// This operation is idempotent when the named set already exists with the
    /// same type.
    async fn create(&self, name: &str, opts: &IpSetCreateOpts) -> Result<(), IpSetError>;

    /// Add a batch of v4 CIDR entries to an existing set. Empty input is a no-op.
    async fn add_batch(&self, name: &str, cidrs: &[Ipv4Network]) -> Result<(), IpSetError>;

    /// Atomically swap the contents of two ipsets at the kernel level.
    async fn swap(&self, name_a: &str, name_b: &str) -> Result<(), IpSetError>;

    /// Destroy an ipset. Returns `IpSetError::NotFound` when the set is gone.
    async fn destroy(&self, name: &str) -> Result<(), IpSetError>;

    /// True iff the named ipset exists.
    async fn exists(&self, name: &str) -> Result<bool, IpSetError>;
}

/// Build fresh content for `primary` through `{primary}_new` and an atomic swap.
///
/// The caller holds the driver apply lock for the duration so concurrent
/// rebuilds are serialized.
pub async fn rebuild_atomic<M: IpSetManager + ?Sized>(
    mgr: &M,
    primary: &str,
    cidrs: &[Ipv4Network],
    opts: &IpSetCreateOpts,
) -> Result<usize, IpSetError> {
    let temp = format!("{primary}{TEMP_SET_SUFFIX}");

    match mgr.destroy(&temp).await {
        Ok(()) | Err(IpSetError::NotFound { .. }) => {}
        Err(err) => return Err(err),
    }

    mgr.create(&temp, opts).await?;
    mgr.add_batch(&temp, cidrs).await?;
    mgr.swap(primary, &temp).await?;
    mgr.destroy(&temp).await?;

    Ok(cidrs.len())
}

/// Production backend that shells out to the `ipset` CLI.
#[derive(Debug, Clone)]
pub struct ShellIpSetManager {
    bin: String,
    #[cfg(test)]
    search_path: Option<std::path::PathBuf>,
}

impl ShellIpSetManager {
    /// Build a manager using `/usr/sbin/ipset` when present, otherwise `ipset`
    /// from `PATH`.
    pub fn new() -> Self {
        let bin = if Path::new(DEFAULT_IPSET_PATH).exists() {
            DEFAULT_IPSET_PATH.to_owned()
        } else {
            "ipset".to_owned()
        };
        Self {
            bin,
            #[cfg(test)]
            search_path: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_path(path: std::path::PathBuf) -> Self {
        Self {
            bin: "ipset".to_owned(),
            search_path: Some(path),
        }
    }

    async fn output(&self, args: &[String]) -> Result<Output, IpSetError> {
        tracing::debug!(
            target: "nsp::split::ipset",
            bin = %self.bin,
            args = ?args,
            "running ipset command"
        );

        let mut command = Command::new(&self.bin);
        #[cfg(test)]
        if let Some(path) = &self.search_path {
            command.env("PATH", path);
        }
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_with_retry(&mut command)
            .await
            .map_err(map_spawn_error)?;
        child.wait_with_output().await.map_err(map_spawn_error)
    }

    async fn set_type(&self, name: &str) -> Result<Option<String>, IpSetError> {
        let args = strings(["list", name, "-terse"]);
        let output = self.output(&args).await?;
        if output.status.success() {
            return Ok(parse_set_type(&String::from_utf8_lossy(&output.stdout)));
        }

        match classify_failure(name, &output, &args) {
            IpSetError::NotFound { .. } => Ok(None),
            err => Err(err),
        }
    }
}

impl Default for ShellIpSetManager {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl IpSetManager for ShellIpSetManager {
    async fn create(&self, name: &str, opts: &IpSetCreateOpts) -> Result<(), IpSetError> {
        let args = strings([
            "create",
            name,
            HASH_NET_TYPE,
            "family",
            opts.family,
            "hashsize",
            &opts.hashsize.to_string(),
            "maxelem",
            &opts.maxelem.to_string(),
        ]);
        let output = self.output(&args).await?;
        if output.status.success() {
            return Ok(());
        }

        match classify_failure(name, &output, &args) {
            IpSetError::AlreadyExists { .. } => match self.set_type(name).await? {
                Some(set_type) if set_type == HASH_NET_TYPE => Ok(()),
                _ => Err(IpSetError::AlreadyExists {
                    name: name.to_owned(),
                }),
            },
            err => Err(err),
        }
    }

    async fn add_batch(&self, name: &str, cidrs: &[Ipv4Network]) -> Result<(), IpSetError> {
        if cidrs.is_empty() {
            return Ok(());
        }

        let mut input = String::new();
        for cidr in cidrs {
            input.push_str("add ");
            input.push_str(name);
            input.push(' ');
            input.push_str(&cidr.to_string());
            input.push('\n');
        }

        let args = strings(["-exist", "restore"]);
        tracing::debug!(
            target: "nsp::split::ipset",
            bin = %self.bin,
            entries = cidrs.len(),
            set = name,
            "running ipset restore batch"
        );

        let mut command = Command::new(&self.bin);
        #[cfg(test)]
        if let Some(path) = &self.search_path {
            command.env("PATH", path);
        }
        command
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = spawn_with_retry(&mut command)
            .await
            .map_err(map_spawn_error)?;

        let mut stdin = child.stdin.take().ok_or_else(|| {
            IpSetError::Command("ipset restore stdin was not available".to_owned())
        })?;
        let write_result = stdin.write_all(input.as_bytes()).await;
        drop(stdin);

        let output = child.wait_with_output().await.map_err(map_spawn_error)?;
        if output.status.success() {
            write_result?;
            return Ok(());
        }

        Err(classify_failure(name, &output, &args))
    }

    async fn swap(&self, name_a: &str, name_b: &str) -> Result<(), IpSetError> {
        let args = strings(["swap", name_a, name_b]);
        let output = self.output(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(classify_failure(
                &format!("{name_a} or {name_b}"),
                &output,
                &args,
            ))
        }
    }

    async fn destroy(&self, name: &str) -> Result<(), IpSetError> {
        let args = strings(["destroy", name]);
        let output = self.output(&args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(classify_failure(name, &output, &args))
        }
    }

    async fn exists(&self, name: &str) -> Result<bool, IpSetError> {
        self.set_type(name).await.map(|set_type| set_type.is_some())
    }
}

fn strings<const N: usize>(items: [&str; N]) -> Vec<String> {
    items.into_iter().map(ToOwned::to_owned).collect()
}

fn map_spawn_error(err: std::io::Error) -> IpSetError {
    if err.kind() == std::io::ErrorKind::NotFound {
        IpSetError::NotInstalled
    } else {
        IpSetError::Io(err)
    }
}

fn classify_failure(name_hint: &str, output: &Output, args: &[String]) -> IpSetError {
    let stderr = stderr_text(output);
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("does not exist")
        || lower.contains("doesn't exist")
        || lower.contains("not exist")
    {
        return IpSetError::NotFound {
            name: name_hint.to_owned(),
        };
    }
    if lower.contains("already exists") {
        return IpSetError::AlreadyExists {
            name: name_hint.to_owned(),
        };
    }

    IpSetError::Command(command_detail(args, output))
}

fn command_detail(args: &[String], output: &Output) -> String {
    let command = if args.is_empty() {
        "ipset".to_owned()
    } else {
        format!("ipset {}", args.join(" "))
    };
    let stderr = stderr_text(output);
    if stderr.is_empty() {
        format!("`{command}` failed with {}", output.status)
    } else {
        format!("`{command}` failed with {}: {stderr}", output.status)
    }
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
}

fn parse_set_type(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        line.strip_prefix("Type:")
            .map(str::trim)
            .filter(|set_type| !set_type.is_empty())
            .map(ToOwned::to_owned)
    })
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Mutex, MutexGuard},
    };

    use super::*;

    #[derive(Debug, Clone, Eq, PartialEq)]
    enum MockOp {
        Create {
            name: String,
            opts: IpSetCreateOpts,
        },
        AddBatch {
            name: String,
            cidrs: Vec<Ipv4Network>,
        },
        Swap {
            name_a: String,
            name_b: String,
        },
        Destroy {
            name: String,
        },
        Exists {
            name: String,
        },
    }

    #[derive(Debug, Default)]
    struct MockIpSetManager {
        ops: Mutex<Vec<MockOp>>,
        create_results: Mutex<VecDeque<Result<(), IpSetError>>>,
        add_batch_results: Mutex<VecDeque<Result<(), IpSetError>>>,
        swap_results: Mutex<VecDeque<Result<(), IpSetError>>>,
        destroy_results: Mutex<VecDeque<Result<(), IpSetError>>>,
        exists_results: Mutex<VecDeque<Result<bool, IpSetError>>>,
    }

    impl MockIpSetManager {
        fn with_destroy_results(results: Vec<Result<(), IpSetError>>) -> Self {
            Self {
                destroy_results: Mutex::new(results.into()),
                ..Self::default()
            }
        }

        fn ops(&self) -> Vec<MockOp> {
            lock(&self.ops).clone()
        }
    }

    #[async_trait]
    impl IpSetManager for MockIpSetManager {
        async fn create(&self, name: &str, opts: &IpSetCreateOpts) -> Result<(), IpSetError> {
            lock(&self.ops).push(MockOp::Create {
                name: name.to_owned(),
                opts: *opts,
            });
            lock(&self.create_results).pop_front().unwrap_or(Ok(()))
        }

        async fn add_batch(&self, name: &str, cidrs: &[Ipv4Network]) -> Result<(), IpSetError> {
            lock(&self.ops).push(MockOp::AddBatch {
                name: name.to_owned(),
                cidrs: cidrs.to_vec(),
            });
            lock(&self.add_batch_results).pop_front().unwrap_or(Ok(()))
        }

        async fn swap(&self, name_a: &str, name_b: &str) -> Result<(), IpSetError> {
            lock(&self.ops).push(MockOp::Swap {
                name_a: name_a.to_owned(),
                name_b: name_b.to_owned(),
            });
            lock(&self.swap_results).pop_front().unwrap_or(Ok(()))
        }

        async fn destroy(&self, name: &str) -> Result<(), IpSetError> {
            lock(&self.ops).push(MockOp::Destroy {
                name: name.to_owned(),
            });
            lock(&self.destroy_results).pop_front().unwrap_or_else(|| {
                Err(IpSetError::NotFound {
                    name: name.to_owned(),
                })
            })
        }

        async fn exists(&self, name: &str) -> Result<bool, IpSetError> {
            lock(&self.ops).push(MockOp::Exists {
                name: name.to_owned(),
            });
            lock(&self.exists_results).pop_front().unwrap_or(Ok(false))
        }
    }

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().expect("mock mutex poisoned")
    }

    fn cidr(value: &str) -> Ipv4Network {
        value.parse().expect("valid cidr")
    }

    #[tokio::test]
    async fn rebuild_atomic_happy_path_uses_temp_set_and_swaps() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager::with_destroy_results(vec![
            Err(IpSetError::NotFound {
                name: "nsp_cn_new".to_owned(),
            }),
            Ok(()),
        ]);
        let cidrs = vec![cidr("1.2.3.0/24"), cidr("10.0.0.0/8")];

        let count = rebuild_atomic(&mgr, PRIMARY_SET_NAME, &cidrs, &opts)
            .await
            .expect("rebuild succeeds");

        assert_eq!(count, 2);
        assert_eq!(
            mgr.ops(),
            vec![
                MockOp::Destroy {
                    name: "nsp_cn_new".to_owned(),
                },
                MockOp::Create {
                    name: "nsp_cn_new".to_owned(),
                    opts,
                },
                MockOp::AddBatch {
                    name: "nsp_cn_new".to_owned(),
                    cidrs,
                },
                MockOp::Swap {
                    name_a: "nsp_cn".to_owned(),
                    name_b: "nsp_cn_new".to_owned(),
                },
                MockOp::Destroy {
                    name: "nsp_cn_new".to_owned(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn rebuild_atomic_ignores_missing_lingering_temp() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager::with_destroy_results(vec![
            Err(IpSetError::NotFound {
                name: "nsp_cn_new".to_owned(),
            }),
            Ok(()),
        ]);

        let count = rebuild_atomic(&mgr, PRIMARY_SET_NAME, &[cidr("203.0.113.0/24")], &opts)
            .await
            .expect("missing temp is ignored");

        assert_eq!(count, 1);
        assert!(matches!(mgr.ops().get(1), Some(MockOp::Create { .. })));
    }

    #[tokio::test]
    async fn rebuild_atomic_propagates_lingering_temp_destroy_error() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager::with_destroy_results(vec![Err(IpSetError::Command(
            "permission denied".to_owned(),
        ))]);

        let err = rebuild_atomic(&mgr, PRIMARY_SET_NAME, &[cidr("203.0.113.0/24")], &opts)
            .await
            .expect_err("cleanup error is propagated");

        assert!(matches!(err, IpSetError::Command(message) if message == "permission denied"));
        assert_eq!(
            mgr.ops(),
            vec![MockOp::Destroy {
                name: "nsp_cn_new".to_owned(),
            }]
        );
    }

    #[tokio::test]
    async fn rebuild_atomic_propagates_create_error() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager {
            destroy_results: Mutex::new(
                vec![Err(IpSetError::NotFound {
                    name: "nsp_cn_new".to_owned(),
                })]
                .into(),
            ),
            create_results: Mutex::new(
                vec![Err(IpSetError::AlreadyExists {
                    name: "nsp_cn_new".to_owned(),
                })]
                .into(),
            ),
            ..MockIpSetManager::default()
        };

        let err = rebuild_atomic(&mgr, PRIMARY_SET_NAME, &[cidr("203.0.113.0/24")], &opts)
            .await
            .expect_err("create error is propagated");

        assert!(matches!(err, IpSetError::AlreadyExists { name } if name == "nsp_cn_new"));
        assert!(matches!(
            mgr.ops().as_slice(),
            [MockOp::Destroy { .. }, MockOp::Create { .. }]
        ));
    }

    #[tokio::test]
    async fn rebuild_atomic_propagates_add_batch_error() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager {
            destroy_results: Mutex::new(
                vec![Err(IpSetError::NotFound {
                    name: "nsp_cn_new".to_owned(),
                })]
                .into(),
            ),
            add_batch_results: Mutex::new(
                vec![Err(IpSetError::Command("restore failed".to_owned()))].into(),
            ),
            ..MockIpSetManager::default()
        };

        let err = rebuild_atomic(&mgr, PRIMARY_SET_NAME, &[cidr("203.0.113.0/24")], &opts)
            .await
            .expect_err("add batch error is propagated");

        assert!(matches!(err, IpSetError::Command(message) if message == "restore failed"));
        assert!(matches!(
            mgr.ops().as_slice(),
            [
                MockOp::Destroy { .. },
                MockOp::Create { .. },
                MockOp::AddBatch { .. }
            ]
        ));
    }

    #[tokio::test]
    async fn rebuild_atomic_propagates_swap_error() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager {
            destroy_results: Mutex::new(
                vec![Err(IpSetError::NotFound {
                    name: "nsp_cn_new".to_owned(),
                })]
                .into(),
            ),
            swap_results: Mutex::new(
                vec![Err(IpSetError::Command("swap failed".to_owned()))].into(),
            ),
            ..MockIpSetManager::default()
        };

        let err = rebuild_atomic(&mgr, PRIMARY_SET_NAME, &[cidr("203.0.113.0/24")], &opts)
            .await
            .expect_err("swap error is propagated");

        assert!(matches!(err, IpSetError::Command(message) if message == "swap failed"));
        assert!(matches!(mgr.ops().last(), Some(MockOp::Swap { .. })));
    }

    #[tokio::test]
    async fn rebuild_atomic_empty_cidrs_still_runs_full_swap_path() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager::with_destroy_results(vec![
            Err(IpSetError::NotFound {
                name: "nsp_cn_new".to_owned(),
            }),
            Ok(()),
        ]);

        let count = rebuild_atomic(&mgr, PRIMARY_SET_NAME, &[], &opts)
            .await
            .expect("empty rebuild succeeds");

        assert_eq!(count, 0);
        assert_eq!(
            mgr.ops(),
            vec![
                MockOp::Destroy {
                    name: "nsp_cn_new".to_owned(),
                },
                MockOp::Create {
                    name: "nsp_cn_new".to_owned(),
                    opts,
                },
                MockOp::AddBatch {
                    name: "nsp_cn_new".to_owned(),
                    cidrs: Vec::new(),
                },
                MockOp::Swap {
                    name_a: "nsp_cn".to_owned(),
                    name_b: "nsp_cn_new".to_owned(),
                },
                MockOp::Destroy {
                    name: "nsp_cn_new".to_owned(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn mock_destroy_returns_not_found_for_unknown_set() {
        let mgr = MockIpSetManager::default();

        let err = mgr
            .destroy("missing")
            .await
            .expect_err("unknown set is missing");

        assert!(matches!(err, IpSetError::NotFound { name } if name == "missing"));
    }

    #[tokio::test]
    async fn mock_create_and_add_batch_record_happy_paths() {
        let opts = IpSetCreateOpts::default();
        let mgr = MockIpSetManager::default();
        let cidrs = vec![cidr("198.51.100.0/24")];

        mgr.create("example", &opts).await.expect("create records");
        mgr.add_batch("example", &cidrs).await.expect("add records");

        assert_eq!(
            mgr.ops(),
            vec![
                MockOp::Create {
                    name: "example".to_owned(),
                    opts,
                },
                MockOp::AddBatch {
                    name: "example".to_owned(),
                    cidrs,
                },
            ]
        );
    }
}
