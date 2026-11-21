//! Live Shadowsocks driver for nsp.
//!
//! Embeds `shadowsocks-service` as a library, owns an in-process
//! `tokio::task` running a `Server::run()` future built from a
//! `ServerBuilder`, and swaps the task whenever the user set changes.
//! See [`driver`] for the `SsDriver` surface; [`url`] for SIP002 / QR
//! export helpers; [`counting`] for the byte-counting adapter and the
//! per-user attribution strategy used by the traffic flusher.

#![forbid(unsafe_code)]

pub mod counting;
pub mod driver;
pub mod error;
mod half_close;
pub mod shaper;
pub mod url;

pub use counting::{ByteObserver, CountingStream, TrafficCounters};
pub use driver::{
    validate_port_bind, LegacyUserSpec, SsClientMaterial, SsDriver, SsDriverConfig, SsSnapshot,
    SsUserListing, DEFAULT_APPLY_DEBOUNCE_MS,
};
pub use error::SsError;
pub use shaper::{
    InProcessShaperRegistry, PortLimiter, RatedStream, ShaperBackend, TcManagerHandle,
};

// Re-exported so the api crate can render SS traffic responses without
// importing nsp-db directly.
pub use nsp_db::{SsTrafficSample, SsTrafficSummary};

/// Prometheus counter — total bytes the SS server received from clients,
/// labelled by `user` (the user's display name, matching WG / proxy
/// convention) and listener `port`.
pub const METRIC_SS_RX_BYTES: &str = "nsp_ss_rx_bytes_total";

/// Prometheus counter — total bytes the SS server returned to
/// clients, labelled by `user` and listener `port`.
pub const METRIC_SS_TX_BYTES: &str = "nsp_ss_tx_bytes_total";

/// Prometheus gauge — SS-enabled users currently bound to a listener
/// `port`.
pub const METRIC_SS_ACTIVE_USERS: &str = "nsp_ss_active_users";

/// Outline client-side byte counter, labelled by access key (the user name, which newv OL sets to the backend key id),
/// direction and `status="OK"`: consumers of the outline metrics (newv's line system) select `status="OK"`,
/// and only authenticated user traffic is counted.
pub const METRIC_OUTLINE_DATA_BYTES: &str = "shadowsocks_data_bytes";

/// Dedicated recorder, separate from the admin metrics registry.
#[derive(Clone)]
pub struct OutlineMetrics(std::sync::Arc<dyn metrics::Recorder + Send + Sync>);

impl OutlineMetrics {
    pub fn new(recorder: std::sync::Arc<dyn metrics::Recorder + Send + Sync>) -> Self {
        metrics::with_local_recorder(recorder.as_ref(), || {
            metrics::describe_counter!(
                METRIC_OUTLINE_DATA_BYTES,
                metrics::Unit::Bytes,
                "Bytes transferred between Shadowsocks clients and the proxy."
            );
        });
        Self(recorder)
    }

    /// Record server-side flow deltas. The legacy app maps transmit to
    /// c<p and receive to c>p. Shared-port multi-user traffic is not attributed.
    pub fn record(&self, access_key: &str, rx: u64, tx: u64) {
        metrics::with_local_recorder(self.0.as_ref(), || {
            for (dir, bytes) in [("c<p", tx), ("c>p", rx)] {
                metrics::counter!(
                    METRIC_OUTLINE_DATA_BYTES,
                    "access_key" => access_key.to_owned(),
                    "dir" => dir,
                    "status" => "OK"
                )
                .increment(bytes);
            }
        });
    }
}
