#![forbid(unsafe_code)]

pub mod cli;
pub mod client;
pub mod proto;
pub mod server;
pub mod tls;

pub use client::{ClientArgs, ClientError, ClientMode, ClientTrust};
pub use server::{
    noop_metrics, AcceptResult, BridgeReap, BridgeReapReason, BridgeSlotKey, CloseReason,
    Direction, DropReason, HandshakeFailureKind, HelloRateLimits, InMemoryPskResolver,
    MetricsHandle, MetricsSink, ModeOverride, PskIdentity, PskResolveError, PskResolver,
    ServerArgs, ServerError, TunnelLimits,
};
#[allow(deprecated)]
pub use server::{DatagramDropReason, DenyResult};
pub use tls::{build_quic_server_config, install_ring_provider_once, TlsError};
