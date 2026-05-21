#![forbid(unsafe_code)]

pub mod cli;
pub mod client;
pub mod proto;
pub mod server;
pub mod tls;

pub use client::{ClientArgs, ClientError, ClientMode, ClientTrust};
pub use server::{
    noop_metrics, BridgeReap, BridgeReapReason, BridgeSlotKey, DatagramDropReason, DenyResult,
    Direction, HandshakeFailureKind, HelloRateLimits, InMemoryPskResolver, MetricsHandle,
    ModeOverride, PskIdentity, PskResolveError, PskResolver, ServerArgs, ServerError, TunnelLimits,
};
pub use tls::{build_quic_server_config, install_ring_provider_once, TlsError};
