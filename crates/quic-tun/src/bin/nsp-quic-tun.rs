#![forbid(unsafe_code)]

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), nsp_quic_tun::cli::CliError> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    // A closed stderr must not stop the tunnel: drop unwritable log lines
    // instead of reporting them with a panicking `eprintln!`.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .log_internal_errors(false)
        .init();
    nsp_quic_tun::cli::main().await
}
