#![forbid(unsafe_code)]

#[tokio::main]
async fn main() -> Result<(), nsp_quic_tun::cli::CliError> {
    nsp_quic_tun::cli::main().await
}
