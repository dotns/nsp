use std::{
    net::{SocketAddr, ToSocketAddrs},
    path::PathBuf,
};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use tokio_util::sync::CancellationToken;

use crate::client::{ClientArgs, ClientError, ClientMode, ClientTrust};

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Client(#[from] ClientError),
}

#[derive(Debug, Parser)]
#[command(name = "nsp-quic-tun")]
#[command(about = "WireGuard over QUIC companion")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Client(ClientCommand),
}

#[derive(Debug, Args)]
#[cfg_attr(
    not(feature = "insecure-skip-verify"),
    command(group(ArgGroup::new("trust").required(true).args(["pin", "ca"])))
)]
#[cfg_attr(
    feature = "insecure-skip-verify",
    command(group(ArgGroup::new("trust").required(true).args(["pin", "ca", "insecure"])))
)]
struct ClientCommand {
    #[arg(long, value_parser = parse_socket_addr)]
    remote: SocketAddr,
    #[arg(long)]
    sni: String,
    #[arg(long, value_parser = parse_pin)]
    pin: Option<[u8; 32]>,
    #[arg(long)]
    ca: Option<PathBuf>,
    #[cfg(feature = "insecure-skip-verify")]
    #[arg(long)]
    insecure: bool,
    #[arg(long, value_parser = parse_psk)]
    psk: [u8; 32],
    #[arg(long, value_parser = parse_socket_addr)]
    local: SocketAddr,
    #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
    mode: ModeArg,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Auto,
    Datagram,
    Stream,
}

impl From<ModeArg> for ClientMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Auto => Self::Auto,
            ModeArg::Datagram => Self::ForceDatagram,
            ModeArg::Stream => Self::ForceStream,
        }
    }
}

pub async fn main() -> Result<(), CliError> {
    match Cli::parse().command {
        Command::Client(cmd) => run_client_command(cmd).await,
    }
}

pub fn parse_client_args_from<I, T>(itr: I) -> Result<ClientArgs, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = Cli::try_parse_from(itr)?;
    match cli.command {
        Command::Client(cmd) => Ok(cmd.into_client_args()),
    }
}

async fn run_client_command(cmd: ClientCommand) -> Result<(), CliError> {
    #[cfg(feature = "insecure-skip-verify")]
    if cmd.insecure {
        return crate::client::run_insecure(crate::client::InsecureClientArgs {
            remote: cmd.remote,
            sni: cmd.sni,
            psk: cmd.psk,
            local: cmd.local,
            mode: cmd.mode.into(),
            cancel: CancellationToken::new(),
        })
        .await
        .map_err(CliError::from);
    }

    crate::client::run(cmd.into_client_args())
        .await
        .map_err(CliError::from)
}

impl ClientCommand {
    fn into_client_args(self) -> ClientArgs {
        let trust = match (self.pin, self.ca) {
            (Some(pin), None) => ClientTrust::Pin(pin),
            (None, Some(ca)) => ClientTrust::Ca(ca),
            _ => unreachable!("clap trust group enforces exactly one trust source"),
        };
        ClientArgs {
            remote: self.remote,
            sni: self.sni,
            trust,
            psk: self.psk,
            local: self.local,
            mode: self.mode.into(),
            cancel: CancellationToken::new(),
        }
    }
}

fn parse_socket_addr(raw: &str) -> Result<SocketAddr, String> {
    raw.to_socket_addrs()
        .map_err(|err| format!("invalid socket address: {err}"))?
        .next()
        .ok_or_else(|| "address resolved to no socket addresses".to_owned())
}

fn parse_pin(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err("pin must be a 32-byte sha256 hex string".to_owned());
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(raw, &mut out).map_err(|err| format!("pin hex: {err}"))?;
    Ok(out)
}

fn parse_psk(raw: &str) -> Result<[u8; 32], String> {
    let decoded = B64
        .decode(raw)
        .map_err(|err| format!("psk base64: {err}"))?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| "psk must decode to exactly 32 bytes".to_owned())
}
