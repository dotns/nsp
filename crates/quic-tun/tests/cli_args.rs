use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nsp_quic_tun::{cli::parse_client_args_from, ClientMode, ClientTrust};

const PIN: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn parses_pin_ca_psk_and_mode() {
    let pin_args =
        parse_args(&["--pin", PIN], &[9_u8; 32], &["--mode", "stream"]).expect("parse pin args");
    assert!(matches!(pin_args.trust, ClientTrust::Pin(_)));
    assert_eq!(pin_args.mode, ClientMode::ForceStream);

    let ca_args = parse_args(&["--ca", "/tmp/root.pem"], &[4_u8; 32], &[]).expect("parse ca args");
    match ca_args.trust {
        ClientTrust::Ca(path) => assert_eq!(path.to_string_lossy(), "/tmp/root.pem"),
        ClientTrust::Pin(_) => panic!("expected CA trust"),
    }
}

#[test]
fn rejects_missing_trust_and_bad_psk_length() {
    assert!(parse_args(&[], &[1_u8; 32], &[]).is_err());
    assert!(parse_args(&["--pin", PIN], &[1_u8; 31], &[]).is_err());
}

fn parse_args(
    trust: &[&str],
    psk: &[u8],
    mode: &[&str],
) -> Result<nsp_quic_tun::ClientArgs, clap::Error> {
    let psk = B64.encode(psk);
    let mut args = vec![
        "nsp-quic-tun",
        "client",
        "--remote",
        "127.0.0.1:443",
        "--sni",
        "nsp.example.com",
    ];
    args.extend_from_slice(trust);
    args.extend_from_slice(&["--psk", &psk, "--local", "127.0.0.1:51820"]);
    args.extend_from_slice(mode);
    parse_client_args_from(args)
}
