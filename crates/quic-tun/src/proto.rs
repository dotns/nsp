use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN_NSPWG: &[u8] = b"nspwg/1";
pub const CONTROL_PREAMBLE: [u8; 2] = [0xC7, 0x01];
pub const MAX_STREAM_FRAME_LEN: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtoMode {
    Datagram = 0,
    Stream = 1,
}

impl ProtoMode {
    pub fn from_u8(value: u8) -> Result<Self, ProtoError> {
        match value {
            0 => Ok(Self::Datagram),
            1 => Ok(Self::Stream),
            other => Err(ProtoError::UnknownMode(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DenyReason {
    AuthFailed = 1,
    ServerBusy = 2,
    RateLimited = 3,
}

impl DenyReason {
    pub fn from_u8(value: u8) -> Result<Self, ProtoError> {
        match value {
            1 => Ok(Self::AuthFailed),
            2 => Ok(Self::ServerBusy),
            3 => Ok(Self::RateLimited),
            other => Err(ProtoError::UnknownDenyReason(other)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlMsg {
    Hello { psk: [u8; 32] },
    HelloAck { flow_id: u32, mode: ProtoMode },
    HelloDeny { reason: DenyReason },
    Ping,
    ModeDowngrade { mode: ProtoMode },
}

impl ControlMsg {
    const TAG_HELLO: u8 = 0x01;
    const TAG_HELLO_ACK: u8 = 0x02;
    const TAG_HELLO_DENY: u8 = 0x03;
    const TAG_PING: u8 = 0x04;
    const TAG_MODE_DOWNGRADE: u8 = 0x05;

    pub async fn write<W>(&self, writer: &mut W) -> Result<(), ProtoError>
    where
        W: AsyncWrite + Unpin,
    {
        match self {
            Self::Hello { psk } => {
                writer.write_u8(Self::TAG_HELLO).await?;
                writer.write_all(psk).await?;
            }
            Self::HelloAck { flow_id, mode } => {
                writer.write_u8(Self::TAG_HELLO_ACK).await?;
                writer.write_u32(*flow_id).await?;
                writer.write_u8(*mode as u8).await?;
            }
            Self::HelloDeny { reason } => {
                writer.write_u8(Self::TAG_HELLO_DENY).await?;
                writer.write_u8(*reason as u8).await?;
            }
            Self::Ping => {
                writer.write_u8(Self::TAG_PING).await?;
            }
            Self::ModeDowngrade { mode } => {
                writer.write_u8(Self::TAG_MODE_DOWNGRADE).await?;
                writer.write_u8(*mode as u8).await?;
            }
        }
        Ok(())
    }

    pub async fn read<R>(reader: &mut R) -> Result<Self, ProtoError>
    where
        R: AsyncRead + Unpin,
    {
        let tag = reader.read_u8().await?;
        match tag {
            Self::TAG_HELLO => {
                let mut psk = [0_u8; 32];
                reader.read_exact(&mut psk).await?;
                Ok(Self::Hello { psk })
            }
            Self::TAG_HELLO_ACK => {
                let flow_id = reader.read_u32().await?;
                let mode = ProtoMode::from_u8(reader.read_u8().await?)?;
                Ok(Self::HelloAck { flow_id, mode })
            }
            Self::TAG_HELLO_DENY => {
                let reason = DenyReason::from_u8(reader.read_u8().await?)?;
                Ok(Self::HelloDeny { reason })
            }
            Self::TAG_PING => Ok(Self::Ping),
            Self::TAG_MODE_DOWNGRADE => {
                let mode = ProtoMode::from_u8(reader.read_u8().await?)?;
                Ok(Self::ModeDowngrade { mode })
            }
            other => Err(ProtoError::UnknownControlTag(other)),
        }
    }
}

pub async fn write_control_preamble<W>(writer: &mut W) -> Result<(), ProtoError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&CONTROL_PREAMBLE).await?;
    Ok(())
}

pub async fn read_control_preamble<R>(reader: &mut R) -> Result<(), ProtoError>
where
    R: AsyncRead + Unpin,
{
    let mut got = [0_u8; 2];
    reader.read_exact(&mut got).await?;
    if got == CONTROL_PREAMBLE {
        Ok(())
    } else {
        Err(ProtoError::BadControlPreamble(got))
    }
}

pub async fn write_stream_frame<W>(writer: &mut W, data: &[u8]) -> Result<(), ProtoError>
where
    W: AsyncWrite + Unpin,
{
    if data.len() > MAX_STREAM_FRAME_LEN {
        return Err(ProtoError::StreamFrameTooLarge(data.len()));
    }
    writer.write_u16(data.len() as u16).await?;
    writer.write_all(data).await?;
    Ok(())
}

pub async fn read_stream_frame<R>(reader: &mut R) -> Result<Vec<u8>, ProtoError>
where
    R: AsyncRead + Unpin,
{
    let len = reader.read_u16().await? as usize;
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

#[derive(thiserror::Error, Debug)]
pub enum ProtoError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unknown control tag: 0x{0:02x}")]
    UnknownControlTag(u8),
    #[error("unknown protocol mode: {0}")]
    UnknownMode(u8),
    #[error("unknown deny reason: {0}")]
    UnknownDenyReason(u8),
    #[error("bad control preamble: {0:02x?}")]
    BadControlPreamble([u8; 2]),
    #[error("stream frame too large: {0}")]
    StreamFrameTooLarge(usize),
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn control_roundtrip(msg: &ControlMsg) -> ControlMsg {
        let mut bytes = Vec::new();
        msg.write(&mut bytes).await.expect("write control msg");
        let mut slice = bytes.as_slice();
        ControlMsg::read(&mut slice)
            .await
            .expect("read control msg")
    }

    #[tokio::test]
    async fn control_msg_roundtrips_all_variants() {
        let cases = [
            ControlMsg::Hello { psk: [7_u8; 32] },
            ControlMsg::HelloAck {
                flow_id: 42,
                mode: ProtoMode::Datagram,
            },
            ControlMsg::HelloDeny {
                reason: DenyReason::AuthFailed,
            },
            ControlMsg::Ping,
            ControlMsg::ModeDowngrade {
                mode: ProtoMode::Stream,
            },
        ];

        for msg in cases {
            assert_eq!(control_roundtrip(&msg).await, msg);
        }
    }

    #[tokio::test]
    async fn control_preamble_roundtrips() {
        let mut bytes = Vec::new();
        write_control_preamble(&mut bytes)
            .await
            .expect("write preamble");
        let mut slice = bytes.as_slice();
        read_control_preamble(&mut slice)
            .await
            .expect("read preamble");
    }

    #[tokio::test]
    async fn stream_frame_roundtrips() {
        let data = b"wireguard datagram";
        let mut bytes = Vec::new();
        write_stream_frame(&mut bytes, data)
            .await
            .expect("write stream frame");
        let mut slice = bytes.as_slice();
        assert_eq!(
            read_stream_frame(&mut slice)
                .await
                .expect("read stream frame"),
            data
        );
    }
}
