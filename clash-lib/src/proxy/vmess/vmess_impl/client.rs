use std::io;

use crate::{
    common::{errors::ProxyError, io::chunked::ChunkedStream},
    proxy::{AnyStream, datagram::FramedDatagram},
    session::SocksAddr,
};

use super::{
    SECURITY_AES_128_GCM, SECURITY_CHACHA20_POLY1305, SECURITY_NONE, Security,
    datagram::VmessPacketCodec,
    stream::{VmessCodec, handshake},
    user::{self, new_alter_id_list},
};

#[derive(Clone)]
pub struct VmessOption {
    pub uuid: String,
    pub alter_id: u16,
    pub security: String,
    pub dst: SocksAddr,
}

pub struct Builder {
    pub user: Vec<user::ID>,
    pub security: Security,
    pub is_aead: bool,
    pub dst: SocksAddr,
}

impl Builder {
    pub(crate) fn parse_security(value: &str) -> io::Result<Security> {
        Ok(match value.to_lowercase().as_str() {
            "chacha20-poly1305" => SECURITY_CHACHA20_POLY1305,
            "aes-128-gcm" => SECURITY_AES_128_GCM,
            "none" => SECURITY_NONE,
            "auto" => match std::env::consts::ARCH {
                "x86_64" | "s390x" | "aarch64" => SECURITY_AES_128_GCM,
                _ => SECURITY_CHACHA20_POLY1305,
            },
            _ => {
                return Err(ProxyError::InvalidConfig(format!(
                    "invalid security {}",
                    value
                ))
                .into());
            }
        })
    }

    pub fn new(opt: &VmessOption) -> io::Result<Self> {
        let uuid = uuid::Uuid::parse_str(&opt.uuid).map_err(|_| {
            ProxyError::InvalidConfig(
                "invalid uuid format, should be \
                 xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    .into(),
            )
        })?;

        let security = Self::parse_security(&opt.security)?;

        Ok(Self {
            user: new_alter_id_list(&user::new_id(&uuid), opt.alter_id),
            security,
            is_aead: opt.alter_id == 0,
            dst: opt.dst.clone(),
        })
    }

    pub async fn proxy_stream(
        &self,
        mut stream: AnyStream,
    ) -> io::Result<AnyStream> {
        let codec = self.handshake(&mut stream, false).await?;
        Ok(Box::new(ChunkedStream::new(stream, codec)))
    }

    pub async fn proxy_datagram(
        &self,
        mut stream: AnyStream,
    ) -> io::Result<FramedDatagram<VmessPacketCodec>> {
        let codec = self.handshake(&mut stream, true).await?;
        let codec = VmessPacketCodec::new(codec, self.dst.clone());
        Ok(FramedDatagram::new(stream, codec, "vmess"))
    }

    async fn handshake(
        &self,
        stream: &mut AnyStream,
        is_udp: bool,
    ) -> io::Result<VmessCodec> {
        let idx = rand::random_range(0..self.user.len());
        handshake(
            stream,
            &self.user[idx],
            &self.dst,
            &self.security,
            self.is_aead,
            is_udp,
        )
        .await
    }
}
