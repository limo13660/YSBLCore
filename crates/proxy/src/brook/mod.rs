//! Classic Brook (the raw TCP/UDP server protocol, rather than wsserver).

mod frames;
mod stream;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{BrookOpts, ProxyDef};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::addr_codec::SOCKS;
use crate::ctx::BuildCtx;
use crate::dgram::{StreamSession, UdpRelay};
use crate::node::Link;

use self::frames::{Datagram, Frames, NONCE, StreamEncoder, TCP_PAYLOAD, UOT_PAYLOAD};
use self::stream::BrookStream;

fn timestamp(now: SystemTime) -> u32 {
    now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as u32
}

struct Brook {
    info: OutboundInfo,
    link: Link,
    password: Arc<[u8]>,
    udp_over_tcp: bool,
    clock: crate::Clock,
}

impl Brook {
    async fn open(
        &self,
        cx: &DialCx<'_>,
        dst: &Address,
        udp: bool,
    ) -> io::Result<(BoxStream, Frames, Frames)> {
        let mut stream = self.link.open(cx).await?;
        let nonce: [u8; NONCE] = rand::random();
        let max = if udp { UOT_PAYLOAD } else { TCP_PAYLOAD };
        let mut sealer = Frames::new(&self.password, nonce, max)?;
        let time = timestamp((self.clock)());
        let time = time.wrapping_add(u32::from((time & 1) != u32::from(udp)));
        let mut initial = time.to_be_bytes().to_vec();
        SOCKS.write(dst, &mut initial)?;
        let mut hello = nonce.to_vec();
        sealer.seal(&mut hello, &initial)?;
        stream.write_all(&hello).await?;
        stream.flush().await?;
        let mut peer_nonce = [0; NONCE];
        stream.read_exact(&mut peer_nonce).await?;
        let opener = Frames::new(&self.password, peer_nonce, max)?;
        Ok((stream, sealer, opener))
    }
}

#[async_trait]
impl Outbound for Brook {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let (inner, sealer, opener) = self.open(cx, dst, false).await?;
        Ok(Box::new(BrookStream::new(inner, sealer, opener)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if self.udp_over_tcp {
            let (inner, sealer, opener) = self.open(cx, hint, true).await?;
            return Ok(Arc::new(StreamSession::new(
                inner,
                StreamEncoder(Mutex::new(sealer)),
                opener,
                hint.clone(),
                self.link.tasks(),
            )));
        }
        if !self.info.udp {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let peer = self.link.server_socket(cx).await?;
        let codec = Datagram {
            password: self.password.clone(),
            clock: self.clock.clone(),
        };
        Ok(Arc::new(
            UdpRelay::open(&self.link.egress, cx, peer, codec, None).await?,
        ))
    }

    fn multi_destination_udp(&self) -> bool {
        !self.udp_over_tcp
    }
}

pub(super) fn build(def: &ProxyDef, opts: &BrookOpts, ctx: &BuildCtx) -> Arc<dyn Outbound> {
    let link = Link::plain(def, &opts.server, opts.port, &ctx.tasks);
    Arc::new(Brook {
        info: link.egress.info(
            OutboundKind::Brook,
            &opts.server,
            opts.port,
            def.common.udp || opts.udp_over_tcp,
        ),
        link,
        password: Arc::from(opts.password.as_bytes()),
        udp_over_tcp: opts.udp_over_tcp,
        clock: ctx.clock.clone(),
    })
}
