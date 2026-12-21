use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use concord_common::layered::{Layered, ReadLayer, WriteLayer};
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketBuf, PacketSession,
};
use concord_config::proxy::{ProxyDef, TrustTunnelOpts};
use concord_quic::{ObfsSpec, Transport};
use http::{Method, Request, StatusCode, header};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::link::simple_link;
use crate::naive::conn::{Conn, Dialer, is_unprocessed};
use crate::naive::h2::Windows;
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, node_crypto};
use crate::session_slot::SessionSlot;
use crate::util::lock;

const APP: &str = "mihomo";
const UDP: &str = "_udp2";
const CHECK: &str = "_check";
const HEALTH_PERIOD: Duration = Duration::from_secs(7);
const ADDRESSES: usize = 36;
const PACKET_HEADER: usize = 4 + ADDRESSES;
const MAX_PACKET: usize = u16::MAX as usize;

#[derive(Default)]
struct Slot {
    conn: SessionSlot<Conn>,
    active: AtomicUsize,
}

struct Permit(Arc<Slot>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ReadPermit(
    #[allow(dead_code, reason = "keeps the tunnel counted while reading")] Arc<Permit>,
);
struct WritePermit(
    #[allow(dead_code, reason = "keeps the tunnel counted while writing")] Arc<Permit>,
);

impl ReadLayer for ReadPermit {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(io).poll_read(cx, buf)
    }
}

impl WriteLayer for WritePermit {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(io).poll_write(cx, data)
    }
    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(io).poll_flush(cx)
    }
    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(io).poll_shutdown(cx)
    }
    fn passes_owned(&self) -> bool {
        true
    }
}

struct TrustTunnel {
    info: OutboundInfo,
    dialer: Dialer,
    authorization: header::HeaderValue,
    pool: Mutex<Vec<Arc<Slot>>>,
    max_connections: usize,
    grow_at: usize,
    via: bool,
    health_check: bool,
}

fn request(authority: &str, authorization: header::HeaderValue) -> io::Result<Request<()>> {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    };
    let agent = match authority {
        CHECK => os.to_owned(),
        UDP => format!("{os} {UDP}"),
        _ => format!("{os} {APP}/{}", env!("CARGO_PKG_VERSION")),
    };
    Request::builder()
        .method(Method::CONNECT)
        .uri(
            http::Uri::builder()
                .authority(authority)
                .build()
                .map_err(io::Error::other)?,
        )
        .header(header::PROXY_AUTHORIZATION, authorization)
        .header(header::USER_AGENT, agent)
        .body(())
        .map_err(io::Error::other)
}

fn check_response(head: &http::response::Parts) -> io::Result<()> {
    match head.status {
        StatusCode::OK => Ok(()),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => Err(io::ErrorKind::PermissionDenied.into()),
        status => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("TrustTunnel CONNECT: {status}"),
        )),
    }
}

impl TrustTunnel {
    fn reserve(&self) -> Permit {
        let mut pool = lock(&self.pool);
        let current = pool
            .iter()
            .min_by_key(|slot| slot.active.load(Ordering::Relaxed));
        let slot = match current {
            Some(slot)
                if pool.len() >= self.max_connections
                    || slot.active.load(Ordering::Relaxed) < self.grow_at =>
            {
                slot.clone()
            }
            _ => {
                let slot = Arc::<Slot>::default();
                pool.push(slot.clone());
                slot
            }
        };
        slot.active.fetch_add(1, Ordering::Relaxed);
        Permit(slot)
    }

    async fn dial(&self, cx: &DialCx<'_>, pooled: bool) -> io::Result<Arc<Conn>> {
        let conn = self.dialer.connect(cx).await?;
        if self.health_check && pooled {
            self.dialer
                .tasks()
                .spawn(health(Arc::downgrade(&conn), self.authorization.clone()));
        }
        Ok(conn)
    }

    async fn open(&self, cx: &DialCx<'_>, authority: &str) -> io::Result<BoxStream> {
        let pooled = !self.via && cx.env.mesh.is_none() && cx.barred().is_none();
        let permit = pooled.then(|| Arc::new(self.reserve()));
        let open = async {
            let conn = match &permit {
                Some(permit) => {
                    permit
                        .0
                        .conn
                        .offer(
                            cx,
                            Conn::usable,
                            async |cx| self.dial(cx, true).await,
                            |conn| conn.close(),
                        )
                        .await?
                }
                None => self.dial(cx, false).await?,
            };
            let request = request(authority, self.authorization.clone())?;
            let opened = conn.open(request).await?;
            let stream = opened.early(Box::new(check_response));
            Ok(match permit {
                Some(permit) => Box::new(Layered::new(
                    stream,
                    ReadPermit(permit.clone()),
                    WritePermit(permit),
                )) as BoxStream,
                None => stream,
            })
        };
        match cx.deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, open)
                .await
                .map_err(|_| io::ErrorKind::TimedOut)?,
            None => open.await,
        }
    }

    async fn tunnel(&self, cx: &DialCx<'_>, authority: &str) -> io::Result<BoxStream> {
        match self.open(cx, authority).await {
            Err(err) if is_unprocessed(&err) => self.open(cx, authority).await,
            result => result,
        }
    }
}

async fn health(conn: std::sync::Weak<Conn>, authorization: header::HeaderValue) {
    let mut next = Instant::now() + HEALTH_PERIOD;
    loop {
        tokio::time::sleep_until(next).await;
        let Some(session) = conn.upgrade().filter(|session| session.usable()) else {
            return;
        };
        let check = async {
            let opened = session.open(request(CHECK, authorization.clone())?).await?;
            opened.answered(check_response).await.map(drop)
        };
        let _ = tokio::time::timeout(HEALTH_PERIOD, check).await;
        next = Instant::now() + HEALTH_PERIOD;
    }
}

#[async_trait]
impl Outbound for TrustTunnel {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.tunnel(cx, &dst.to_string()).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let stream = self.tunnel(cx, UDP).await?;
        Ok(Arc::new(StreamSession::new(
            stream,
            Packets,
            Packets,
            hint.clone(),
            self.dialer.tasks(),
        )))
    }

    fn reset_sessions(&self) {
        for slot in lock(&self.pool).iter() {
            if let Some(conn) = slot.conn.reset() {
                conn.close();
            }
        }
    }
}

struct Packets;

impl Encoder for Packets {
    fn headroom(&self) -> usize {
        PACKET_HEADER + 1 + APP.len()
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let ip = match dst.ip().ok_or(io::ErrorKind::InvalidInput)? {
            IpAddr::V4(v4) => v4.to_ipv6_compatible().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        if pkt.len() > MAX_PACKET {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let len = (pkt.len() + self.headroom() - 4) as u32;
        let mut head = pkt.prepend(self.headroom());
        for part in [
            len.to_be_bytes().as_slice(),
            &[0; 18],
            ip.as_slice(),
            dst.port().to_be_bytes().as_slice(),
            &[APP.len() as u8],
            APP.as_bytes(),
        ] {
            let (dst, rest) = head.split_at_mut(part.len());
            dst.copy_from_slice(part);
            head = rest;
        }
        Ok(())
    }
}

impl Decoder for Packets {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[a, b, c, d, ref rest @ ..]) = input.get(..PACKET_HEADER) else {
            return Ok(Decoded::NeedMore);
        };
        let len = u32::from_be_bytes([a, b, c, d]) as usize;
        if !(ADDRESSES..=ADDRESSES + MAX_PACKET).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if input.len() < 4 + len {
            return Ok(Decoded::NeedMore);
        }
        let Some(&[ref ip @ .., high, low]) = rest.as_chunks::<18>().0.first() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let ip = Ipv6Addr::from(*ip);
        let ip = if ip.is_loopback() {
            IpAddr::V6(ip)
        } else {
            ip.to_ipv4().map_or(IpAddr::V6(ip), IpAddr::V4)
        };
        let addr = Address::Socket(SocketAddr::new(ip, u16::from_be_bytes([high, low])));
        Ok(Decoded::Packet {
            addr: Some(addr),
            payload: PACKET_HEADER..4 + len,
            consumed: 4 + len,
        })
    }
}

pub(super) fn build(
    def: &ProxyDef,
    opts: &TrustTunnelOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let egress = Egress::new(&def.name, &def.common);
    let info = egress.info(
        OutboundKind::TrustTunnel,
        &opts.server,
        opts.port,
        def.common.udp,
    );
    let via = egress.is_via();
    let dialer = if opts.quic {
        let (server_name, crypto) = node_crypto(&opts.tls, &opts.server, "h3", ctx)?;
        Dialer::H3(Box::new(QuicLink {
            egress,
            server: Address::new(&opts.server, opts.port),
            server_name: Some(server_name),
            crypto,
            transport: LinkTransport::Fixed(
                Transport {
                    stream_window: 131_072,
                    conn_window: concord_quic::CONN_WINDOW,
                    peer_bounded_send: true,
                    idle: Duration::from_secs(74),
                    keep_alive: None,
                    datagram_frame: 0,
                    streams: None,
                    mtu_discovery: true,
                    congestion: crate::tuic::controller(
                        &opts.congestion_controller,
                        &opts.bbr_profile,
                        opts.cwnd,
                    ),
                    limit: None,
                }
                .build(),
            ),
            obfs: ObfsSpec::None,
            hop: None,
            tasks: ctx.tasks.clone(),
        }))
    } else {
        Dialer::H2 {
            link: Box::new(simple_link(def, &opts.server, opts.port, &opts.tls, ctx)?),
            windows: Windows::new(0),
            tasks: ctx.tasks.clone(),
            // Legacy TrustTunnel sends the HTTP/2 preface within TLS even without ALPN.
            allow_missing_alpn: true,
        }
    };
    let (max_connections, grow_at) =
        match (opts.max_connections, opts.min_streams, opts.max_streams) {
            (0, 0, 0) => (8, 5),
            (0, _, max_streams) => (usize::MAX, max_streams.max(1) as usize),
            (limit, min_streams, _) => (limit as usize, min_streams.max(1) as usize),
        };
    let mut authorization = header::HeaderValue::try_from(format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", opts.username, opts.password)),
    ))
    .map_err(|_| BuildError::invalid("invalid TrustTunnel credentials"))?;
    authorization.set_sensitive(true);
    Ok(Arc::new(TrustTunnel {
        info,
        dialer,
        authorization,
        pool: Mutex::default(),
        max_connections,
        grow_at,
        via,
        health_check: opts.health_check,
    }))
}
