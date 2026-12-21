use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{JuicityOpts, ProxyDef};
use concord_quic::{MAX_IDLE, ObfsSpec, QuicConn, QuicStream, Transport, io_error};

use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::StreamSession;
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, quic_crypto};
use crate::session_slot::{Resets, SessionSlot, overtaken};
use crate::tlsmap::{TlsSpec, tls_options};
use crate::uot::AddrFrames;
use crate::util::lock;

const TCP: u8 = 1;
const UDP: u8 = 3;
// Match the YSBLCore client, which rotates before the server's lifetime stream limit.
const STREAMS_PER_CONNECTION: usize = 30;

struct Live {
    quic: QuicConn,
    used: AtomicUsize,
}

#[derive(Default)]
struct LiveConnections {
    resets: Resets,
    all: Vec<Weak<Live>>,
}

impl Live {
    fn reserve(&self) -> bool {
        self.quic.conn.close_reason().is_none()
            && self
                .used
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    (used < STREAMS_PER_CONNECTION).then(|| used + 1)
                })
                .is_ok()
    }

    fn close(&self) {
        self.quic.conn.close(quinn::VarInt::from_u32(0), b"");
    }
}

struct Juicity {
    info: OutboundInfo,
    uuid: [u8; 16],
    password: String,
    link: QuicLink,
    session: SessionSlot<Live>,
    live: Mutex<LiveConnections>,
}

impl Juicity {
    async fn dial(&self, cx: &DialCx<'_>) -> io::Result<Arc<Live>> {
        let ticket = lock(&self.live).resets.ticket();
        let quic = self.link.connect_any(cx).await?;
        let mut token = [0; 32];
        quic.conn
            .export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
            .map_err(|_| io::Error::other("juicity: TLS exporter failed"))?;
        let mut auth = quic.conn.open_uni().await.map_err(io_error)?;
        let mut head = Vec::from([0, 0]);
        head.extend_from_slice(&self.uuid);
        head.extend_from_slice(&token);
        auth.write_all(&head).await.map_err(io_error)?;
        auth.finish().map_err(io_error)?;
        let live = Arc::new(Live {
            quic,
            used: AtomicUsize::new(1),
        });
        let mut connections = lock(&self.live);
        if !connections.resets.none_since(ticket) {
            return Err(overtaken());
        }
        connections.all.retain(|conn| conn.strong_count() != 0);
        connections.all.push(Arc::downgrade(&live));
        Ok(live)
    }

    async fn open(&self, cx: &DialCx<'_>, net: u8, dst: &Address) -> io::Result<BoxStream> {
        let mut head = vec![net];
        SOCKS.write(dst, &mut head)?;
        let live = if self.link.egress.is_via() || cx.env.mesh.is_some() {
            // A chain can re-enter the pool before its current dial has finished.
            self.dial(cx).await?
        } else {
            self.session
                .offer(
                    cx,
                    Live::reserve,
                    async |cx| self.dial(cx).await,
                    |live| live.close(),
                )
                .await?
        };
        let (mut send, recv) = live.quic.conn.open_bi().await.map_err(io_error)?;
        send.write_all(&head).await.map_err(io_error)?;
        Ok(Box::new(QuicStream::new(send, recv, Box::new(live))))
    }
}

#[async_trait]
impl Outbound for Juicity {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.open(cx, TCP, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let stream = self.open(cx, UDP, hint).await?;
        Ok(Arc::new(StreamSession::new(
            stream,
            AddrFrames(SOCKS),
            AddrFrames(SOCKS),
            hint.clone(),
            &self.link.tasks,
        )))
    }

    fn reset_sessions(&self) {
        let mut connections = lock(&self.live);
        connections.resets.bump();
        let current = self.session.reset();
        let old = std::mem::take(&mut connections.all);
        drop(connections);
        for live in old.into_iter().filter_map(|conn| conn.upgrade()) {
            live.close();
        }
        drop(current);
    }
}

fn transport(opts: &JuicityOpts) -> Arc<quinn::TransportConfig> {
    let default_if_zero = |value, fallback| if value == 0 { fallback } else { value };
    let congestion = if opts.congestion_controller.is_empty() {
        "bbr"
    } else {
        opts.congestion_controller.as_str()
    };
    Transport {
        stream_window: default_if_zero(opts.receive_stream_window, 32 * 1024 * 1024),
        conn_window: default_if_zero(opts.receive_conn_window, 64 * 1024 * 1024),
        peer_bounded_send: true,
        idle: MAX_IDLE,
        keep_alive: Some(Duration::from_millis(default_if_zero(
            u64::from(opts.heartbeat_interval),
            5000,
        ))),
        datagram_frame: 0,
        streams: None,
        mtu_discovery: !opts.disable_mtu_discovery,
        congestion: crate::tuic::controller(
            congestion,
            &opts.bbr_profile,
            if opts.cwnd == 0 { 10 } else { opts.cwnd },
        ),
        limit: None,
    }
    .build()
}

pub(super) fn build(
    def: &ProxyDef,
    opts: &JuicityOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let uuid = uuid::Uuid::parse_str(&opts.uuid)
        .map_err(|_| BuildError::invalid("invalid juicity uuid"))?;
    let sni = if opts.tls.server_name.is_empty() {
        &opts.server
    } else {
        &opts.tls.server_name
    };
    let alpn = if opts.tls.alpn_set {
        opts.tls.alpn.clone()
    } else {
        vec!["h3".to_owned()]
    };
    let mut tls = tls_options(
        &opts.tls,
        TlsSpec {
            sni: sni.clone(),
            alpn: alpn.clone(),
        },
        ctx,
        true,
    )?;
    tls.pinned_chain = opts.pinned_chain;
    let alpn: Vec<_> = alpn.iter().map(String::as_str).collect();
    let crypto = quic_crypto(&tls, ctx.trust.clone(), &alpn)?;
    let host = if opts.ip.is_empty() {
        &opts.server
    } else {
        &opts.ip
    };
    let egress = Egress::new(&def.name, &def.common);
    Ok(Arc::new(Juicity {
        info: egress.info(OutboundKind::Juicity, host, opts.port, def.common.udp),
        uuid: *uuid.as_bytes(),
        password: opts.password.clone(),
        link: QuicLink {
            egress,
            server: Address::new(host, opts.port),
            server_name: Some(sni.clone()),
            crypto,
            transport: LinkTransport::Fixed(transport(opts)),
            obfs: ObfsSpec::None,
            hop: None,
            tasks: ctx.tasks.clone(),
        },
        session: SessionSlot::default(),
        live: Mutex::default(),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "loopback protocol assertions")]
mod tests {
    use std::future::poll_fn;

    use concord_common::{Initiator, PacketBuf, PacketSessionExt};
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use concord_tls::TrustStore;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const TEST_UUID: uuid::Uuid = uuid::uuid!("b831381d-6324-4d53-ad4f-8cda48b30811");
    const TEST_PASSWORD: &str = "juicity-loopback-peer";

    #[tokio::test]
    async fn authenticates_and_exchanges_tcp_and_udp_on_one_connection() {
        let (endpoint, port) = crate::testing::quic_server(b"h3", |socket| socket);
        let target = Address::new("127.0.0.1", 8053);
        let peer = tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let mut token = [0; 32];
            connection
                .export_keying_material(&mut token, TEST_UUID.as_bytes(), TEST_PASSWORD.as_bytes())
                .unwrap();
            let mut auth = connection.accept_uni().await.unwrap();
            let frame = auth.read_to_end(50).await.unwrap();
            assert_eq!(frame.get(..2), Some([0, 0].as_slice()));
            assert_eq!(frame.get(2..18), Some(TEST_UUID.as_bytes().as_slice()));
            assert_eq!(frame.get(18..), Some(token.as_slice()));

            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let mut header = [0; 8];
            recv.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [1, 1, 127, 0, 0, 1, 31, 117]);
            let mut request = [0; 3];
            recv.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"tcp");
            send.write_all(b"tcp-reply").await.unwrap();
            send.finish().unwrap();

            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            recv.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [3, 1, 127, 0, 0, 1, 31, 117]);
            let mut datagram = [0; 12];
            recv.read_exact(&mut datagram).await.unwrap();
            assert_eq!(datagram, [1, 127, 0, 0, 1, 31, 118, 0, 3, b'u', b'd', b'p']);
            send.write_all(&[1, 127, 0, 0, 1, 31, 118, 0, 2, b'o', b'k'])
                .await
                .unwrap();
            send.finish().unwrap();
            send.stopped().await.unwrap();
        });
        let config = json!({
            "name": "juicity-loopback", "type": "juicity",
            "server": "127.0.0.1", "port": port, "sni": "localhost",
            "uuid": TEST_UUID.to_string(), "password": TEST_PASSWORD,
            "skip-cert-verify": true, "udp": true,
        });
        let ProxyParse::Ok(def) =
            parse_proxy(config.as_object().unwrap(), &Capabilities::full()).unwrap()
        else {
            panic!("Juicity node was quarantined");
        };
        let tasks = crate::testing::test_tasks();
        let ctx = BuildCtx::new(TrustStore::new(b"", Vec::new()), tasks);
        let proxy = crate::build_outbound(&def, &ctx).unwrap();
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Proxy, None);
        let exercise = async {
            let mut tcp = proxy.connect(&cx, &target).await.unwrap();
            tcp.write_all(b"tcp").await.unwrap();
            let mut answer = [0; 9];
            tcp.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"tcp-reply");

            let udp = proxy.associate(&cx, &target).await.unwrap();
            let other = Address::new("127.0.0.1", 8054);
            udp.send(&mut PacketBuf::from_slice(b"udp"), &other)
                .await
                .unwrap();
            let mut packet = PacketBuf::take();
            let sender = poll_fn(|cx| udp.poll_recv(cx, &mut packet)).await.unwrap();
            assert_eq!(sender, other);
            assert_eq!(packet.as_slice(), b"ok");
        };
        tokio::time::timeout(Duration::from_secs(10), exercise)
            .await
            .unwrap();
        peer.await.unwrap();
    }
}
