#![allow(
    clippy::indexing_slicing,
    clippy::needless_borrows_for_generic_args,
    reason = "Sudoku uses fixed-width protocol tables validated by construction"
)]

mod crypto;
mod go_rng;
mod stream;
mod table;

use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{ProxyDef, SudokuOpts};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::node::Link;

use self::crypto::{RecordCipher, psk_bases, session_bases};
use self::stream::{ObfsStream, RecordStream};
use self::table::Table;

const KIP_CLIENT_HELLO: u8 = 1;
const KIP_SERVER_HELLO: u8 = 2;
const KIP_OPEN_TCP: u8 = 0x10;
const KIP_FEATS: u32 = 0x17;

struct Sudoku {
    info: OutboundInfo,
    link: Link,
    key: String,
    aead_method: String,
    table: Table,
    padding_min: u8,
    padding_max: u8,
}

#[async_trait]
impl Outbound for Sudoku {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let raw = self.link.open(cx).await?;
        let obfs = ObfsStream::new(raw, self.table.clone(), self.padding_min, self.padding_max);
        let cipher = RecordCipher::new(
            &self.aead_method,
            psk_bases(&self.key).0,
            psk_bases(&self.key).1,
        )?;
        let mut stream = RecordStream::new(Box::new(obfs), cipher);
        handshake(&mut stream, &self.key).await?;
        let mut target = Vec::new();
        SOCKS.write(dst, &mut target)?;
        write_kip(&mut stream, KIP_OPEN_TCP, &target).await?;
        Ok(Box::new(stream))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(CoreError::UdpUnsupported(self.info.name.to_string()).into())
    }
}

pub(super) fn build(
    def: &ProxyDef,
    opts: &SudokuOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let mode = if opts.table_type.is_empty() {
        "prefer_entropy"
    } else {
        opts.table_type.as_str()
    };
    let table = Table::new(&opts.key, mode, &opts.custom_table)
        .map_err(|err| BuildError::invalid(format!("sudoku table: {err}")))?;
    let link = Link::plain(def, &opts.server, opts.port, &ctx.tasks);
    Ok(Arc::new(Sudoku {
        info: link
            .egress
            .info(OutboundKind::Sudoku, &opts.server, opts.port, false),
        link,
        key: opts.key.clone(),
        aead_method: if opts.aead_method.is_empty() {
            "chacha20-poly1305".into()
        } else {
            opts.aead_method.clone()
        },
        table,
        padding_min: opts.padding_min,
        padding_max: opts.padding_max,
    }))
}

async fn handshake(stream: &mut RecordStream, key: &str) -> io::Result<()> {
    let rng = SystemRandom::new();
    let ephemeral = PrivateKey::generate(&X25519)
        .map_err(|_| io::Error::other("sudoku ephemeral key generation failed"))?;
    let public = ephemeral
        .compute_public_key()
        .map_err(|_| io::Error::other("sudoku public key failed"))?;
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce)
        .map_err(|_| io::Error::other("sudoku nonce generation failed"))?;
    let digest = Sha256::digest(key.as_bytes());
    let mut hello = Vec::with_capacity(68);
    hello.extend_from_slice(
        &(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs())
        .to_be_bytes(),
    );
    hello.extend_from_slice(&digest[..8]);
    hello.extend_from_slice(&nonce);
    hello.extend_from_slice(public.as_ref());
    hello.extend_from_slice(&KIP_FEATS.to_be_bytes());
    write_kip(stream, KIP_CLIENT_HELLO, &hello).await?;
    let (kind, response) = read_kip(stream).await?;
    if kind != KIP_SERVER_HELLO || response.len() != 52 || response[..16] != nonce {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sudoku server hello",
        ));
    }
    let peer = UnparsedPublicKey::new(&X25519, &response[16..48]);
    let shared = agree(&ephemeral, &peer, (), |secret| {
        Ok::<Vec<u8>, ()>(secret.to_vec())
    })
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sudoku key agreement failed"))?;
    let seed = key.to_string();
    let (send, recv) = session_bases(&seed, &shared, &nonce);
    stream.rekey(send, recv);
    Ok(())
}

async fn write_kip(stream: &mut RecordStream, kind: u8, payload: &[u8]) -> io::Result<()> {
    let length = u16::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut message = Vec::with_capacity(6 + payload.len());
    message.extend_from_slice(b"kip");
    message.push(kind);
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(payload);
    stream.write_all(&message).await
}

async fn read_kip(stream: &mut RecordStream) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 6];
    stream.read_exact(&mut header).await?;
    if &header[..3] != b"kip" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sudoku KIP magic",
        ));
    }
    let mut payload = vec![0u8; usize::from(u16::from_be_bytes([header[4], header[5]]))];
    stream.read_exact(&mut payload).await?;
    Ok((header[3], payload))
}
