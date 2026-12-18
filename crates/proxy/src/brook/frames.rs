use std::io;
use std::ops::Range;

use aws_lc_rs::{aead, hkdf};
use concord_common::{Address, PacketBuf};

use crate::addr_codec::{MAX_ADDR_LEN, SOCKS};
use crate::dgram::{Decoded, Decoder, Encoder, Opener};

pub(super) const NONCE: usize = 12;
const TAG: usize = 16;
const HEADER: usize = 2 + TAG;
const TIMESTAMP: usize = 4;
pub(super) const TCP_PAYLOAD: usize = 2048 - HEADER - TAG;
const UDP_FRAME: usize = 65_507;
pub(super) const UOT_PAYLOAD: usize = UDP_FRAME - HEADER - TAG;

fn crypto_error(_: aws_lc_rs::error::Unspecified) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Brook AEAD record")
}

fn key(password: &[u8], nonce: &[u8; NONCE]) -> io::Result<aead::LessSafeKey> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, nonce).extract(password);
    let info: &[&[u8]] = &[b"brook"];
    let mut material = [0; 32];
    prk.expand(info, hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut material))
        .map_err(crypto_error)?;
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &material);
    material.fill(0);
    key.map(aead::LessSafeKey::new).map_err(crypto_error)
}

fn advance(mut nonce: [u8; NONCE]) -> [u8; NONCE] {
    for byte in nonce.iter_mut().take(8) {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    nonce
}

fn open<'a>(
    key: &aead::LessSafeKey,
    nonce: [u8; NONCE],
    data: &'a mut [u8],
) -> io::Result<&'a mut [u8]> {
    key.open_in_place(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        data,
    )
    .map_err(crypto_error)
}

fn tag(key: &aead::LessSafeKey, nonce: [u8; NONCE], data: &mut [u8]) -> io::Result<aead::Tag> {
    key.seal_in_place_separate_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        data,
    )
    .map_err(crypto_error)
}

pub(super) struct Frames {
    nonce: [u8; NONCE],
    key: aead::LessSafeKey,
    max: usize,
    pending: Option<usize>,
}

impl Frames {
    pub(super) fn new(password: &[u8], nonce: [u8; NONCE], max: usize) -> io::Result<Self> {
        Ok(Self {
            nonce,
            key: key(password, &nonce)?,
            max,
            pending: None,
        })
    }

    pub(super) fn seal(&mut self, out: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
        let len = u16::try_from(payload.len())
            .ok()
            .filter(|len| usize::from(*len) <= self.max)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut header = len.to_be_bytes();
        let body_nonce = advance(self.nonce);
        let len_tag = tag(&self.key, self.nonce, &mut header)?;
        let body_start = out.len() + HEADER;
        out.extend_from_slice(&header);
        out.extend_from_slice(len_tag.as_ref());
        out.extend_from_slice(payload);
        let body = out
            .get_mut(body_start..)
            .ok_or(io::ErrorKind::InvalidData)?;
        let body_tag = tag(&self.key, body_nonce, body)?;
        out.extend_from_slice(body_tag.as_ref());
        self.nonce = advance(body_nonce);
        Ok(())
    }

    pub(super) fn frame(&mut self, input: &mut [u8]) -> io::Result<Option<Range<usize>>> {
        let Some(header) = input.get_mut(..HEADER) else {
            return Ok(None);
        };
        let len = match self.pending {
            Some(len) => len,
            None => {
                let length = open(&self.key, self.nonce, header)?;
                let len = usize::from(u16::from_be_bytes(
                    length.try_into().map_err(|_| io::ErrorKind::InvalidData)?,
                ));
                if len > self.max {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.pending = Some(len);
                len
            }
        };
        let Some(body) = input.get_mut(HEADER..HEADER + len + TAG) else {
            return Ok(None);
        };
        let body_nonce = advance(self.nonce);
        open(&self.key, body_nonce, body)?;
        self.nonce = advance(body_nonce);
        self.pending = None;
        Ok(Some(HEADER..HEADER + len))
    }

    pub(super) fn frame_end(payload: &Range<usize>) -> usize {
        payload.end + TAG
    }
}

impl Decoder for Frames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        match self.frame(input)? {
            Some(payload) => Ok(Decoded::Packet {
                addr: None,
                consumed: Self::frame_end(&payload),
                payload,
            }),
            None => Ok(Decoded::NeedMore),
        }
    }
}

pub(super) struct StreamEncoder(pub(super) std::sync::Mutex<Frames>);

impl Encoder for StreamEncoder {
    fn headroom(&self) -> usize {
        0
    }

    fn encode(&self, _pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn encode_into(
        &self,
        pkt: &mut PacketBuf,
        _dst: &Address,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        concord_common::sync::lock(&self.0).seal(out, pkt.as_slice())
    }
}

pub(super) struct Datagram {
    pub(super) password: std::sync::Arc<[u8]>,
    pub(super) clock: crate::Clock,
}

impl Encoder for Datagram {
    fn headroom(&self) -> usize {
        NONCE + TIMESTAMP + MAX_ADDR_LEN
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let addr_len = SOCKS.len(dst);
        let head = NONCE + TIMESTAMP + addr_len;
        if pkt.len() + head + TAG > UDP_FRAME || pkt.spare_mut().len() < TAG {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let nonce: [u8; NONCE] = rand::random();
        let (leading, addr) = pkt.prepend(head).split_at_mut(NONCE + TIMESTAMP);
        let (nonce_bytes, time) = leading.split_at_mut(NONCE);
        nonce_bytes.copy_from_slice(&nonce);
        time.copy_from_slice(&super::timestamp((self.clock)()).to_be_bytes());
        SOCKS.write_into(dst, addr)?;
        let body = pkt
            .as_mut_slice()
            .get_mut(NONCE..)
            .ok_or(io::ErrorKind::InvalidData)?;
        let auth = tag(&key(&self.password, &nonce)?, nonce, body)?;
        pkt.extend_from_slice(auth.as_ref());
        Ok(())
    }
}

impl Opener for Datagram {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        let (nonce, body) = pkt
            .as_mut_slice()
            .split_at_mut_checked(NONCE)
            .ok_or(io::ErrorKind::InvalidData)?;
        let nonce = <[u8; NONCE]>::try_from(&*nonce).map_err(|_| io::ErrorKind::InvalidData)?;
        let plain = open(&key(&self.password, &nonce)?, nonce, body)?;
        let (addr, used) = SOCKS.parse(plain)?.ok_or(io::ErrorKind::InvalidData)?;
        let length = plain.len();
        pkt.truncate(NONCE + length);
        pkt.consume(NONCE + used);
        Ok(addr)
    }
}
