use std::io;

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub(super) const HEADER: usize = 12;

pub(super) fn hkdf_expand(salt: &[u8], input: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut extract = <HmacSha256 as hmac::digest::KeyInit>::new_from_slice(salt)
        .expect("HMAC accepts every key length");
    extract.update(input);
    let prk = extract.finalize().into_bytes();
    let mut output = Vec::with_capacity(length);
    let mut previous = Vec::new();
    let mut counter = 1u8;
    while output.len() < length {
        let mut mac = <HmacSha256 as hmac::digest::KeyInit>::new_from_slice(&prk)
            .expect("HMAC accepts every key length");
        mac.update(&previous);
        mac.update(info);
        mac.update(&[counter]);
        previous = mac.finalize().into_bytes().to_vec();
        output.extend_from_slice(&previous);
        counter = counter.wrapping_add(1);
    }
    output.truncate(length);
    output
}

fn expand_prk(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length);
    let mut previous = Vec::new();
    let mut counter = 1u8;
    while output.len() < length {
        let mut mac = <HmacSha256 as hmac::digest::KeyInit>::new_from_slice(prk)
            .expect("HMAC accepts every key length");
        mac.update(&previous);
        mac.update(info);
        mac.update(&[counter]);
        previous = mac.finalize().into_bytes().to_vec();
        output.extend_from_slice(&previous);
        counter = counter.wrapping_add(1);
    }
    output.truncate(length);
    output
}

pub(super) fn psk_bases(seed: &str) -> (Vec<u8>, Vec<u8>) {
    let digest = Sha256::digest(seed.as_bytes());
    (
        expand_prk(&digest, b"sudoku-psk-c2s", 32),
        expand_prk(&digest, b"sudoku-psk-s2c", 32),
    )
}

pub(super) fn session_bases(seed: &str, shared: &[u8], nonce: &[u8; 16]) -> (Vec<u8>, Vec<u8>) {
    let digest = Sha256::digest(seed.as_bytes());
    let mut input = Vec::with_capacity(shared.len() + nonce.len());
    input.extend_from_slice(shared);
    input.extend_from_slice(nonce);
    (
        hkdf_expand(&digest, &input, b"sudoku-session-c2s", 32),
        hkdf_expand(&digest, &input, b"sudoku-session-s2c", 32),
    )
}

fn epoch_key(base: &[u8], epoch: u32, method: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as hmac::digest::KeyInit>::new_from_slice(base)
        .expect("HMAC accepts every key length");
    mac.update(b"sudoku-record:");
    mac.update(method.as_bytes());
    mac.update(&epoch.to_be_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub(super) struct RecordCipher {
    method: String,
    send_base: Vec<u8>,
    recv_base: Vec<u8>,
    send_epoch: u32,
    send_seq: u64,
    recv_epoch: u32,
    recv_seq: u64,
    recv_started: bool,
    send_key: Option<(u32, LessSafeKey)>,
    recv_key: Option<(u32, LessSafeKey)>,
}

impl RecordCipher {
    pub(super) fn new(method: &str, send_base: Vec<u8>, recv_base: Vec<u8>) -> io::Result<Self> {
        if method != "none" && method != "chacha20-poly1305" && method != "aes-128-gcm" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported sudoku AEAD",
            ));
        }
        Ok(Self {
            method: method.to_string(),
            send_base,
            recv_base,
            send_epoch: rand::random(),
            send_seq: rand::random(),
            recv_epoch: 0,
            recv_seq: 0,
            recv_started: false,
            send_key: None,
            recv_key: None,
        })
    }

    pub(super) fn rekey(&mut self, send_base: Vec<u8>, recv_base: Vec<u8>) {
        self.send_base = send_base;
        self.recv_base = recv_base;
        self.send_epoch = rand::random();
        self.send_seq = rand::random();
        self.recv_epoch = 0;
        self.recv_seq = 0;
        self.recv_started = false;
        self.send_key = None;
        self.recv_key = None;
    }

    pub(super) fn is_plaintext(&self) -> bool {
        self.method == "none"
    }

    fn key(base: &[u8], epoch: u32, method: &str) -> io::Result<LessSafeKey> {
        let material = epoch_key(base, epoch, method);
        let (algorithm, key) = match method {
            "chacha20-poly1305" => (&aead::CHACHA20_POLY1305, &material[..]),
            "aes-128-gcm" => (&aead::AES_128_GCM, &material[..16]),
            "none" => return Err(io::Error::other("no key for plaintext record")),
            _ => return Err(io::Error::other("unsupported sudoku AEAD")),
        };
        UnboundKey::new(algorithm, key)
            .map(LessSafeKey::new)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid sudoku AEAD key"))
    }

    pub(super) fn seal(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        if self.method == "none" {
            return Ok(plain.to_vec());
        }
        match &self.send_key {
            Some((epoch, _)) if *epoch == self.send_epoch => {}
            _ => {
                self.send_key = Some((
                    self.send_epoch,
                    Self::key(&self.send_base, self.send_epoch, &self.method)?,
                ))
            }
        }
        let key = &self
            .send_key
            .as_ref()
            .ok_or_else(|| io::Error::other("missing send key"))?
            .1;
        let mut header = [0u8; HEADER];
        header[..4].copy_from_slice(&self.send_epoch.to_be_bytes());
        header[4..].copy_from_slice(&self.send_seq.to_be_bytes());
        self.send_seq = self.send_seq.wrapping_add(1);
        let mut body = plain.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(header),
            Aad::from(&header),
            &mut body,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sudoku record seal failed"))?;
        let len = u16::try_from(HEADER + body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut out = Vec::with_capacity(2 + HEADER + body.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub(super) fn open(&mut self, mut body: Vec<u8>) -> io::Result<Vec<u8>> {
        if self.method == "none" {
            return Ok(body);
        }
        if body.len() < HEADER + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short sudoku record",
            ));
        }
        let header: [u8; HEADER] = body[..HEADER]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let epoch = u32::from_be_bytes(header[..4].try_into().unwrap_or_default());
        let seq = u64::from_be_bytes(header[4..].try_into().unwrap_or_default());
        if self.recv_started
            && (epoch < self.recv_epoch || (epoch == self.recv_epoch && seq != self.recv_seq))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudoku record out of order",
            ));
        }
        if self.recv_started && epoch > self.recv_epoch + 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudoku record epoch jump",
            ));
        }
        match &self.recv_key {
            Some((current, _)) if *current == epoch => {}
            _ => self.recv_key = Some((epoch, Self::key(&self.recv_base, epoch, &self.method)?)),
        }
        let key = &self
            .recv_key
            .as_ref()
            .ok_or_else(|| io::Error::other("missing recv key"))?
            .1;
        body.drain(..HEADER);
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(header),
                Aad::from(&header),
                &mut body,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sudoku record open failed"))?;
        self.recv_epoch = epoch;
        self.recv_seq = seq.wrapping_add(1);
        self.recv_started = true;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip_with_directional_keys() {
        let (c2s, s2c) = psk_bases("sudoku-test");
        let mut client = RecordCipher::new("chacha20-poly1305", c2s.clone(), s2c.clone()).unwrap();
        let mut server = RecordCipher::new("chacha20-poly1305", s2c, c2s).unwrap();
        let frame = client.seal(b"hello sudoku").unwrap();
        let body_len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        assert_eq!(body_len, frame.len() - 2);
        assert_eq!(server.open(frame[2..].to_vec()).unwrap(), b"hello sudoku");
    }
}
