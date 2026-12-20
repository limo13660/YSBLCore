use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::{BoxStream, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::crypto::RecordCipher;
use super::table::Table;

pub(super) struct ObfsStream {
    inner: BoxStream,
    table: Table,
    padding_min: u8,
    padding_max: u8,
    read_buf: Vec<u8>,
    read_pos: usize,
    hints: [u8; 4],
    hint_count: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_plain_len: usize,
}

impl ObfsStream {
    pub(super) fn new(inner: BoxStream, table: Table, padding_min: u8, padding_max: u8) -> Self {
        Self {
            inner,
            table,
            padding_min,
            padding_max,
            read_buf: Vec::new(),
            read_pos: 0,
            hints: [0; 4],
            hint_count: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_plain_len: 0,
        }
    }
}

impl AsyncRead for ObfsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_pos < this.read_buf.len() {
            let count = out.remaining().min(this.read_buf.len() - this.read_pos);
            out.put_slice(&this.read_buf[this.read_pos..this.read_pos + count]);
            this.read_pos += count;
            if this.read_pos == this.read_buf.len() {
                this.read_buf.clear();
                this.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        loop {
            let mut raw = [0u8; 8192];
            let mut input = ReadBuf::new(&mut raw);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut input))?;
            if input.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.table.decode(
                input.filled(),
                &mut this.read_buf,
                &mut this.hints,
                &mut this.hint_count,
            )?;
            if !this.read_buf.is_empty() {
                break;
            }
        }
        let count = out.remaining().min(this.read_buf.len());
        out.put_slice(&this.read_buf[..count]);
        this.read_pos = count;
        if this.read_pos == this.read_buf.len() {
            this.read_buf.clear();
            this.read_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ObfsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos == this.write_buf.len() {
            this.write_buf = this.table.encode(data, this.padding_min, this.padding_max);
            this.write_pos = 0;
            this.write_plain_len = data.len();
        }
        while this.write_pos < this.write_buf.len() {
            let start = this.write_pos;
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[start..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.write_pos += n;
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(this.write_plain_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_write(cx, &[]))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Stream for ObfsStream {
    concord_common::stream_policy!(default: all);
}

pub(super) struct RecordStream {
    inner: BoxStream,
    cipher: RecordCipher,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_header: [u8; 2],
    read_header_pos: usize,
    read_body: Vec<u8>,
    read_body_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_plain_len: usize,
}

impl RecordStream {
    pub(super) fn new(inner: BoxStream, cipher: RecordCipher) -> Self {
        Self {
            inner,
            cipher,
            read_buf: Vec::new(),
            read_pos: 0,
            read_header: [0; 2],
            read_header_pos: 0,
            read_body: Vec::new(),
            read_body_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_plain_len: 0,
        }
    }

    pub(super) fn rekey(&mut self, send: Vec<u8>, recv: Vec<u8>) {
        self.cipher.rekey(send, recv);
    }
}

impl AsyncRead for RecordStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cipher.is_plaintext() {
            return Pin::new(&mut this.inner).poll_read(cx, out);
        }
        if this.read_pos < this.read_buf.len() {
            let count = out.remaining().min(this.read_buf.len() - this.read_pos);
            out.put_slice(&this.read_buf[this.read_pos..this.read_pos + count]);
            this.read_pos += count;
            if this.read_pos == this.read_buf.len() {
                this.read_buf.clear();
                this.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        loop {
            while this.read_header_pos < 2 {
                let start = this.read_header_pos;
                let mut temp = [0u8; 2];
                let mut buf = ReadBuf::new(&mut temp[..2 - start]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    return if start == 0 {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
                this.read_header[start..start + n].copy_from_slice(buf.filled());
                this.read_header_pos += n;
            }
            let length = usize::from(u16::from_be_bytes(this.read_header));
            if length == 0 || length > 65_535 {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            this.read_body.resize(length, 0);
            this.read_body_pos = 0;
            while this.read_body_pos < length {
                let mut temp = vec![0u8; length - this.read_body_pos];
                let mut buf = ReadBuf::new(&mut temp);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                let start = this.read_body_pos;
                this.read_body[start..start + n].copy_from_slice(buf.filled());
                this.read_body_pos += n;
            }
            let body = std::mem::take(&mut this.read_body);
            this.read_buf = this.cipher.open(body)?;
            this.read_header_pos = 0;
            if this.read_buf.is_empty() {
                // Empty records are valid control frames. Continue reading so
                // a caller is not left pending without a future wake-up.
                continue;
            }
            let count = out.remaining().min(this.read_buf.len());
            out.put_slice(&this.read_buf[..count]);
            this.read_pos = count;
            if this.read_pos == this.read_buf.len() {
                this.read_buf.clear();
                this.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncWrite for RecordStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.cipher.is_plaintext() {
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        if data.is_empty() && this.write_pos == this.write_buf.len() {
            return Poll::Ready(Ok(0));
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf = this.cipher.seal(data)?;
            this.write_pos = 0;
            this.write_plain_len = data.len();
        }
        while this.write_pos < this.write_buf.len() {
            let start = this.write_pos;
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[start..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.write_pos += n;
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(this.write_plain_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cipher.is_plaintext() {
            return Pin::new(&mut self.inner).poll_flush(cx);
        }
        ready!(self.as_mut().poll_write(cx, &[]))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cipher.is_plaintext() {
            return Pin::new(&mut self.inner).poll_shutdown(cx);
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Stream for RecordStream {
    concord_common::stream_policy!(default: all);
}
