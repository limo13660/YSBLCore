use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use concord_common::{BoxRead, BoxStream, BoxWrite, Stream};
use concord_transport::Outgoing;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::frames::{Frames, TCP_PAYLOAD};

struct Reader {
    frames: Frames,
    input: BytesMut,
    plain: Range<usize>,
    end: usize,
}

impl Reader {
    fn poll(
        &mut self,
        inner: &mut (impl AsyncRead + ?Sized + Unpin),
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.plain.is_empty() {
                let count = out.remaining().min(self.plain.len());
                let stop = self.plain.start + count;
                out.put_slice(
                    self.input
                        .get(self.plain.start..stop)
                        .ok_or(io::ErrorKind::InvalidData)?,
                );
                self.plain.start = stop;
                return Poll::Ready(Ok(()));
            }
            self.input.advance(self.end);
            self.end = 0;
            if let Some(plain) = self.frames.frame(&mut self.input)? {
                self.end = Frames::frame_end(&plain);
                self.plain = plain;
                continue;
            }
            let mut chunk = [0; 4096];
            let mut buf = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut *inner).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(if self.input.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.input.extend_from_slice(buf.filled());
        }
    }
}

struct Writer {
    frames: Frames,
    pending: Outgoing,
}

impl Writer {
    fn poll(
        &mut self,
        inner: &mut (impl AsyncWrite + ?Sized + Unpin),
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pending
            .poll_write_record_try(inner, cx, data, TCP_PAYLOAD, |out, chunk| {
                self.frames.seal(out, chunk)
            })
    }
}

pub(super) struct BrookStream {
    inner: BoxStream,
    read: Reader,
    write: Writer,
}

impl BrookStream {
    pub(super) fn new(inner: BoxStream, sealer: Frames, opener: Frames) -> Self {
        Self {
            inner,
            read: Reader {
                frames: opener,
                input: BytesMut::new(),
                plain: 0..0,
                end: 0,
            },
            write: Writer {
                frames: sealer,
                pending: Outgoing::new(),
            },
        }
    }
}

impl AsyncRead for BrookStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll(&mut *this.inner, cx, out)
    }
}

impl AsyncWrite for BrookStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write.poll(&mut *this.inner, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write.pending.poll_drain(&mut *this.inner, cx))?;
        Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write.pending.poll_drain(&mut *this.inner, cx))?;
        Pin::new(&mut *this.inner).poll_shutdown(cx)
    }
}

impl Stream for BrookStream {
    concord_common::stream_policy!(inner;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            peer_addr, tcp, needs_handshake, direct, into_tcp;
        own: into_split);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let Self { inner, read, write } = *self;
        let (reader, writer) = inner.into_split();
        (
            Box::new(ReadHalf(reader, read)),
            Box::new(WriteHalf(writer, write)),
        )
    }
}

struct ReadHalf(BoxRead, Reader);
struct WriteHalf(BoxWrite, Writer);

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self(inner, state) = self.get_mut();
        state.poll(&mut **inner, cx, out)
    }
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self(inner, state) = self.get_mut();
        state.poll(&mut **inner, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self(inner, state) = self.get_mut();
        ready!(state.pending.poll_drain(&mut **inner, cx))?;
        Pin::new(&mut **inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self(inner, state) = self.get_mut();
        ready!(state.pending.poll_drain(&mut **inner, cx))?;
        Pin::new(&mut **inner).poll_shutdown(cx)
    }
}
