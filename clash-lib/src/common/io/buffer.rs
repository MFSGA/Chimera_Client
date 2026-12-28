//! Pooled buffers and stalled writes adapted from clash-rs 624b4265,
//! clash-lib/src/app/dispatcher/relay/copy.rs (Apache-2.0).
//! Direct relay tiering adapted from meow-rs 058db74f, meow-tunnel/src/relay.rs.
//! The MIT notice for those portions and the duplex upgrade test follows.
// Copyright (c) 2026 Max Lv
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) const DEFAULT_BUFFER_SIZE: usize = 64 * 1024;
const SMALL_BUFFER_SIZE: usize = 16 * 1024;
const RELAY_BULK_UPGRADE_BYTES: u64 = 32 * 1024;

/// Explicit sizes and encrypted streams retain their full read capacity.
/// A default DIRECT relay grows each direction independently.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RelayBufferSize {
    Adaptive,
    Fixed(usize),
}

impl From<usize> for RelayBufferSize {
    fn from(value: usize) -> Self {
        Self::Fixed(value)
    }
}

impl RelayBufferSize {
    pub(super) fn validate(self) -> io::Result<Self> {
        if matches!(self, Self::Fixed(0)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty relay buffer",
            ));
        }
        Ok(self)
    }

    #[cfg(feature = "hysteria")]
    pub(super) fn limit(self) -> usize {
        match self {
            Self::Fixed(size) => size,
            Self::Adaptive => DEFAULT_BUFFER_SIZE,
        }
    }

    pub(super) fn allocate(self) -> io::Result<CopyBuffer> {
        match self {
            Self::Fixed(size) => CopyBuffer::new_with_capacity(size),
            Self::Adaptive => {
                let mut buffer = CopyBuffer::new_with_capacity(SMALL_BUFFER_SIZE)?;
                buffer.adaptive = true;
                Ok(buffer)
            }
        }
    }
}

/// Standard sizes are released while idle and share the spare; any other size
/// keeps its own eagerly allocated buffer.
fn is_pooled(size: usize) -> bool {
    size.is_power_of_two()
        && (SMALL_BUFFER_SIZE..=DEFAULT_BUFFER_SIZE).contains(&size)
}

/// A stalled tail at most this large moves to its own allocation, freeing at
/// least a quarter of the buffer and 4 KiB.
fn compact_max(size: usize) -> usize {
    size.saturating_sub((size / 4).max(4 * 1024))
}

/// Compared against before zeroing, so clean pages are never written.
const ZERO_BLOCK: [u8; 1024] = [0; 1024];
thread_local! {
    // A worker keeps at most one spare of any pooled size, always zeroed. A
    // pending writer always owns its bytes.
    // Already const: the lint misfires on targets without native TLS (Android).
    #[allow(clippy::missing_const_for_thread_local)]
    static SPARE: std::cell::Cell<Option<Box<[u8]>>> = const { std::cell::Cell::new(None) };
}

#[derive(Debug)]
pub(super) struct CopyBuffer {
    read_done: bool,
    need_flush: bool,
    amt: u64,
    adaptive: bool,
    pos: usize,
    cap: usize,
    buf: Box<[u8]>,
    size: usize,
    pooled: bool,
}

impl CopyBuffer {
    pub fn new_with_capacity(size: usize) -> io::Result<Self> {
        RelayBufferSize::Fixed(size).validate()?;
        let pooled = is_pooled(size);
        let buf = if pooled {
            Box::default()
        } else {
            Self::allocate(size)?
        };
        Ok(Self {
            read_done: false,
            need_flush: false,
            amt: 0,
            adaptive: false,
            pos: 0,
            cap: 0,
            buf,
            size,
            pooled,
        })
    }

    fn reserve(size: usize) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(size)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        Ok(buf)
    }

    fn allocate(size: usize) -> io::Result<Box<[u8]>> {
        let mut buf = Self::reserve(size)?;
        buf.resize(size, 0);
        Ok(buf.into_boxed_slice())
    }

    /// A spare of another size is freed first, so the slot follows the sizes
    /// this worker currently relays.
    fn acquire(size: usize) -> io::Result<Box<[u8]>> {
        if let Ok(Some(buf)) = SPARE.try_with(std::cell::Cell::take)
            && buf.len() == size
        {
            return Ok(buf);
        }
        Self::allocate(size)
    }

    /// A held pooled buffer has been exposed to a reader, so it is zeroed
    /// before it becomes the spare. An existing spare is kept.
    fn recycle(&mut self) {
        if !self.pooled || self.buf.len() != self.size {
            return;
        }
        let mut buf = std::mem::take(&mut self.buf);
        let _ = SPARE.try_with(move |spare| match spare.take() {
            Some(kept) => spare.set(Some(kept)),
            None => {
                for chunk in buf.chunks_mut(ZERO_BLOCK.len()) {
                    if *chunk != ZERO_BLOCK[..chunk.len()] {
                        chunk.fill(0);
                    }
                }
                spare.set(Some(buf));
            }
        });
    }
}

impl Drop for CopyBuffer {
    fn drop(&mut self) {
        self.recycle();
    }
}

impl CopyBuffer {
    pub fn amount_transferred(&self) -> u64 {
        self.amt
    }

    pub(super) fn is_drained_and_open(&self) -> bool {
        self.buffered() == 0 && !self.read_done
    }

    pub fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        loop {
            if self.buffered() == 0 && !self.read_done {
                match self.poll_fill(cx, reader.as_mut())? {
                    Poll::Ready(n) => self.read_done = n == 0,
                    Poll::Pending => {
                        // A buffered writer may need a flush to unblock the reader.
                        if self.need_flush {
                            ready!(writer.as_mut().poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }

            while self.buffered() != 0 {
                let n = ready!(self.poll_drain(cx, writer.as_mut(), usize::MAX))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                self.amt += n as u64;
                self.need_flush = true;
            }
            if self.read_done {
                ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(self.amt));
            }
        }
    }

    pub(super) fn poll_fill<R: AsyncRead + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        r: Pin<&mut R>,
    ) -> Poll<io::Result<usize>> {
        debug_assert_eq!(self.pos, self.cap);
        self.pos = 0;
        self.cap = 0;
        // Promote only between fills, never while a partial write owns bytes.
        if self.adaptive && self.amt >= RELAY_BULK_UPGRADE_BYTES {
            self.size = DEFAULT_BUFFER_SIZE;
            self.adaptive = false;
        }
        if self.pooled && self.buf.len() != self.size {
            // Drops a compacted tail first; allocation fails before any byte
            // is consumed.
            self.buf = Box::default();
            self.buf = Self::acquire(self.size)?;
        }
        let mut buf = ReadBuf::new(&mut self.buf);
        let poll = r.poll_read(cx, &mut buf);
        let n = buf.filled().len();
        match poll {
            Poll::Pending => {
                self.recycle();
                Poll::Pending
            }
            Poll::Ready(result) => {
                result?;
                self.cap = n;
                if n == 0 {
                    self.recycle();
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_drain<W: AsyncWrite + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        w: Pin<&mut W>,
        max: usize,
    ) -> Poll<io::Result<usize>> {
        let end = self.cap.min(self.pos.saturating_add(max));
        let n = match w.poll_write(cx, &self.buf[self.pos..end]) {
            Poll::Ready(result) => result?,
            Poll::Pending => {
                // Keep the entire unwritten tail, including bytes beyond this
                // poll's budget. A stalled writer is compacted at most once,
                // and only when that frees a meaningful part of the buffer.
                let left = self.cap - self.pos;
                if self.pooled
                    && self.buf.len() == self.size
                    && left <= compact_max(self.size)
                    && let Ok(mut tail) = Self::reserve(left)
                {
                    tail.extend_from_slice(&self.buf[self.pos..self.cap]);
                    let tail = tail.into_boxed_slice();
                    self.recycle();
                    self.buf = tail;
                    self.pos = 0;
                    self.cap = left;
                }
                return Poll::Pending;
            }
        };
        debug_assert!(
            n <= end - self.pos,
            "writer returned length larger than input slice"
        );
        self.pos = self.pos.saturating_add(n).min(end);
        Poll::Ready(Ok(n))
    }

    fn buffered(&self) -> usize {
        self.cap - self.pos
    }
}

#[cfg(test)]
mod tests;
