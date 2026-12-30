/// copy of https://github.com/eycorsican/leaf/blob/a77a1e497ae034f3a2a89c8628d5e7ebb2af47f0/leaf/src/common/io.rs
use std::future::Future;
use std::{
    io::{self, IoSlice},
    mem::MaybeUninit,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
mod splice;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub use splice::zero_copy_bidirectional;

use crate::{app::dispatcher::TrackedStream, proxy::ClientStream};

#[derive(Debug)]
pub enum CopyBidirectionalError {
    LeftClosed(std::io::Error),
    RightClosed(std::io::Error),
    Other(std::io::Error),
}

impl std::fmt::Display for CopyBidirectionalError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            CopyBidirectionalError::LeftClosed(e) => {
                write!(f, "left side closed with error: {e}")
            }
            CopyBidirectionalError::RightClosed(e) => {
                write!(f, "right side closed with error: {e}")
            }
            CopyBidirectionalError::Other(e) => {
                write!(f, "error: {e}")
            }
        }
    }
}

impl std::error::Error for CopyBidirectionalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CopyBidirectionalError::LeftClosed(e) => Some(e),
            CopyBidirectionalError::RightClosed(e) => Some(e),
            CopyBidirectionalError::Other(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for CopyBidirectionalError {
    fn from(e: std::io::Error) -> Self {
        CopyBidirectionalError::Other(e)
    }
}

/// Result metadata needed to explain how a relayed TCP flow terminated.
/// `idle_timeout` means the inactivity guard closed the last half-open
/// direction after one side had already completed; it does not mean that
/// either peer sent a TCP reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BidirectionalCopyReport {
    pub uploaded: u64,
    pub downloaded: u64,
    pub idle_timeout: bool,
}

enum CopyBidirectionalOutcome {
    Complete(BidirectionalCopyReport),
    SpliceReady {
        uploaded: u64,
        downloaded: u64,
        idle_timeout: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownMode {
    HalfClose,
    FlushOnly,
}

fn allows_zero_copy_for_shutdown_mode(shutdown_mode: ShutdownMode) -> bool {
    shutdown_mode == ShutdownMode::HalfClose
}

#[derive(Debug)]
pub struct CopyBuffer {
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    buf: Box<[u8]>,
}

impl CopyBuffer {
    #[allow(unused)]
    pub fn new() -> Self {
        Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            buf: vec![0; 2 * 1024].into_boxed_slice(),
        }
    }

    pub fn new_with_capacity(size: usize) -> Result<Self, std::io::Error> {
        let mut buf = Vec::new();
        buf.try_reserve(size)
            .map_err(|e| std::io::Error::other(format!("new buffer failed: {e}")))?;
        buf.resize(size, 0);
        Ok(Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            buf: buf.into_boxed_slice(),
        })
    }

    pub fn amount_transferred(&self) -> u64 {
        self.amt
    }

    fn is_drained_and_open(&self) -> bool {
        self.pos == self.cap && !self.read_done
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
            // If our buffer is empty, then we need to read some data to
            // continue.
            if self.pos == self.cap && !self.read_done {
                let me = &mut *self;
                let mut buf = ReadBuf::new(&mut me.buf);

                match reader.as_mut().poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(_)) => (),
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        // Try flushing when the reader has no progress to avoid
                        // deadlock when the reader
                        // depends on buffered writer.
                        if self.need_flush {
                            ready!(writer.as_mut().poll_flush(cx))?;
                            self.need_flush = false;
                        }

                        return Poll::Pending;
                    }
                }

                let n = buf.filled().len();
                if n == 0 {
                    self.read_done = true;
                } else {
                    self.pos = 0;
                    self.cap = n;
                }
            }

            // If our buffer has some data, let's write it out!
            while self.pos < self.cap {
                let me = &mut *self;
                let i =
                    ready!(writer.as_mut().poll_write(cx, &me.buf[me.pos..me.cap]))?;
                if i == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                } else {
                    self.pos += i;
                    self.amt += i as u64;
                    self.need_flush = true;
                }
            }

            // If pos larger than cap, this loop will never stop.
            // In particular, user's wrong poll_write implementation returning
            // incorrect written length may lead to thread blocking.
            debug_assert!(
                self.pos <= self.cap,
                "writer returned length larger than input slice"
            );

            // If we've written all the data and we've seen EOF, flush out the
            // data and finish the transfer.
            if self.pos == self.cap && self.read_done {
                ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(self.amt));
            }
        }
    }
}

const OWNED_CHUNK_BATCH_SIZE: usize = 512;

type PollOwnedChunks<R> = for<'cx> fn(
    &mut R,
    &mut Context<'cx>,
    &mut [Bytes],
) -> Poll<io::Result<Option<usize>>>;

#[derive(Debug)]
struct OwnedChunkCopyBuffer {
    chunks: [Bytes; OWNED_CHUNK_BATCH_SIZE],
    chunk_count: usize,
    chunk_index: usize,
    chunk_offset: usize,
    read_done: bool,
    need_flush: bool,
    amount_transferred: u64,
}

impl OwnedChunkCopyBuffer {
    fn new() -> Self {
        Self {
            chunks: std::array::from_fn(|_| Bytes::new()),
            chunk_count: 0,
            chunk_index: 0,
            chunk_offset: 0,
            read_done: false,
            need_flush: false,
            amount_transferred: 0,
        }
    }

    fn amount_transferred(&self) -> u64 {
        self.amount_transferred
    }

    fn is_drained_and_open(&self) -> bool {
        self.chunk_index == self.chunk_count && !self.read_done
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        mut writer: Pin<&mut W>,
        poll_read_chunks: PollOwnedChunks<R>,
    ) -> Poll<io::Result<u64>>
    where
        R: Unpin + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        loop {
            if self.chunk_index == self.chunk_count && !self.read_done {
                // Only the previous batch can hold payload; the unused tail stays empty.
                self.chunks[..self.chunk_count].fill(Bytes::new());
                match poll_read_chunks(reader, cx, &mut self.chunks) {
                    Poll::Ready(Ok(Some(count))) => {
                        if count == 0 || count > self.chunks.len() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "owned-chunk reader returned an invalid chunk count",
                            )));
                        }
                        self.chunk_count = count;
                        self.chunk_index = 0;
                        self.chunk_offset = 0;
                    }
                    Poll::Ready(Ok(None)) => self.read_done = true,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(writer.as_mut().poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }

            if self.chunk_index < self.chunk_count {
                let mut slices: [IoSlice<'_>; OWNED_CHUNK_BATCH_SIZE] =
                    std::array::from_fn(|_| IoSlice::new(&[]));
                let mut slice_count = 0;
                for index in self.chunk_index..self.chunk_count {
                    let offset = if index == self.chunk_index {
                        self.chunk_offset
                    } else {
                        0
                    };
                    if offset < self.chunks[index].len() {
                        slices[slice_count] =
                            IoSlice::new(&self.chunks[index][offset..]);
                        slice_count += 1;
                    }
                }

                if slice_count == 0 {
                    self.chunk_index = self.chunk_count;
                    continue;
                }

                let available: usize =
                    slices[..slice_count].iter().map(|slice| slice.len()).sum();
                let written = ready!(
                    writer
                        .as_mut()
                        .poll_write_vectored(cx, &slices[..slice_count])
                )?;
                if written > available {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vectored writer exceeded the supplied chunks",
                    )));
                }
                if written == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vectored owned-chunk write returned zero",
                    )));
                }

                self.amount_transferred += written as u64;
                self.need_flush = true;
                let mut remaining = written;
                while self.chunk_index < self.chunk_count {
                    let chunk_remaining = self.chunks[self.chunk_index]
                        .len()
                        .saturating_sub(self.chunk_offset);
                    if remaining < chunk_remaining {
                        self.chunk_offset += remaining;
                        remaining = 0;
                        break;
                    }
                    remaining -= chunk_remaining;
                    self.chunks[self.chunk_index] = Bytes::new();
                    self.chunk_index += 1;
                    self.chunk_offset = 0;
                    if remaining == 0 {
                        break;
                    }
                }
                debug_assert_eq!(
                    remaining, 0,
                    "writer exceeded vectored input length"
                );
                continue;
            }

            if self.read_done {
                ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(self.amount_transferred));
            }
        }
    }
}

enum CopyBufferState {
    Buffered(CopyBuffer),
    OwnedChunks(Box<OwnedChunkCopyBuffer>),
}

impl CopyBufferState {
    fn amount_transferred(&self) -> u64 {
        match self {
            Self::Buffered(buffer) => buffer.amount_transferred(),
            Self::OwnedChunks(buffer) => buffer.amount_transferred(),
        }
    }

    fn is_drained_and_open(&self) -> bool {
        match self {
            Self::Buffered(buffer) => buffer.is_drained_and_open(),
            Self::OwnedChunks(buffer) => buffer.is_drained_and_open(),
        }
    }
}

enum TransferState {
    Running(CopyBufferState),
    ShuttingDown(u64),
    Done,
}

struct CopyBidirectionalHooks<A: ?Sized, B: ?Sized> {
    splice_probe: Option<fn(&mut A, &mut B) -> bool>,
    owned_chunk_reader: Option<PollOwnedChunks<B>>,
}

struct CopyBidirectional<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: TransferState,
    b_to_a: TransferState,
    a_to_b_count: u64,
    b_to_a_count: u64,
    a_to_b_delay: Option<Pin<Box<tokio::time::Sleep>>>,
    b_to_a_delay: Option<Pin<Box<tokio::time::Sleep>>>,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
    idle_timeout: bool,
    splice_probe: Option<fn(&mut A, &mut B) -> bool>,
    owned_chunk_reader: Option<PollOwnedChunks<B>>,
}

fn reset_idle_timeout(
    delay: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    duration: Duration,
) {
    if let Some(delay) = delay {
        delay.as_mut().reset(tokio::time::Instant::now() + duration);
    }
}

impl<A, B> Future for CopyBidirectional<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = Result<CopyBidirectionalOutcome, CopyBidirectionalError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Unpack self into mut refs to each field to avoid borrow check issues.
        let CopyBidirectional {
            a,
            b,
            a_to_b,
            b_to_a,
            a_to_b_count,
            b_to_a_count,
            a_to_b_delay,
            b_to_a_delay,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
            shutdown_mode,
            idle_timeout,
            splice_probe,
            owned_chunk_reader,
        } = &mut *self;

        let splice_counts = if allows_zero_copy_for_shutdown_mode(*shutdown_mode) {
            match (&*a_to_b, &*b_to_a) {
                (
                    TransferState::Running(upload),
                    TransferState::Running(download),
                ) if upload.is_drained_and_open()
                    && download.is_drained_and_open() =>
                {
                    Some((
                        *a_to_b_count + upload.amount_transferred(),
                        *b_to_a_count + download.amount_transferred(),
                    ))
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some(probe) = splice_probe
            && let Some((uploaded, downloaded)) = splice_counts
            && probe(&mut **a, &mut **b)
        {
            return Poll::Ready(Ok(CopyBidirectionalOutcome::SpliceReady {
                uploaded,
                downloaded,
                idle_timeout: *idle_timeout,
            }));
        }

        let mut a = Pin::new(a);
        let mut b = Pin::new(b);

        loop {
            match a_to_b {
                TransferState::Running(buf) => {
                    let transferred_before = buf.amount_transferred();
                    let res = match buf {
                        CopyBufferState::Buffered(buffer) => {
                            buffer.poll_copy(cx, a.as_mut(), b.as_mut())
                        }
                        CopyBufferState::OwnedChunks(_) => {
                            Poll::Ready(Err(io::Error::other(
                                "owned chunks are only valid for the download direction",
                            )))
                        }
                    };
                    if buf.amount_transferred() != transferred_before {
                        reset_idle_timeout(a_to_b_delay, *a_to_b_timeout_duration);
                    }
                    match res {
                        Poll::Ready(Ok(count)) => {
                            if *shutdown_mode == ShutdownMode::FlushOnly {
                                *a_to_b_count += count;
                                *a_to_b = TransferState::Done;
                                b_to_a_delay.replace(Box::pin(tokio::time::sleep(
                                    *b_to_a_timeout_duration,
                                )));
                            } else {
                                *a_to_b = TransferState::ShuttingDown(count);
                            }
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::LeftClosed(err),
                            ));
                        }
                        Poll::Pending => {
                            if let Some(delay) = a_to_b_delay {
                                match delay.as_mut().poll(cx) {
                                    Poll::Ready(()) => {
                                        // After the opposite direction has fully
                                        // shut down, this timeout is an
                                        // inactivity guard for the remaining
                                        // half-open stream, not an absolute
                                        // lifetime cap. Progress above refreshes
                                        // the timer.
                                        *idle_timeout = true;
                                        *a_to_b = TransferState::ShuttingDown(
                                            buf.amount_transferred(),
                                        );
                                        continue;
                                    }
                                    Poll::Pending => (),
                                }
                            }
                        }
                    }
                }
                TransferState::ShuttingDown(count) => {
                    let res = b.as_mut().poll_shutdown(cx);
                    match res {
                        Poll::Ready(Ok(())) => {
                            *a_to_b_count += *count;
                            *a_to_b = TransferState::Done;
                            b_to_a_delay.replace(Box::pin(tokio::time::sleep(
                                *b_to_a_timeout_duration,
                            )));
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::LeftClosed(err),
                            ));
                        }
                        Poll::Pending => (),
                    }
                }
                TransferState::Done => (),
            }

            match b_to_a {
                TransferState::Running(buf) => {
                    let transferred_before = buf.amount_transferred();
                    let res = match buf {
                        CopyBufferState::Buffered(buffer) => {
                            buffer.poll_copy(cx, b.as_mut(), a.as_mut())
                        }
                        CopyBufferState::OwnedChunks(buffer) => {
                            match owned_chunk_reader {
                                Some(poll_read_chunks) => buffer.poll_copy(
                                    cx,
                                    &mut **b.as_mut().get_mut(),
                                    a.as_mut(),
                                    *poll_read_chunks,
                                ),
                                None => Poll::Ready(Err(io::Error::other(
                                    "owned-chunk relay has no chunk reader",
                                ))),
                            }
                        }
                    };
                    if buf.amount_transferred() != transferred_before {
                        reset_idle_timeout(b_to_a_delay, *b_to_a_timeout_duration);
                    }
                    match res {
                        Poll::Ready(Ok(count)) => {
                            if *shutdown_mode == ShutdownMode::FlushOnly {
                                *b_to_a_count += count;
                                *b_to_a = TransferState::Done;
                                a_to_b_delay.replace(Box::pin(tokio::time::sleep(
                                    *a_to_b_timeout_duration,
                                )));
                            } else {
                                *b_to_a = TransferState::ShuttingDown(count);
                            }
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::RightClosed(err),
                            ));
                        }
                        Poll::Pending => {
                            if let Some(delay) = b_to_a_delay {
                                match delay.as_mut().poll(cx) {
                                    Poll::Ready(()) => {
                                        *idle_timeout = true;
                                        *b_to_a = TransferState::ShuttingDown(
                                            buf.amount_transferred(),
                                        );
                                        continue;
                                    }
                                    Poll::Pending => (),
                                }
                            }
                        }
                    }
                }
                TransferState::ShuttingDown(count) => {
                    let res = a.as_mut().poll_shutdown(cx);
                    match res {
                        Poll::Ready(Ok(())) => {
                            *b_to_a_count += *count;
                            *b_to_a = TransferState::Done;
                            a_to_b_delay.replace(Box::pin(tokio::time::sleep(
                                *a_to_b_timeout_duration,
                            )));
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::RightClosed(err),
                            ));
                        }
                        Poll::Pending => (),
                    }
                }
                TransferState::Done => (),
            }

            match (&a_to_b, &b_to_a) {
                (TransferState::Done, TransferState::Done) => break,
                _ => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(CopyBidirectionalOutcome::Complete(
            BidirectionalCopyReport {
                uploaded: *a_to_b_count,
                downloaded: *b_to_a_count,
                idle_timeout: *idle_timeout,
            },
        )))
    }
}

/// Relay a tracked stream, using owned receive chunks when the stream supports it.
pub async fn copy_bidirectional_with_report(
    a: Box<dyn ClientStream>,
    b: &mut TrackedStream,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
) -> Result<BidirectionalCopyReport, CopyBidirectionalError> {
    #[cfg(feature = "hysteria")]
    if b.supports_owned_chunk_read() {
        return copy_bidirectional_with_report_owned_chunks(
            a,
            b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
            shutdown_mode,
        )
        .await;
    }

    copy_bidirectional_with_report_standard(
        a,
        b,
        size,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        shutdown_mode,
    )
    .await
}

/// Force the standard buffered relay for an explicit benchmark baseline.
#[cfg(feature = "transport-bench-api")]
pub(crate) async fn copy_bidirectional_with_report_copy(
    a: Box<dyn ClientStream>,
    b: &mut TrackedStream,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
) -> Result<BidirectionalCopyReport, CopyBidirectionalError> {
    copy_bidirectional_with_report_standard(
        a,
        b,
        size,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        shutdown_mode,
    )
    .await
}

async fn copy_bidirectional_with_report_standard(
    mut a: Box<dyn ClientStream>,
    b: &mut TrackedStream,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
) -> Result<BidirectionalCopyReport, CopyBidirectionalError> {
    // Linux splice is only available when both ends are raw TCP streams.
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    {
        if allows_zero_copy_for_shutdown_mode(shutdown_mode)
            && zero_copy_streams_mut(&mut a, b).is_some()
        {
            let (read_tracker, write_tracker) = b.trackers();
            if let Some((a_raw, b_raw)) = zero_copy_streams_mut(&mut a, b) {
                tracing::trace!("using zero copy for bidirectional copy");
                return zero_copy_bidirectional(
                    a_raw,
                    b_raw,
                    read_tracker,
                    write_tracker,
                    a_to_b_timeout_duration,
                    b_to_a_timeout_duration,
                )
                .await;
            }
        }

        #[cfg(feature = "reality")]
        let vision_splice_candidate =
            allows_zero_copy_for_shutdown_mode(shutdown_mode)
                && is_vision_splice_candidate(&mut a, b);
        #[cfg(feature = "reality")]
        tracing::debug!(
            vision_splice_candidate,
            "checked whether the outbound stream can use Vision splice"
        );

        #[cfg(feature = "reality")]
        if vision_splice_candidate {
            let mut uploaded_before_splice = 0;
            let mut downloaded_before_splice = 0;
            let mut idle_timeout_before_splice = false;

            loop {
                match copy_buf_bidirectional_with_probe(
                    &mut a,
                    b,
                    size,
                    a_to_b_timeout_duration,
                    b_to_a_timeout_duration,
                    shutdown_mode,
                    CopyBidirectionalHooks {
                        splice_probe: Some(vision_splice_probe),
                        owned_chunk_reader: None,
                    },
                )
                .await?
                {
                    CopyBidirectionalOutcome::Complete(mut report) => {
                        report.uploaded += uploaded_before_splice;
                        report.downloaded += downloaded_before_splice;
                        report.idle_timeout |= idle_timeout_before_splice;
                        return Ok(report);
                    }
                    CopyBidirectionalOutcome::SpliceReady {
                        uploaded,
                        downloaded,
                        idle_timeout,
                    } => {
                        uploaded_before_splice += uploaded;
                        downloaded_before_splice += downloaded;
                        idle_timeout_before_splice |= idle_timeout;

                        let (read_tracker, write_tracker) = b.trackers();
                        if let Some((a_raw, b_raw)) =
                            zero_copy_streams_mut(&mut a, b)
                        {
                            tracing::trace!(
                                "using zero copy for bidirectional copy after Vision raw switch"
                            );
                            let mut report = zero_copy_bidirectional(
                                a_raw,
                                b_raw,
                                read_tracker,
                                write_tracker,
                                a_to_b_timeout_duration,
                                b_to_a_timeout_duration,
                            )
                            .await?;
                            report.uploaded += uploaded_before_splice;
                            report.downloaded += downloaded_before_splice;
                            report.idle_timeout |= idle_timeout_before_splice;
                            return Ok(report);
                        }
                    }
                }
            }
        }

        copy_buf_bidirectional_with_report(
            &mut a,
            b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
            shutdown_mode,
        )
        .await
    }
    #[cfg(not(all(target_os = "linux", feature = "zero_copy")))]
    {
        copy_buf_bidirectional_with_report(
            &mut a,
            b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
            shutdown_mode,
        )
        .await
    }
}

/// Relay variant that uses owned receive chunks when the tracked outbound
/// stream advertises that capability.
#[cfg(feature = "hysteria")]
pub(crate) async fn copy_bidirectional_with_report_owned_chunks(
    mut a: Box<dyn ClientStream>,
    b: &mut TrackedStream,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
) -> Result<BidirectionalCopyReport, CopyBidirectionalError> {
    if !b.supports_owned_chunk_read() {
        return copy_bidirectional_with_report_standard(
            a,
            b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
            shutdown_mode,
        )
        .await;
    }

    match copy_buf_bidirectional_with_probe(
        &mut a,
        b,
        size,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        shutdown_mode,
        CopyBidirectionalHooks {
            splice_probe: None,
            owned_chunk_reader: Some(TrackedStream::poll_read_owned_chunks),
        },
    )
    .await?
    {
        CopyBidirectionalOutcome::Complete(report) => Ok(report),
        CopyBidirectionalOutcome::SpliceReady { .. } => {
            Err(CopyBidirectionalError::Other(io::Error::other(
                "owned-chunk relay unexpectedly requested splice",
            )))
        }
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
fn zero_copy_streams_mut<'a>(
    a: &'a mut Box<dyn ClientStream>,
    b: &'a mut TrackedStream,
) -> Option<(&'a mut tokio::net::TcpStream, &'a mut tokio::net::TcpStream)> {
    let a_raw = a.downcast_mut::<tokio::net::TcpStream>()?;
    let b_any =
        chimera_reality_core::ProxyStream::as_any_mut(b.inner_mut().as_mut());
    type DirectTcpStreamWrapper =
        crate::app::dispatcher::ChainedStreamWrapper<tokio::net::TcpStream>;
    let b_raw = if b_any.is::<DirectTcpStreamWrapper>() {
        let wrapper = b_any.downcast_mut::<DirectTcpStreamWrapper>()?;
        wrapper.inner_mut()
    } else {
        #[cfg(feature = "reality")]
        {
            type AnyStreamWrapper = crate::app::dispatcher::ChainedStreamWrapper<
                crate::proxy::AnyStream,
            >;
            let wrapper = b_any.downcast_mut::<AnyStreamWrapper>()?;
            crate::proxy::utils::vision_spliced_tcp_stream_mut(wrapper.inner_mut())?
        }
        #[cfg(not(feature = "reality"))]
        {
            return None;
        }
    };
    Some((a_raw, b_raw))
}

#[cfg(all(target_os = "linux", feature = "zero_copy", feature = "reality"))]
fn is_vision_splice_candidate(
    a: &mut Box<dyn ClientStream>,
    b: &mut TrackedStream,
) -> bool {
    if a.downcast_mut::<tokio::net::TcpStream>().is_none() {
        return false;
    }
    let Some(wrapper) = b
        .inner_mut()
        .downcast_mut::<crate::app::dispatcher::ChainedStreamWrapper<
            crate::proxy::AnyStream,
        >>()
    else {
        return false;
    };
    crate::proxy::utils::is_vision_splice_candidate(wrapper.inner_mut())
}

#[cfg(all(target_os = "linux", feature = "zero_copy", feature = "reality"))]
fn vision_splice_probe(
    a: &mut Box<dyn ClientStream>,
    b: &mut TrackedStream,
) -> bool {
    zero_copy_streams_mut(a, b).is_some()
}

#[cfg(test)]
pub(crate) async fn copy_buf_bidirectional_with_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
) -> Result<(u64, u64), CopyBidirectionalError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_buf_bidirectional_with_report(
        a,
        b,
        size,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        shutdown_mode,
    )
    .await
    .map(|report| (report.uploaded, report.downloaded))
}

async fn copy_buf_bidirectional_with_report<A, B>(
    a: &mut A,
    b: &mut B,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
) -> Result<BidirectionalCopyReport, CopyBidirectionalError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    match copy_buf_bidirectional_with_probe(
        a,
        b,
        size,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        shutdown_mode,
        CopyBidirectionalHooks {
            splice_probe: None,
            owned_chunk_reader: None,
        },
    )
    .await?
    {
        CopyBidirectionalOutcome::Complete(report) => Ok(report),
        CopyBidirectionalOutcome::SpliceReady {
            uploaded,
            downloaded,
            idle_timeout,
        } => Err(CopyBidirectionalError::Other(io::Error::other(format!(
            "copy completed with an unexpected splice handoff ({uploaded} uploaded, {downloaded} downloaded, idle_timeout={idle_timeout})"
        )))),
    }
}

async fn copy_buf_bidirectional_with_probe<A, B>(
    a: &mut A,
    b: &mut B,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    shutdown_mode: ShutdownMode,
    hooks: CopyBidirectionalHooks<A, B>,
) -> Result<CopyBidirectionalOutcome, CopyBidirectionalError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let CopyBidirectionalHooks {
        splice_probe,
        owned_chunk_reader,
    } = hooks;
    let b_to_a = if owned_chunk_reader.is_some() {
        TransferState::Running(CopyBufferState::OwnedChunks(Box::new(
            OwnedChunkCopyBuffer::new(),
        )))
    } else {
        TransferState::Running(CopyBufferState::Buffered(
            CopyBuffer::new_with_capacity(size)?,
        ))
    };

    CopyBidirectional {
        a,
        b,
        a_to_b: TransferState::Running(CopyBufferState::Buffered(
            CopyBuffer::new_with_capacity(size)?,
        )),
        b_to_a,
        a_to_b_count: 0,
        b_to_a_count: 0,
        a_to_b_delay: None,
        b_to_a_delay: None,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        shutdown_mode,
        idle_timeout: false,
        splice_probe,
        owned_chunk_reader,
    }
    .await
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use std::{
        collections::VecDeque,
        future::Future,
        io::{self, IoSlice},
        pin::Pin,
        sync::{Arc, atomic::AtomicUsize},
        task::{Context, Poll},
        time::Duration,
    };

    use bytes::Bytes;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::timeout,
    };

    use super::{
        CopyBidirectional, CopyBidirectionalHooks, CopyBidirectionalOutcome,
        CopyBuffer, CopyBufferState, OwnedChunkCopyBuffer, ShutdownMode,
        TransferState, copy_buf_bidirectional_with_probe,
        copy_buf_bidirectional_with_report, copy_buf_bidirectional_with_timeout,
    };

    #[cfg(feature = "hysteria")]
    use super::copy_bidirectional_with_report;

    struct ChunkFeed {
        batches: VecDeque<Vec<Bytes>>,
    }

    fn poll_feed_chunks(
        feed: &mut ChunkFeed,
        _cx: &mut Context<'_>,
        slots: &mut [Bytes],
    ) -> Poll<io::Result<Option<usize>>> {
        assert!(slots.iter().all(Bytes::is_empty));
        match feed.batches.pop_front() {
            Some(batch) => {
                let count = batch.len();
                slots[..count].clone_from_slice(&batch);
                Poll::Ready(Ok(Some(count)))
            }
            None => Poll::Ready(Ok(None)),
        }
    }

    struct PartialVectoredWriter {
        written: Vec<u8>,
        max_write: usize,
        fail: bool,
        vectored_calls: usize,
    }

    impl AsyncWrite for PartialVectoredWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.fail {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let count = input.len().min(this.max_write);
            this.written.extend_from_slice(&input[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            inputs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.vectored_calls += 1;
            if this.fail {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let mut remaining = this.max_write;
            let mut total = 0;
            for input in inputs {
                let count = input.len().min(remaining);
                this.written.extend_from_slice(&input[..count]);
                remaining -= count;
                total += count;
                if remaining == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(total))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn owned_chunk_copy_handles_partial_vectored_writes_and_releases_batches()
    {
        let mut feed = ChunkFeed {
            batches: VecDeque::from([
                vec![
                    Bytes::from_static(b"abc"),
                    Bytes::from_static(b"defgh"),
                    Bytes::from_static(b"ij"),
                ],
                vec![Bytes::from_static(b"klm")],
            ]),
        };
        let mut writer = PartialVectoredWriter {
            written: Vec::new(),
            max_write: 4,
            fail: false,
            vectored_calls: 0,
        };
        let mut buffer = OwnedChunkCopyBuffer::new();

        let amount = std::future::poll_fn(|cx| {
            buffer.poll_copy(cx, &mut feed, Pin::new(&mut writer), poll_feed_chunks)
        })
        .await
        .expect("owned chunks should copy successfully");

        assert_eq!(amount, 13);
        assert_eq!(writer.written, b"abcdefghijklm");
        assert!(writer.vectored_calls >= 4);
    }

    #[tokio::test]
    async fn owned_chunk_copy_propagates_zero_write_and_writer_errors() {
        for (max_write, fail, expected_kind) in [
            (0, false, io::ErrorKind::WriteZero),
            (8, true, io::ErrorKind::BrokenPipe),
        ] {
            let mut feed = ChunkFeed {
                batches: VecDeque::from([vec![Bytes::from_static(b"payload")]]),
            };
            let mut writer = PartialVectoredWriter {
                written: Vec::new(),
                max_write,
                fail,
                vectored_calls: 0,
            };
            let mut buffer = OwnedChunkCopyBuffer::new();
            let result = std::future::poll_fn(|cx| {
                buffer.poll_copy(
                    cx,
                    &mut feed,
                    Pin::new(&mut writer),
                    poll_feed_chunks,
                )
            })
            .await;

            assert_eq!(result.expect_err("write should fail").kind(), expected_kind);
        }
    }

    struct OwnedRelayPeer {
        feed: ChunkFeed,
        buffered: VecDeque<u8>,
        owned_reads: Arc<AtomicUsize>,
        uploaded: Vec<u8>,
        shutdown_called: bool,
        stall_chunks: bool,
    }

    impl AsyncRead for OwnedRelayPeer {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let count = buf.remaining().min(this.buffered.len());
            let bytes: Vec<_> = this.buffered.drain(..count).collect();
            buf.put_slice(&bytes);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for OwnedRelayPeer {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().uploaded.extend_from_slice(input);
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.get_mut().shutdown_called = true;
            Poll::Ready(Ok(()))
        }
    }

    fn poll_relay_peer_chunks(
        peer: &mut OwnedRelayPeer,
        cx: &mut Context<'_>,
        slots: &mut [Bytes],
    ) -> Poll<io::Result<Option<usize>>> {
        peer.owned_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if peer.stall_chunks {
            return Poll::Pending;
        }
        poll_feed_chunks(&mut peer.feed, cx, slots)
    }

    #[tokio::test]
    async fn owned_chunk_relay_preserves_half_close_and_transfer_counts() {
        let (mut relay_client, mut client) = tokio::io::duplex(1024);
        let client_task = tokio::spawn(async move {
            client.write_all(b"request").await?;
            client.shutdown().await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, io::Error>(response)
        });
        let mut peer = OwnedRelayPeer {
            feed: ChunkFeed {
                batches: VecDeque::from([vec![Bytes::from_static(b"response")]]),
            },
            buffered: VecDeque::new(),
            owned_reads: Arc::new(AtomicUsize::new(0)),
            uploaded: Vec::new(),
            shutdown_called: false,
            stall_chunks: false,
        };

        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            copy_buf_bidirectional_with_probe(
                &mut relay_client,
                &mut peer,
                64,
                Duration::from_secs(1),
                Duration::from_secs(1),
                ShutdownMode::HalfClose,
                CopyBidirectionalHooks {
                    splice_probe: None,
                    owned_chunk_reader: Some(poll_relay_peer_chunks),
                },
            ),
        )
        .await
        .expect("owned relay should finish")
        .expect("owned relay should not fail");

        match outcome {
            CopyBidirectionalOutcome::Complete(report) => {
                assert_eq!(report.uploaded, 7);
                assert_eq!(report.downloaded, 8);
                assert!(!report.idle_timeout);
            }
            CopyBidirectionalOutcome::SpliceReady { .. } => {
                panic!("owned relay must not request splice")
            }
        }
        assert_eq!(peer.uploaded, b"request");
        assert!(peer.shutdown_called);
        assert_eq!(
            client_task.await.expect("client task").expect("client io"),
            b"response"
        );
    }

    #[cfg(feature = "hysteria")]
    #[tokio::test]
    async fn bidirectional_report_selects_owned_chunks_for_owned_capable_streams() {
        use crate::app::dispatcher::{
            OwnedChunkChainedStreamWrapper, StatisticsManager, TrackedStream,
        };

        let manager = StatisticsManager::new();
        let (relay_client, mut client) = duplex(1024);
        let client_task = tokio::spawn(async move {
            client.write_all(b"request").await?;
            client.shutdown().await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, io::Error>(response)
        });
        let owned_reads = Arc::new(AtomicUsize::new(0));
        let peer = OwnedRelayPeer {
            feed: ChunkFeed {
                batches: VecDeque::from([vec![Bytes::from_static(b"response")]]),
            },
            buffered: VecDeque::from(b"response".to_vec()),
            owned_reads: owned_reads.clone(),
            uploaded: Vec::new(),
            shutdown_called: false,
            stall_chunks: false,
        };
        let inner: crate::app::dispatcher::BoxedChainedStream =
            Box::new(OwnedChunkChainedStreamWrapper::new_with_network_path_id(
                peer,
                None,
                poll_relay_peer_chunks,
            ));
        let mut tracked = TrackedStream::new(
            inner,
            manager.clone(),
            crate::session::Session::default(),
            None,
        )
        .await;
        let tracker = tracked.tracker_info();

        let report = copy_bidirectional_with_report(
            Box::new(relay_client),
            &mut tracked,
            64,
            Duration::from_secs(1),
            Duration::from_secs(1),
            ShutdownMode::HalfClose,
        )
        .await
        .expect("owned-chunk relay should complete for an owned-capable stream");

        assert_eq!(report.uploaded, 7);
        assert_eq!(report.downloaded, 8);
        assert!(!report.idle_timeout);
        assert_eq!(
            client_task.await.expect("client task").expect("client io"),
            b"response"
        );
        assert_eq!(
            tracker
                .download_total
                .load(std::sync::atomic::Ordering::Acquire),
            8
        );
        assert!(owned_reads.load(std::sync::atomic::Ordering::Relaxed) > 0);
        let summary = manager.summary().await;
        assert_eq!(summary.upload_total, 7);
        assert_eq!(summary.download_total, 8);
    }

    #[tokio::test]
    async fn owned_chunk_relay_honors_flush_only_shutdown_mode() {
        let (mut relay_client, mut client) = tokio::io::duplex(1024);
        let client_task = tokio::spawn(async move {
            client.write_all(b"request").await?;
            client.shutdown().await?;
            let mut response = [0; 8];
            client.read_exact(&mut response).await?;
            Ok::<_, io::Error>(response)
        });
        let mut peer = OwnedRelayPeer {
            feed: ChunkFeed {
                batches: VecDeque::from([vec![Bytes::from_static(b"response")]]),
            },
            buffered: VecDeque::new(),
            owned_reads: Arc::new(AtomicUsize::new(0)),
            uploaded: Vec::new(),
            shutdown_called: false,
            stall_chunks: false,
        };

        let outcome = copy_buf_bidirectional_with_probe(
            &mut relay_client,
            &mut peer,
            64,
            Duration::from_secs(1),
            Duration::from_secs(1),
            ShutdownMode::FlushOnly,
            CopyBidirectionalHooks {
                splice_probe: None,
                owned_chunk_reader: Some(poll_relay_peer_chunks),
            },
        )
        .await
        .expect("FlushOnly relay should finish");

        assert!(matches!(outcome, CopyBidirectionalOutcome::Complete(_)));
        assert_eq!(peer.uploaded, b"request");
        assert!(!peer.shutdown_called);
        assert_eq!(
            client_task.await.expect("client task").expect("client io"),
            *b"response"
        );
    }

    #[tokio::test]
    async fn owned_chunk_relay_closes_stalled_half_after_idle_timeout() {
        let (mut relay_client, mut client) = tokio::io::duplex(1024);
        let client_task = tokio::spawn(async move {
            client.write_all(b"request").await?;
            client.shutdown().await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, io::Error>(response)
        });
        let mut peer = OwnedRelayPeer {
            feed: ChunkFeed {
                batches: VecDeque::new(),
            },
            buffered: VecDeque::new(),
            owned_reads: Arc::new(AtomicUsize::new(0)),
            uploaded: Vec::new(),
            shutdown_called: false,
            stall_chunks: true,
        };

        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            copy_buf_bidirectional_with_probe(
                &mut relay_client,
                &mut peer,
                64,
                Duration::from_millis(20),
                Duration::from_millis(20),
                ShutdownMode::HalfClose,
                CopyBidirectionalHooks {
                    splice_probe: None,
                    owned_chunk_reader: Some(poll_relay_peer_chunks),
                },
            ),
        )
        .await
        .expect("idle timeout should close the stalled half")
        .expect("idle timeout is a successful relay result");

        match outcome {
            CopyBidirectionalOutcome::Complete(report) => {
                assert_eq!(report.uploaded, 7);
                assert_eq!(report.downloaded, 0);
                assert!(report.idle_timeout);
            }
            CopyBidirectionalOutcome::SpliceReady { .. } => {
                panic!("owned relay must not request splice")
            }
        }
        assert_eq!(peer.uploaded, b"request");
        assert!(peer.shutdown_called);
        assert!(
            client_task
                .await
                .expect("client task")
                .expect("client io")
                .is_empty()
        );
    }

    fn splice_ready_for_duplex(
        _a: &mut tokio::io::DuplexStream,
        _b: &mut tokio::io::DuplexStream,
    ) -> bool {
        true
    }

    #[tokio::test]
    async fn splice_handoff_waits_until_buffered_bytes_are_written() {
        let (mut a, _a_peer) = duplex(16);
        let (mut b, mut b_peer) = duplex(16);
        let mut upload = CopyBuffer::new_with_capacity(8).unwrap();
        upload.buf[..4].copy_from_slice(b"data");
        upload.cap = 4;
        let copy = CopyBidirectional {
            a: &mut a,
            b: &mut b,
            a_to_b: TransferState::Running(CopyBufferState::Buffered(upload)),
            b_to_a: TransferState::Running(CopyBufferState::Buffered(
                CopyBuffer::new_with_capacity(8).unwrap(),
            )),
            a_to_b_count: 0,
            b_to_a_count: 0,
            a_to_b_delay: None,
            b_to_a_delay: None,
            a_to_b_timeout_duration: Duration::from_secs(1),
            b_to_a_timeout_duration: Duration::from_secs(1),
            shutdown_mode: ShutdownMode::HalfClose,
            idle_timeout: false,
            splice_probe: Some(splice_ready_for_duplex),
            owned_chunk_reader: None,
        };
        let mut copy = Box::pin(copy);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(
            matches!(copy.as_mut().poll(&mut cx), Poll::Pending),
            "handoff must wait while the copy buffer still contains payload"
        );

        let mut forwarded = [0; 4];
        b_peer
            .read_exact(&mut forwarded)
            .await
            .expect("buffered payload reaches the outbound stream before splice");
        assert_eq!(&forwarded, b"data");

        assert!(matches!(
            copy.as_mut().poll(&mut cx),
            Poll::Ready(Ok(CopyBidirectionalOutcome::SpliceReady {
                uploaded: 4,
                downloaded: 0,
                idle_timeout: false,
            }))
        ));
    }

    #[tokio::test]
    async fn flush_only_mode_does_not_enter_splice_handoff() {
        let (mut a, _a_peer) = duplex(16);
        let (mut b, _b_peer) = duplex(16);
        let copy = CopyBidirectional {
            a: &mut a,
            b: &mut b,
            a_to_b: TransferState::Running(CopyBufferState::Buffered(
                CopyBuffer::new_with_capacity(8).unwrap(),
            )),
            b_to_a: TransferState::Running(CopyBufferState::Buffered(
                CopyBuffer::new_with_capacity(8).unwrap(),
            )),
            a_to_b_count: 0,
            b_to_a_count: 0,
            a_to_b_delay: None,
            b_to_a_delay: None,
            a_to_b_timeout_duration: Duration::from_secs(1),
            b_to_a_timeout_duration: Duration::from_secs(1),
            shutdown_mode: ShutdownMode::FlushOnly,
            idle_timeout: false,
            splice_probe: Some(splice_ready_for_duplex),
            owned_chunk_reader: None,
        };
        let mut copy = Box::pin(copy);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(
            matches!(copy.as_mut().poll(&mut cx), Poll::Pending),
            "FlushOnly mode must keep the buffered relay and skip splice"
        );
    }

    #[tokio::test]
    async fn reports_idle_guard_when_peer_leaves_a_half_closed_flow_open() {
        let (mut proxy_local, mut local) = duplex(1024);
        let (mut proxy_remote, mut remote) = duplex(1024);

        let relay = tokio::spawn(async move {
            copy_buf_bidirectional_with_report(
                &mut proxy_local,
                &mut proxy_remote,
                256,
                Duration::from_millis(40),
                Duration::from_millis(40),
                ShutdownMode::HalfClose,
            )
            .await
        });

        // The client half-closes normally. The remote keeps its write half
        // open without sending data, so only the relay's idle guard can finish
        // the remaining direction.
        local.shutdown().await.expect("client half-close");
        let mut request = Vec::new();
        remote
            .read_to_end(&mut request)
            .await
            .expect("remote observes forwarded EOF");

        let report = tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay idle guard deadline")
            .expect("relay task")
            .expect("relay result");
        assert!(report.idle_timeout);
        assert_eq!(report.uploaded, 0);
        assert_eq!(report.downloaded, 0);
    }

    #[tokio::test]
    async fn half_closed_stream_keeps_running_while_peer_makes_progress() {
        let (mut proxy_local, mut local) = duplex(1024);
        let (mut proxy_remote, mut remote) = duplex(1024);

        let relay = tokio::spawn(async move {
            copy_buf_bidirectional_with_report(
                &mut proxy_local,
                &mut proxy_remote,
                256,
                Duration::from_millis(100),
                Duration::from_millis(100),
                ShutdownMode::HalfClose,
            )
            .await
        });

        let local_task = tokio::spawn(async move {
            local.write_all(b"req").await?;
            local.shutdown().await?;

            let mut response = Vec::new();
            local.read_to_end(&mut response).await?;

            Ok::<Vec<u8>, std::io::Error>(response)
        });

        let remote_task = tokio::spawn(async move {
            let mut req = [0u8; 3];
            remote.read_exact(&mut req).await?;
            assert_eq!(&req, b"req");

            remote.write_all(b"chunk-1").await?;
            tokio::time::sleep(Duration::from_millis(80)).await;
            remote.write_all(b"chunk-2").await?;
            tokio::time::sleep(Duration::from_millis(80)).await;
            remote.write_all(b"chunk-3").await?;
            remote.shutdown().await?;

            Ok::<(), std::io::Error>(())
        });

        remote_task
            .await
            .expect("remote task join")
            .expect("remote io");

        let response = timeout(Duration::from_secs(2), local_task)
            .await
            .expect("local task timeout")
            .expect("local task join")
            .expect("local io");
        assert_eq!(response, b"chunk-1chunk-2chunk-3");

        let report = relay
            .await
            .expect("relay task join")
            .expect("relay should finish cleanly");
        assert_eq!(report.uploaded, 3);
        assert_eq!(report.downloaded, 21);
        assert!(!report.idle_timeout);
    }

    struct NoHalfClose<T> {
        inner: T,
        shutdown_called: bool,
    }

    impl<T> NoHalfClose<T> {
        fn new(inner: T) -> Self {
            Self {
                inner,
                shutdown_called: false,
            }
        }
    }

    impl<T: AsyncRead + Unpin> AsyncRead for NoHalfClose<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for NoHalfClose<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, std::io::Error>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            self.shutdown_called = true;
            Poll::Ready(Err(std::io::Error::other(
                "half-close should not be propagated",
            )))
        }
    }

    #[tokio::test]
    async fn flush_only_mode_skips_half_close_propagation() {
        let (client, mut observer) = duplex(1024);
        let (mut upstream, relay_peer) = duplex(1024);

        let relay = tokio::spawn(async move {
            let mut lhs = NoHalfClose::new(client);
            copy_buf_bidirectional_with_timeout(
                &mut lhs,
                &mut upstream,
                256,
                Duration::from_millis(100),
                Duration::from_millis(100),
                ShutdownMode::FlushOnly,
            )
            .await
            .map(|result| (result, lhs.shutdown_called))
        });

        let peer = tokio::spawn(async move {
            let mut relay_peer = relay_peer;
            relay_peer.write_all(b"req").await?;
            relay_peer.shutdown().await?;
            let mut response = Vec::new();
            relay_peer.read_to_end(&mut response).await?;
            Ok::<Vec<u8>, std::io::Error>(response)
        });

        let mut req = [0u8; 3];
        observer.read_exact(&mut req).await.expect("observer read");
        assert_eq!(&req, b"req");

        observer
            .write_all(b"resp")
            .await
            .expect("observer writes after flush-only transition");
        observer.shutdown().await.expect("observer shutdown");

        let ((up, down), shutdown_called) =
            relay.await.expect("relay join").expect("relay io");
        assert_eq!((up, down), (4, 3));
        let response = peer.await.expect("peer join").expect("peer io");
        assert_eq!(response, b"resp");
        assert!(
            !shutdown_called,
            "flush-only mode should not call poll_shutdown on peer"
        );
    }
}

#[allow(dead_code)]
pub trait ReadExactBase {
    /// inner stream to be polled
    type I: AsyncRead + Unpin;
    /// prepare the inner stream, read buffer and read position
    fn decompose(&mut self) -> (&mut Self::I, &mut BytesMut, &mut usize);
}

#[allow(dead_code)]
pub trait ReadExt: ReadExactBase {
    fn poll_read_exact(
        &mut self,
        cx: &mut std::task::Context,
        size: usize,
    ) -> Poll<std::io::Result<()>>;
}

impl<T: ReadExactBase> ReadExt for T {
    fn poll_read_exact(
        &mut self,
        cx: &mut std::task::Context,
        size: usize,
    ) -> Poll<std::io::Result<()>> {
        let (raw, read_buf, read_pos) = self.decompose();
        read_buf.reserve(size);
        // # safety: read_buf has reserved `size`
        unsafe { read_buf.set_len(size) }
        loop {
            if *read_pos < size {
                // # safety: read_pos<size==read_buf.len(), and
                // read_buf[0..read_pos] is initialized
                let dst = unsafe {
                    &mut *((&mut read_buf[*read_pos..size]) as *mut _
                        as *mut [MaybeUninit<u8>])
                };
                let mut buf = ReadBuf::uninit(dst);
                let ptr = buf.filled().as_ptr();
                ready!(Pin::new(&mut *raw).poll_read(cx, &mut buf))?;
                assert_eq!(ptr, buf.filled().as_ptr());
                if buf.filled().is_empty() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected eof",
                    )));
                }
                *read_pos += buf.filled().len();
            } else {
                assert!(*read_pos == size);
                *read_pos = 0;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

#[cfg(any(
    feature = "anytls",
    feature = "tuic",
    feature = "shadowquic",
    feature = "tailscale",
    feature = "plugin"
))]
mod guarded;
#[cfg(any(
    feature = "anytls",
    feature = "tuic",
    feature = "shadowquic",
    feature = "tailscale",
    feature = "plugin"
))]
pub use guarded::Guarded;

#[cfg(feature = "vmess")]
pub mod chunked;
