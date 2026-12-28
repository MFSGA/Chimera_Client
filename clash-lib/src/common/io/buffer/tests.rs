// Adapted from clash-rs 624b4265 (Apache-2.0) and meow-rs 058db74f
// (MIT, copyright 2026 Max Lv, full notice in ../buffer.rs).
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::*;

/// The initial DIRECT tier, an explicit middle size and the bulk tier.
const SIZES: [usize; 3] = [SMALL_BUFFER_SIZE, 32 * 1024, DEFAULT_BUFFER_SIZE];

#[tokio::test]
async fn idle_burst_returns_buffers_without_losing_pending_bytes() -> io::Result<()>
{
    for size in SIZES {
        idle_burst(size).await?;
    }
    Ok(())
}

async fn idle_burst(size: usize) -> io::Result<()> {
    let mut streams = Vec::new();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for _ in 0..272 {
        let (mut reader, peer) = duplex(64);
        let mut xfer = CopyBuffer::new_with_capacity(size)?;
        assert!(
            CopyBuffer::poll_fill(&mut xfer, &mut cx, Pin::new(&mut reader))
                .is_pending()
        );
        assert!(xfer.buf.is_empty());
        streams.push((reader, peer, xfer));
    }
    for (i, (reader, peer, xfer)) in streams.iter_mut().enumerate() {
        peer.write_all(&i.to_be_bytes()).await?;
        let n = std::future::poll_fn(|cx| {
            CopyBuffer::poll_fill(xfer, cx, Pin::new(reader))
        })
        .await?;
        assert_eq!(n, size_of::<usize>());
    }
    for (i, (reader, peer, xfer)) in streams.iter_mut().enumerate() {
        let n = std::future::poll_fn(|cx| {
            CopyBuffer::poll_drain(xfer, cx, Pin::new(reader), 64)
        })
        .await?;
        let mut bytes = [0; size_of::<usize>()];
        peer.read_exact(&mut bytes).await?;
        assert_eq!(n, bytes.len());
        assert_eq!(bytes, i.to_be_bytes());
        assert!(CopyBuffer::poll_fill(xfer, &mut cx, Pin::new(reader)).is_pending());
        assert!(xfer.buf.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn blocked_partial_write_keeps_bytes_beyond_poll_budget() -> io::Result<()> {
    for size in SIZES {
        blocked_partial_write(size).await?;
    }
    Ok(())
}

async fn blocked_partial_write(size: usize) -> io::Result<()> {
    let (mut input, mut peer) = duplex(64);
    let (mut output, mut sink) = duplex(3);
    let mut buf = CopyBuffer::new_with_capacity(size)?;
    peer.write_all(b"abcdefghi").await?;
    std::future::poll_fn(|cx| {
        CopyBuffer::poll_fill(&mut buf, cx, Pin::new(&mut input))
    })
    .await?;
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut bytes = [0; 9];
    for chunk in bytes.chunks_mut(3) {
        std::future::poll_fn(|cx| {
            CopyBuffer::poll_drain(&mut buf, cx, Pin::new(&mut output), 3)
        })
        .await?;
        if buf.pos < buf.cap {
            assert!(
                CopyBuffer::poll_drain(&mut buf, &mut cx, Pin::new(&mut output), 1)
                    .is_pending()
            );
            assert_eq!(buf.buf.len(), 6);
        }
        sink.read_exact(chunk).await?;
    }
    assert_eq!(&bytes, b"abcdefghi");
    peer.write_all(b"next").await?;
    std::future::poll_fn(|cx| {
        CopyBuffer::poll_fill(&mut buf, cx, Pin::new(&mut input))
    })
    .await?;
    assert_eq!(buf.buf.len(), size);
    assert_eq!(&buf.buf[..buf.cap], b"next");
    Ok(())
}

/// Records the buffer it was offered and whether it held non-zero bytes,
/// scribbles over everything it can reach, then stays pending.
#[derive(Default)]
struct Scribbler {
    saw_data: bool,
    len: usize,
}

impl AsyncRead for Scribbler {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buf.initialize_unfilled();
        self.saw_data |= unfilled.iter().any(|&b| b != 0);
        self.len = unfilled.len();
        unfilled.fill(0xAA);
        Poll::Pending
    }
}

struct Stalled;

impl AsyncWrite for Stalled {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Polls once with a `Scribbler` and returns it.
fn fill_pending(xfer: &mut CopyBuffer) -> Scribbler {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut r = Scribbler::default();
    assert!(CopyBuffer::poll_fill(xfer, &mut cx, Pin::new(&mut r),).is_pending());
    r
}

/// Address and length of the spare, and whether it is all zero.
fn spare() -> Option<(usize, usize, bool)> {
    SPARE.with(|s| {
        let buf = s.take();
        let state = buf
            .as_ref()
            .map(|b| (b.as_ptr() as usize, b.len(), b.iter().all(|&x| x == 0)));
        s.set(buf);
        state
    })
}

#[test]
fn idle_reads_reuse_one_spare_and_rezero_it() -> io::Result<()> {
    for size in SIZES {
        SPARE.set(Some(CopyBuffer::allocate(size)?));
        let before = spare();
        let mut xfer = CopyBuffer::new_with_capacity(size)?;
        for _ in 0..3 {
            // each read sees zeros, although the last one scribbled
            let r = fill_pending(&mut xfer);
            assert!(!r.saw_data);
            assert_eq!(r.len, size);
            assert!(xfer.buf.is_empty());
        }
        assert_eq!(spare(), before);
        assert!(matches!(before, Some((_, len, true)) if len == size));
    }
    Ok(())
}

#[test]
fn exposed_buffer_is_zeroed_and_never_replaces_the_spare() -> io::Result<()> {
    for size in SIZES {
        SPARE.set(None);
        let mut xfer = CopyBuffer::new_with_capacity(size)?;
        xfer.buf = CopyBuffer::acquire(size)?;
        xfer.buf.fill(7);
        assert!(fill_pending(&mut xfer).saw_data);
        assert!(xfer.buf.is_empty());
        let kept = spare();
        assert!(matches!(kept, Some((_, len, true)) if len == size));

        let mut other = CopyBuffer::new_with_capacity(size)?;
        other.buf = CopyBuffer::allocate(size)?;
        assert!(!fill_pending(&mut other).saw_data);
        assert!(other.buf.is_empty());
        assert_eq!(spare(), kept);

        // another stream gets the spare without the first stream's bytes
        assert!(!fill_pending(&mut CopyBuffer::new_with_capacity(size)?).saw_data);
        assert_eq!(spare(), kept);
    }
    Ok(())
}

#[test]
fn mixed_sizes_share_one_spare_and_never_get_a_wrong_size() -> io::Result<()> {
    SPARE.set(None);
    let custom = 48 * 1024;
    for size in [
        SMALL_BUFFER_SIZE,
        DEFAULT_BUFFER_SIZE,
        custom,
        32 * 1024,
        DEFAULT_BUFFER_SIZE,
        SMALL_BUFFER_SIZE,
    ] {
        let before = spare();
        let mut xfer = CopyBuffer::new_with_capacity(size)?;
        let r = fill_pending(&mut xfer);
        assert!(!r.saw_data);
        assert_eq!(r.len, size);
        if size == custom {
            assert_eq!(xfer.buf.len(), custom);
            assert_eq!(spare(), before);
        } else {
            assert!(xfer.buf.is_empty());
            assert!(matches!(spare(), Some((_, len, true)) if len == size));
        }
    }

    // a held buffer of another size is freed, not swapped into the slot
    let kept = spare();
    let mut big = CopyBuffer::new_with_capacity(DEFAULT_BUFFER_SIZE)?;
    big.buf = CopyBuffer::allocate(DEFAULT_BUFFER_SIZE)?;
    big.buf.fill(7);
    assert_eq!(fill_pending(&mut big).len, DEFAULT_BUFFER_SIZE);
    assert!(big.buf.is_empty());
    assert_eq!(spare(), kept);
    Ok(())
}

#[test]
fn custom_sizes_keep_their_own_eager_buffer() -> io::Result<()> {
    SPARE.set(None);
    for size in [4 * 1024, 8 * 1024, 48 * 1024, 64 * 1024 + 1, 128 * 1024] {
        let mut xfer = CopyBuffer::new_with_capacity(size)?;
        assert!(!xfer.pooled);
        assert_eq!(xfer.buf.len(), size);
        for _ in 0..2 {
            assert_eq!(fill_pending(&mut xfer).len, size);
            assert_eq!(xfer.buf.len(), size);
        }
    }
    assert_eq!(spare(), None);
    assert!(CopyBuffer::new_with_capacity(0).is_err());
    assert!(CopyBuffer::new_with_capacity(usize::MAX).is_err());
    Ok(())
}

#[tokio::test]
async fn repeated_bursts_fill_in_one_read_and_survive_pending() -> io::Result<()> {
    for size in SIZES {
        // Manual duplex polls spend the cooperative budget, so a 64 KiB
        // run would see a spurious `Pending` with the pipe still empty.
        // The timeout turns any remaining stall into a failure.
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::unconstrained(repeated_bursts(size)),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("repeated_bursts({size}) timed out"),
            )
        })??;
    }
    Ok(())
}

async fn repeated_bursts(size: usize) -> io::Result<()> {
    let (mut input, mut peer) = duplex(2 * size);
    // a 4 KiB pipe stalls a full burst in 4 KiB steps, down to exactly
    // compact_max(size)
    let (mut output, mut sink) = duplex(4 * 1024);
    let mut xfer = CopyBuffer::new_with_capacity(size)?;
    let max = compact_max(size);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for (round, len) in [1200, size, 1200, size].into_iter().enumerate() {
        assert!(
            CopyBuffer::poll_fill(&mut xfer, &mut cx, Pin::new(&mut input))
                .is_pending()
        );
        assert!(xfer.buf.is_empty());

        let burst: Vec<u8> = (0..len).map(|i| (i + round) as u8).collect();
        peer.write_all(&burst).await?;
        let n = std::future::poll_fn(|cx| {
            CopyBuffer::poll_fill(&mut xfer, cx, Pin::new(&mut input))
        })
        .await?;
        assert_eq!(n, len);

        let mut got = Vec::new();
        let mut chunk = [0; 4 * 1024];
        while CopyBuffer::buffered(&xfer) > 0 {
            match CopyBuffer::poll_drain(
                &mut xfer,
                &mut cx,
                Pin::new(&mut output),
                usize::MAX,
            ) {
                Poll::Ready(r) => {
                    r?;
                }
                Poll::Pending => {
                    let left = xfer.cap - xfer.pos;
                    let held = if left > max { size } else { max };
                    assert_eq!(xfer.buf.len(), held);
                    let n = sink.read(&mut chunk).await?;
                    got.extend_from_slice(&chunk[..n]);
                }
            }
        }
        let mut rest = vec![0; len - got.len()];
        sink.read_exact(&mut rest).await?;
        got.extend_from_slice(&rest);
        assert_eq!(got, burst);
    }
    Ok(())
}

#[test]
fn stalled_tail_compacts_only_when_much_smaller() -> io::Result<()> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for size in SIZES {
        let max = compact_max(size);
        assert!(size - max >= 4 * 1024);
        for (left, compacted) in [
            (size / 2, true),
            (max, true),
            (max + 1, false),
            (size - 1024, false),
        ] {
            stalled_tail(&mut cx, size, left, compacted)?;
        }
    }
    Ok(())
}

fn stalled_tail(
    cx: &mut Context<'_>,
    size: usize,
    left: usize,
    compacted: bool,
) -> io::Result<()> {
    let mut xfer = CopyBuffer::new_with_capacity(size)?;
    xfer.buf = CopyBuffer::allocate(size)?;
    for (i, b) in xfer.buf.iter_mut().enumerate() {
        *b = i as u8;
    }
    xfer.pos = size - left;
    xfer.cap = size;
    // a budget of one byte must not drop the rest of the tail
    assert!(
        CopyBuffer::poll_drain(&mut xfer, cx, Pin::new(&mut Stalled), 1,)
            .is_pending()
    );
    let len = if compacted { left } else { size };
    assert_eq!(xfer.buf.len(), len);
    let expected: Vec<u8> = (size - left..size).map(|i| i as u8).collect();
    assert_eq!(&xfer.buf[xfer.pos..xfer.cap], &expected[..]);
    Ok(())
}

#[tokio::test]
async fn idle_copy_releases_storage_and_keeps_stream_open() {
    let (mut peer, mut input) = duplex(128);
    let (mut output, mut sink) = duplex(128);
    let mut buffer = CopyBuffer::new_with_capacity(64 * 1024).unwrap();
    for payload in [b"first".as_slice(), b"second"] {
        peer.write_all(payload).await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            buffer
                .poll_copy(&mut cx, Pin::new(&mut input), Pin::new(&mut output))
                .is_pending()
        );
        assert!(buffer.is_drained_and_open());
        assert!(buffer.buf.is_empty(), "idle relay kept its entire buffer");
        let mut got = vec![0; payload.len()];
        sink.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }
    assert_eq!(buffer.amount_transferred(), 11);
}

// Data integrity across the in-flight buffer swap (#386): stream several
// multiples of the upgrade threshold through standard small caller
// buffers in both directions and verify every byte arrives, in order.
#[tokio::test]
async fn bulk_stream_survives_buffer_upgrade() {
    const TOTAL: usize = (RELAY_BULK_UPGRADE_BYTES as usize) * 4;

    let (mut client, mut a) = duplex(16 * 1024);
    let (mut b, mut upstream) = duplex(16 * 1024);

    let relay = tokio::spawn(async move {
        crate::common::io::copy_buf_bidirectional_with_report(
            &mut a,
            &mut b,
            RelayBufferSize::Adaptive,
            Duration::from_secs(2),
            Duration::from_secs(2),
            crate::common::io::ShutdownMode::HalfClose,
        )
        .await
    });

    let pattern: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();

    // client → upstream
    let tx = {
        let pattern = pattern.clone();
        tokio::spawn(async move {
            client.write_all(&pattern).await.unwrap();
            client.shutdown().await.unwrap();
            client
        })
    };
    let mut received = vec![0u8; TOTAL];
    upstream.read_exact(&mut received).await.unwrap();
    assert_eq!(
        received, pattern,
        "client→upstream bytes must survive the upgrade"
    );

    // upstream → client, past the threshold in the other direction too.
    // Write and read concurrently: the duplex pipes are far smaller than
    // TOTAL, so a sequential write-then-read would deadlock and trip the
    // half-close linger instead of exercising the upgrade.
    let tx_back = {
        let pattern = pattern.clone();
        tokio::spawn(async move {
            upstream.write_all(&pattern).await.unwrap();
            upstream.shutdown().await.unwrap();
        })
    };
    let mut client = tx.await.unwrap();
    let mut back = vec![0u8; TOTAL];
    client.read_exact(&mut back).await.unwrap();
    assert_eq!(
        back, pattern,
        "upstream→client bytes must survive the upgrade"
    );
    tx_back.await.unwrap();

    let report = relay.await.unwrap().unwrap();
    assert_eq!(report.uploaded, TOTAL as u64);
    assert_eq!(report.downloaded, TOTAL as u64);
}

#[test]
fn only_adaptive_directions_promote_after_draining() -> io::Result<()> {
    for (profile, final_size) in [
        (RelayBufferSize::Adaptive, DEFAULT_BUFFER_SIZE),
        (RelayBufferSize::Fixed(SMALL_BUFFER_SIZE), SMALL_BUFFER_SIZE),
    ] {
        let mut xfer = profile.allocate()?;
        assert!(xfer.buf.is_empty());
        xfer.amt = RELAY_BULK_UPGRADE_BYTES - 1;
        assert_eq!(fill_pending(&mut xfer).len, SMALL_BUFFER_SIZE);
        xfer.amt += 1;
        assert_eq!(fill_pending(&mut xfer).len, final_size);
        assert!(xfer.buf.is_empty());
    }
    Ok(())
}
