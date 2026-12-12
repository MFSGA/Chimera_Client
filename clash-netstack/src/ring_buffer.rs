use std::sync::{Mutex, MutexGuard};

/// Maximum amount copied while holding the ring buffer lock.
///
/// This keeps lock hold time bounded even when a caller offers a large slice.
const MAX_COPY_SIZE: usize = 64 * 1024;

/// A bounded byte queue shared by the TCP stack task and its application task.
///
/// One slot is intentionally left unused so equal read and write positions
/// always mean empty, and the next write position reaching the read position
/// always means full.
pub struct RingBuffer {
    state: Mutex<RingBufferState>,
}

struct RingBufferState {
    buffer: Box<[u8]>,
    read_pos: usize,
    write_pos: usize,
}

impl RingBuffer {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity >= 2, "ring buffer capacity must be at least 2");

        Self {
            state: Mutex::new(RingBufferState {
                buffer: vec![0; capacity].into_boxed_slice(),
                read_pos: 0,
                write_pos: 0,
            }),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, RingBufferState> {
        // If a panic unwound through a copy, its corresponding index was not
        // advanced, so the queue remains structurally valid and can recover.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds as many bytes as fit, up to `MAX_COPY_SIZE` per call.
    pub fn enqueue_slice(&self, data: &[u8]) -> usize {
        let mut state = self.lock_state();
        let available = available_to_write(&state);
        let to_write = data.len().min(available).min(MAX_COPY_SIZE);
        if to_write == 0 {
            return 0;
        }

        let first_part = to_write.min(state.buffer.len() - state.write_pos);
        let second_part = to_write - first_part;
        let write_pos = state.write_pos;
        state.buffer[write_pos..write_pos + first_part]
            .copy_from_slice(&data[..first_part]);
        if second_part > 0 {
            state.buffer[..second_part].copy_from_slice(&data[first_part..to_write]);
        }

        state.write_pos = (write_pos + to_write) % state.buffer.len();
        to_write
    }

    /// Removes as many queued bytes as fit in `buf`, up to `MAX_COPY_SIZE`.
    pub fn dequeue_slice(&self, buf: &mut [u8]) -> usize {
        let mut state = self.lock_state();
        let available = available_to_read(&state);
        let to_read = buf.len().min(available).min(MAX_COPY_SIZE);
        if to_read == 0 {
            return 0;
        }

        let first_part = to_read.min(state.buffer.len() - state.read_pos);
        let second_part = to_read - first_part;
        let read_pos = state.read_pos;
        buf[..first_part]
            .copy_from_slice(&state.buffer[read_pos..read_pos + first_part]);
        if second_part > 0 {
            buf[first_part..to_read].copy_from_slice(&state.buffer[..second_part]);
        }

        state.read_pos = (read_pos + to_read) % state.buffer.len();
        to_read
    }

    pub fn is_empty(&self) -> bool {
        let state = self.lock_state();
        state.read_pos == state.write_pos
    }

    pub fn is_full(&self) -> bool {
        available_to_write(&self.lock_state()) == 0
    }
}

fn available_to_write(state: &RingBufferState) -> usize {
    if state.read_pos > state.write_pos {
        state.read_pos - state.write_pos - 1
    } else {
        state.buffer.len() - (state.write_pos - state.read_pos) - 1
    }
}

fn available_to_read(state: &RingBufferState) -> usize {
    if state.write_pos >= state.read_pos {
        state.write_pos - state.read_pos
    } else {
        state.buffer.len() - state.read_pos + state.write_pos
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, thread};

    #[test]
    fn preserves_fifo_order_across_wraparound_and_full_queue() {
        let buffer = RingBuffer::new(5);
        assert!(buffer.is_empty());
        assert!(!buffer.is_full());

        assert_eq!(buffer.enqueue_slice(b"abcd"), 4);
        assert!(buffer.is_full());
        assert_eq!(buffer.enqueue_slice(b"x"), 0);

        let mut first = [0; 3];
        assert_eq!(buffer.dequeue_slice(&mut first), 3);
        assert_eq!(&first, b"abc");

        assert_eq!(buffer.enqueue_slice(b"efg"), 3);
        assert!(buffer.is_full());

        let mut wrapped = [0; 4];
        assert_eq!(buffer.dequeue_slice(&mut wrapped), 4);
        assert_eq!(&wrapped, b"defg");
        assert!(buffer.is_empty());
    }

    #[test]
    fn caps_each_copy_and_allows_the_caller_to_continue() {
        let data = vec![0x5a; MAX_COPY_SIZE + 11];
        let buffer = RingBuffer::new(MAX_COPY_SIZE * 2 + 1);

        assert_eq!(buffer.enqueue_slice(&data), MAX_COPY_SIZE);
        assert_eq!(buffer.enqueue_slice(&data[MAX_COPY_SIZE..]), 11);

        let mut result = vec![0; data.len()];
        assert_eq!(buffer.dequeue_slice(&mut result), MAX_COPY_SIZE);
        assert_eq!(buffer.dequeue_slice(&mut result[MAX_COPY_SIZE..]), 11);
        assert_eq!(result, data);
    }

    #[test]
    #[should_panic(expected = "ring buffer capacity must be at least 2")]
    fn rejects_capacity_without_an_empty_slot() {
        let _ = RingBuffer::new(1);
    }

    #[test]
    fn concurrent_producer_and_consumer_preserve_byte_order() {
        const TRANSFER_BYTES: usize = 1024 * 1024;
        let expected: Vec<u8> =
            (0..TRANSFER_BYTES).map(|i| (i % 251) as u8).collect();
        let buffer = Arc::new(RingBuffer::new(257));
        let producer_buffer = Arc::clone(&buffer);
        let producer_data = expected.clone();
        let producer = thread::spawn(move || {
            let mut written = 0;
            while written < producer_data.len() {
                written += producer_buffer.enqueue_slice(&producer_data[written..]);
                if producer_buffer.is_full() {
                    thread::yield_now();
                }
            }
        });

        let mut actual = Vec::with_capacity(TRANSFER_BYTES);
        let mut chunk = [0; 193];
        while actual.len() < TRANSFER_BYTES {
            let read = buffer.dequeue_slice(&mut chunk);
            if read == 0 {
                thread::yield_now();
            } else {
                actual.extend_from_slice(&chunk[..read]);
            }
        }

        producer.join().unwrap();
        assert_eq!(actual, expected);
    }
}
