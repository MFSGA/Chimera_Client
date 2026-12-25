use tokio::io::AsyncWriteExt;

#[inline]
pub fn allocate_vec(len: usize) -> Vec<u8> {
    vec![0; len]
}

#[inline]
pub async fn write_all<T: AsyncWriteExt + Unpin>(
    stream: &mut T,
    buf: &[u8],
) -> std::io::Result<()> {
    stream.write_all(buf).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_buffers_are_initialized() {
        assert!(allocate_vec(0).is_empty());
        assert_eq!(allocate_vec(16), [0; 16]);
    }

    #[tokio::test]
    async fn short_writer_reports_write_zero_after_partial_progress() {
        let mut bytes = [0u8; 2];
        let err = write_all(&mut std::io::Cursor::new(&mut bytes[..]), b"abc")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
        assert_eq!(&bytes, b"ab");
    }

    #[tokio::test]
    async fn complete_and_empty_writes_succeed() {
        let mut bytes = [0u8; 2];
        let mut writer = std::io::Cursor::new(&mut bytes[..]);
        write_all(&mut writer, b"ab").await.unwrap();
        write_all(&mut writer, b"").await.unwrap();
        assert_eq!(&bytes, b"ab");
    }
}
