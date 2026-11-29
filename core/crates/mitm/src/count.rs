//! Counting the bytes that pass between a client and the proxy, for the statistics: how
//! much the proxy carries says how much work it does, and how much of the device's
//! traffic the system puts down to it.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tollgate_common::stats::Stats;

/// A client stream whose bytes, read and written, are added to one counter of the
/// statistics. Reads and writes go straight to the stream.
pub(crate) struct Counted<C> {
    inner: C,
    stats: Arc<Stats>,
    counter: fn(&Stats) -> &AtomicU64,
}

impl<C> Counted<C> {
    /// `inner`, counted in the counter that `counter` picks from `stats`.
    pub(crate) fn new(
        inner: C,
        stats: Arc<Stats>,
        counter: fn(&Stats) -> &AtomicU64,
    ) -> Counted<C> {
        Counted {
            inner,
            stats,
            counter,
        }
    }

    fn add(&self, bytes: usize) {
        Stats::add((self.counter)(&self.stats), bytes);
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for Counted<C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.add(buf.filled().len().saturating_sub(before));
        }
        result
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Counted<C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.add(n);
        }
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = result {
            self.add(n);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn bytes_read_and_written_are_counted_once_each() {
        let stats = Arc::new(Stats::default());
        let (client, mut peer) = tokio::io::duplex(64);
        let mut counted = Counted::new(client, stats.clone(), |stats| &stats.bytes_intercepted);
        counted.write_all(b"hello").await.unwrap();
        peer.write_all(b"proxy!!").await.unwrap();
        let mut buffer = [0u8; 16];
        let n = counted.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], b"proxy!!");
        let slices = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cde")];
        let written = counted.write_vectored(&slices).await.unwrap();
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.bytes_intercepted, (5 + 7 + written) as u64);
        assert_eq!(snapshot.bytes_passthrough, 0);
    }
}
