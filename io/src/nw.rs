//! Apple `Network.framework` (`nw_connection_t`) completion-first TCP/MPTCP
//! stream adapted to [`http_kit_io`](crate) traits.
//!
//! Available on macOS and iOS when the `mptcp` feature is enabled. Reads
//! transfer owned [`bytes::Bytes`] chunks straight out of
//! `nw_connection_receive` through [`ReadOwned`] (`Received::Owned`), and
//! writes feed owned buffers into `dispatch_data_create`.

use std::{borrow::Borrow, fs::File, io, net::SocketAddr, os::unix::fs::FileExt as _, ptr};

use compio_buf::{BufResult, IoBuf, IoBufMut, IoBufMutExt as _, IoVectoredBuf};
use zenpath::{
    MptcpPolicy,
    mptcp::apple::{NwConnectOptions, NwConnection},
};

use crate::{
    CopyingPoll, Dial, DialMptcp, IntoPoll, NoBuf, Read, ReadAhead, ReadOwned, Received, SendFile,
    SpliceRead, SpliceWrite, Split, TcpOptions, Write,
};

/// Upper bound per `nw_connection_receive` call in [`ReadOwned::read_owned`],
/// matching the 64 KiB buffer chunk used across this crate.
const RECV_CHUNK_LEN: usize = 64 * 1024;

/// Maximum bytes read per [`SendFile::send_file`] call (`Network.framework`
/// connections have no socket descriptor for `sendfile(2)`).
const SEND_FILE_CHUNK_LEN: usize = 64 * 1024;

/// Opens TCP/MPTCP connections through Apple's `Network.framework`
/// (`nw_connection_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NwDial {
    policy: MptcpPolicy,
    waits_for_connectivity: bool,
    no_delay: bool,
}

impl Default for NwDial {
    fn default() -> Self {
        Self::new(MptcpPolicy::Disabled)
    }
}

impl NwDial {
    /// Creates a dialer using `policy` for Multipath TCP, with `TCP_NODELAY`
    /// enabled by default for request/response traffic.
    #[must_use]
    pub const fn new(policy: MptcpPolicy) -> Self {
        Self {
            policy,
            waits_for_connectivity: false,
            no_delay: true,
        }
    }

    /// Configures whether `nw_connection_state_waiting` waits for a usable
    /// network path instead of failing immediately.
    #[must_use]
    pub const fn with_waits_for_connectivity(mut self, waits: bool) -> Self {
        self.waits_for_connectivity = waits;
        self
    }

    /// Configures `TCP_NODELAY` (`nw_tcp_options_set_no_delay`) before the
    /// connection starts.
    #[must_use]
    pub const fn with_no_delay(mut self, no_delay: bool) -> Self {
        self.no_delay = no_delay;
        self
    }

    /// The [`MptcpPolicy`] this dialer applies.
    #[must_use]
    pub const fn policy(&self) -> MptcpPolicy {
        self.policy
    }

    /// Connects directly to `(host, port)` through `Network.framework`.
    ///
    /// # Errors
    ///
    /// Fails if `Network.framework` cannot create or establish the connection.
    pub async fn connect_host(&self, host: &str, port: u16) -> io::Result<NwStream> {
        self.connect_host_with(host, port, self.policy).await
    }

    async fn connect_host_with(
        &self,
        host: &str,
        port: u16,
        policy: MptcpPolicy,
    ) -> io::Result<NwStream> {
        let options = NwConnectOptions {
            multipath: policy.service(),
            waits_for_connectivity: self.waits_for_connectivity,
            no_delay: self.no_delay,
        };
        let inner = NwConnection::connect(host, port, options)
            .await
            .map_err(zenpath_error_to_io)?;
        Ok(NwStream {
            inner,
            no_delay: self.no_delay,
        })
    }
}

impl Dial for NwDial {
    type Connection = NwStream;

    async fn connect(&self, addr: SocketAddr) -> io::Result<NwStream> {
        self.connect_mptcp(addr, self.policy).await
    }
}

impl DialMptcp for NwDial {
    async fn connect_mptcp(&self, addr: SocketAddr, policy: MptcpPolicy) -> io::Result<NwStream> {
        let host = addr.ip().to_string();
        self.connect_host_with(&host, addr.port(), policy).await
    }
}

/// A connected `Network.framework` (`nw_connection_t`) stream implementing
/// [`crate::StreamSocket`] and [`TcpOptions`].
#[derive(Debug)]
pub struct NwStream {
    inner: NwConnection,
    no_delay: bool,
}

impl NwStream {
    /// Wraps an already-connected [`NwConnection`].
    #[must_use]
    pub const fn from_connection(inner: NwConnection, no_delay: bool) -> Self {
        Self { inner, no_delay }
    }

    /// Unwraps the underlying [`NwConnection`].
    #[must_use]
    pub fn into_inner(self) -> NwConnection {
        self.inner
    }
}

/// Read half of a split [`NwStream`].
#[derive(Debug)]
pub struct NwReadHalf {
    inner: zenpath::mptcp::apple::NwReadHalf,
}

/// Write half of a split [`NwStream`].
#[derive(Debug, Clone)]
pub struct NwWriteHalf {
    inner: zenpath::mptcp::apple::NwWriteHalf,
}

impl TcpOptions for NwStream {
    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        if nodelay == self.no_delay {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Network.framework configures TCP_NODELAY before connect",
            ))
        }
    }

    fn nodelay(&self) -> io::Result<bool> {
        Ok(self.no_delay)
    }
}

impl Read for NwStream {
    async fn read<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let cap = buf.buf_capacity();
        if cap == 0 {
            return BufResult(Ok(0), buf);
        }
        let chunk = self.inner.recv_chunk(cap).await;
        fill_buf_from_chunk(chunk, buf)
    }
}

impl ReadOwned for NwStream {
    type Buf = NoBuf;

    async fn read_owned(&mut self) -> io::Result<Received<NoBuf>> {
        match self.inner.recv_chunk(RECV_CHUNK_LEN).await? {
            Some(bytes) => Ok(Received::Owned(bytes)),
            None => Ok(Received::End),
        }
    }
}

impl ReadAhead for NwStream {
    async fn stop_read_ahead(&mut self) -> Vec<u8> {
        Vec::new()
    }
}

impl Write for NwStream {
    async fn write<B: IoBuf>(&mut self, buf: B) -> BufResult<usize, B> {
        let res = self.inner.write_slice(buf.as_init()).await;
        BufResult(res, buf)
    }

    async fn write_vectored<B: IoVectoredBuf>(&mut self, buf: B) -> BufResult<usize, B> {
        let total = buf.total_len();
        if total == 0 {
            return BufResult(Ok(0), buf);
        }
        let res = {
            let mut slices = buf.iter_slice().filter(|slice| !slice.is_empty());
            let first = slices.next().expect("total > 0 implies a non-empty slice");
            if let Some(second) = slices.next() {
                let mut gathered = Vec::with_capacity(total);
                gathered.extend_from_slice(first);
                gathered.extend_from_slice(second);
                for slice in slices {
                    gathered.extend_from_slice(slice);
                }
                self.inner.write(gathered).await.0
            } else {
                self.inner.write_slice(first).await
            }
        };
        BufResult(res, buf)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}

impl SendFile for NwStream {
    async fn send_file<F: Borrow<File> + 'static>(
        &mut self,
        file: F,
        offset: u64,
        len: usize,
    ) -> BufResult<usize, F> {
        if len == 0 {
            return BufResult(Ok(0), file);
        }
        let mut chunk = vec![0u8; len.min(SEND_FILE_CHUNK_LEN)];
        let n = match file.borrow().read_at(&mut chunk, offset) {
            Ok(n) => n,
            Err(error) => return BufResult(Err(error), file),
        };
        if n == 0 {
            return BufResult(Ok(0), file);
        }
        chunk.truncate(n);
        let res = self.inner.write_all(chunk).await.0.map(|()| n);
        BufResult(res, file)
    }
}

impl SpliceRead for NwStream {}
impl SpliceWrite for NwStream {}

impl Split for NwStream {
    type ReadHalf = NwReadHalf;
    type WriteHalf = NwWriteHalf;

    fn split(self) -> (NwReadHalf, NwWriteHalf) {
        let (read, write) = self.inner.split();
        (NwReadHalf { inner: read }, NwWriteHalf { inner: write })
    }
}

impl IntoPoll for NwStream {
    type Poll = CopyingPoll<Self>;

    fn into_poll(self) -> CopyingPoll<Self> {
        CopyingPoll::new(self)
    }
}

impl Read for NwReadHalf {
    async fn read<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let cap = buf.buf_capacity();
        if cap == 0 {
            return BufResult(Ok(0), buf);
        }
        let chunk = self.inner.recv_chunk(cap).await;
        fill_buf_from_chunk(chunk, buf)
    }
}

impl ReadOwned for NwReadHalf {
    type Buf = NoBuf;

    async fn read_owned(&mut self) -> io::Result<Received<NoBuf>> {
        match self.inner.recv_chunk(RECV_CHUNK_LEN).await? {
            Some(bytes) => Ok(Received::Owned(bytes)),
            None => Ok(Received::End),
        }
    }
}

impl ReadAhead for NwReadHalf {
    async fn stop_read_ahead(&mut self) -> Vec<u8> {
        Vec::new()
    }
}

impl SpliceRead for NwReadHalf {}

impl Write for NwWriteHalf {
    async fn write<B: IoBuf>(&mut self, buf: B) -> BufResult<usize, B> {
        let res = self.inner.write_slice(buf.as_init()).await;
        BufResult(res, buf)
    }

    async fn write_vectored<B: IoVectoredBuf>(&mut self, buf: B) -> BufResult<usize, B> {
        let total = buf.total_len();
        if total == 0 {
            return BufResult(Ok(0), buf);
        }
        let res = {
            let mut slices = buf.iter_slice().filter(|slice| !slice.is_empty());
            let first = slices.next().expect("total > 0 implies a non-empty slice");
            if let Some(second) = slices.next() {
                let mut gathered = Vec::with_capacity(total);
                gathered.extend_from_slice(first);
                gathered.extend_from_slice(second);
                for slice in slices {
                    gathered.extend_from_slice(slice);
                }
                self.inner.write(gathered).await.0
            } else {
                self.inner.write_slice(first).await
            }
        };
        BufResult(res, buf)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}

impl SendFile for NwWriteHalf {
    async fn send_file<F: Borrow<File> + 'static>(
        &mut self,
        file: F,
        offset: u64,
        len: usize,
    ) -> BufResult<usize, F> {
        if len == 0 {
            return BufResult(Ok(0), file);
        }
        let mut chunk = vec![0u8; len.min(SEND_FILE_CHUNK_LEN)];
        let n = match file.borrow().read_at(&mut chunk, offset) {
            Ok(n) => n,
            Err(error) => return BufResult(Err(error), file),
        };
        if n == 0 {
            return BufResult(Ok(0), file);
        }
        chunk.truncate(n);
        let res = self.inner.write_all(chunk).await.0.map(|()| n);
        BufResult(res, file)
    }
}

impl SpliceWrite for NwWriteHalf {}

fn fill_buf_from_chunk<B: IoBufMut>(
    chunk: io::Result<Option<bytes::Bytes>>,
    mut buf: B,
) -> BufResult<usize, B> {
    match chunk {
        Ok(Some(bytes)) => {
            let cap = buf.buf_capacity();
            let n = bytes.len().min(cap);
            // SAFETY: `n <= cap` and `as_uninit()` covers `cap` writable bytes;
            // `copy_nonoverlapping` initializes the first `n` bytes before `set_len(n)`.
            unsafe {
                let dst = buf.as_uninit();
                ptr::copy_nonoverlapping(bytes.as_ptr(), dst.as_mut_ptr().cast::<u8>(), n);
                buf.set_len(n);
            }
            BufResult(Ok(n), buf)
        }
        Ok(None) => {
            // SAFETY: zero initialized bytes is always valid.
            unsafe { buf.set_len(0) };
            BufResult(Ok(0), buf)
        }
        Err(error) => BufResult(Err(error), buf),
    }
}

fn zenpath_error_to_io(error: zenpath::Error) -> io::Error {
    match error {
        zenpath::Error::Io(io_err) => io_err,
        zenpath::Error::Unsupported(reason) => io::Error::new(io::ErrorKind::Unsupported, reason),
        zenpath::Error::Platform(reason) => io::Error::other(reason),
        other => io::Error::other(other.to_string()),
    }
}
