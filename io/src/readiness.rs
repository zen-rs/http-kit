//! Owned-buffer sockets over a readiness reactor, shared by the `tokio` and
//! `async-io` implementations.
//!
//! The reactor only says when a socket is ready; the operation itself is a
//! non-blocking syscall straight into or out of the caller's buffer, so no
//! data is copied on the way. Receives write into the buffer's uninitialized
//! capacity without zeroing it first.

use std::{
    borrow::Borrow,
    fmt,
    fs::File,
    future::Future,
    io::{self, IoSlice},
    net::{IpAddr, Shutdown, SocketAddr},
    num::NonZeroU16,
};

use compio_buf::{BufResult, IoBuf, IoBufMut, IoVectoredBuf};
use socket2::{SockAddr, SockRef};

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::splice::{FilledPipe, Pipe, Spliced};
use crate::{
    datagram::{DatagramSocket, RecvMeta, send_batched},
    stream::sealed::SharedStream,
};

pub(crate) mod sealed {
    use std::{future::Future, io};

    use socket2::SockRef;

    /// A socket registered with a readiness reactor.
    pub trait Ready: 'static {
        /// The socket, for syscalls.
        fn sock(&self) -> SockRef<'_>;

        /// Runs `op` once the socket is readable, again after each
        /// [`io::ErrorKind::WouldBlock`].
        fn read_io<R>(
            &self,
            op: impl FnMut(SockRef<'_>) -> io::Result<R>,
        ) -> impl Future<Output = io::Result<R>>;

        /// Runs `op` once the socket is writable, again after each
        /// [`io::ErrorKind::WouldBlock`].
        fn write_io<R>(
            &self,
            op: impl FnMut(SockRef<'_>) -> io::Result<R>,
        ) -> impl Future<Output = io::Result<R>>;
    }

    /// A stream socket of one address family, which reports that family's
    /// address type.
    pub trait Family: Ready {
        /// The family's address.
        type Addr;

        /// The local address.
        fn local_addr(&self) -> io::Result<Self::Addr>;

        /// The peer's address.
        fn peer_addr(&self) -> io::Result<Self::Addr>;
    }
}

use sealed::{Family, Ready};

/// A connected stream socket on a readiness reactor.
pub struct Stream<T>(T);

impl<T> Stream<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self(inner)
    }

    /// The reactor's socket.
    #[must_use]
    pub fn get_ref(&self) -> &T {
        &self.0
    }

    /// Unwraps the reactor's socket.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: Family> Stream<T> {
    /// The local address.
    ///
    /// # Errors
    ///
    /// Fails if the operating system cannot report it.
    pub fn local_addr(&self) -> io::Result<T::Addr> {
        self.0.local_addr()
    }

    /// The peer's address.
    ///
    /// # Errors
    ///
    /// Fails if the socket is not connected.
    pub fn peer_addr(&self) -> io::Result<T::Addr> {
        self.0.peer_addr()
    }
}

/// Implements [`Family`] for an IP stream socket, and its TCP options.
macro_rules! impl_tcp_family {
    ($ty:ty) => {
        impl $crate::stream::TcpOptions for $crate::readiness::Stream<$ty> {
            fn set_nodelay(&self, nodelay: bool) -> ::std::io::Result<()> {
                $crate::readiness::sealed::Ready::sock(self.get_ref()).set_tcp_nodelay(nodelay)
            }

            fn nodelay(&self) -> ::std::io::Result<bool> {
                $crate::readiness::sealed::Ready::sock(self.get_ref()).tcp_nodelay()
            }
        }

        impl $crate::readiness::sealed::Family for $ty {
            type Addr = ::std::net::SocketAddr;

            fn local_addr(&self) -> ::std::io::Result<Self::Addr> {
                $crate::readiness::socket_addr(
                    $crate::readiness::sealed::Ready::sock(self).local_addr()?,
                )
            }

            fn peer_addr(&self) -> ::std::io::Result<Self::Addr> {
                $crate::readiness::socket_addr(
                    $crate::readiness::sealed::Ready::sock(self).peer_addr()?,
                )
            }
        }
    };
}

/// Implements [`Family`] for a Unix-domain stream socket.
#[cfg(unix)]
macro_rules! impl_unix_family {
    ($ty:ty) => {
        impl $crate::readiness::sealed::Family for $ty {
            type Addr = ::std::os::unix::net::SocketAddr;

            fn local_addr(&self) -> ::std::io::Result<Self::Addr> {
                $crate::sys::unix::local_addr(self)
            }

            fn peer_addr(&self) -> ::std::io::Result<Self::Addr> {
                $crate::sys::unix::peer_addr(self)
            }
        }
    };
}

pub(crate) use impl_tcp_family;
#[cfg(unix)]
pub(crate) use impl_unix_family;

impl<T: fmt::Debug> fmt::Debug for Stream<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Stream").field(&self.0).finish()
    }
}

#[cfg(unix)]
impl<T: std::os::fd::AsFd> std::os::fd::AsFd for Stream<T> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

pub(crate) fn socket_addr(addr: SockAddr) -> io::Result<SocketAddr> {
    addr.as_socket().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "socket address is not an IP address",
        )
    })
}

impl<T: Ready> SharedStream for Stream<T> {
    type Buf = crate::NoBuf;

    async fn read<B: IoBufMut>(&self, mut buf: B) -> BufResult<usize, B> {
        // SAFETY: `recv` only writes initialized bytes and `set_len` records the
        // new initialized prefix below.
        let res = self
            .0
            .read_io(|sock| sock.recv(unsafe { buf.as_uninit() }))
            .await;
        if let Ok(n) = res {
            // SAFETY: `recv` initialized the first `n` bytes of the buffer.
            unsafe { buf.set_len(n) };
        }
        BufResult(res, buf)
    }

    /// A readiness reactor receives into the caller's buffer once the socket
    /// is readable; it has none of its own to lend.
    async fn read_owned(&self) -> io::Result<crate::Received<crate::NoBuf>> {
        Ok(crate::Received::ReadInstead)
    }

    /// Nothing is received before the reader asks.
    async fn stop_read_ahead(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn write<B: IoBuf>(&self, buf: B) -> BufResult<usize, B> {
        let res = self.0.write_io(|sock| send(sock, buf.as_init())).await;
        BufResult(res, buf)
    }

    async fn write_vectored<B: IoVectoredBuf>(&self, buf: B) -> BufResult<usize, B> {
        let res = {
            let slices: Vec<IoSlice<'_>> = buf.iter_slice().map(IoSlice::new).collect();
            self.0.write_io(|sock| sock.send_vectored(&slices)).await
        };
        BufResult(res, buf)
    }

    async fn shutdown(&self) -> io::Result<()> {
        self.0.sock().shutdown(Shutdown::Write)
    }

    #[cfg(unix)]
    async fn write_control<B: IoBuf, C: IoBuf>(
        &self,
        buf: B,
        control: C,
    ) -> BufResult<usize, (B, C)> {
        let res = self
            .0
            .write_io(|sock| {
                let bufs = [IoSlice::new(buf.as_init())];
                let msg = socket2::MsgHdr::new()
                    .with_buffers(&bufs)
                    .with_control(control.as_init());
                sock.sendmsg(&msg, SEND_FLAGS)
            })
            .await;
        BufResult(res, (buf, control))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn splice_to_pipe(&self, pipe: Pipe, max: usize) -> Result<Spliced, (io::Error, Pipe)> {
        use std::os::fd::AsFd;

        if max == 0 {
            return Err((
                io::Error::new(io::ErrorKind::InvalidInput, "splice of zero bytes"),
                pipe,
            ));
        }
        let len = max.min(pipe.capacity());
        // The reactor keeps the socket non-blocking, so a splice from an
        // empty socket reports `WouldBlock` and waits for readability.
        match self
            .0
            .read_io(|sock| crate::sys::pipe::splice(sock.as_fd(), pipe.write_fd(), len))
            .await
        {
            Ok(0) => Ok(Spliced::End(pipe)),
            Ok(n) => Ok(Spliced::Filled(FilledPipe::new(pipe, n))),
            Err(e) => Err((e, pipe)),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn splice_from_pipe(&self, filled: FilledPipe) -> io::Result<Pipe> {
        use std::os::fd::AsFd;

        let mut left = filled.len();
        while left > 0 {
            let moved = self
                .0
                .write_io(|sock| {
                    crate::sys::pipe::splice(filled.pipe().read_fd(), sock.as_fd(), left)
                })
                .await?;
            if moved == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "stream accepted no bytes",
                ));
            }
            left -= moved;
        }
        Ok(filled.into_pipe())
    }

    async fn send_file<F: Borrow<File> + 'static>(
        &self,
        file: F,
        offset: u64,
        len: usize,
    ) -> BufResult<usize, F> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            if len == 0 {
                return BufResult(Ok(0), file);
            }
            let res = self
                .0
                .write_io(|sock| {
                    let f: &File = file.borrow();
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        use std::os::fd::AsFd;
                        crate::sys::linux::sendfile(sock.as_fd(), f.as_fd(), offset, len)
                    }
                    #[cfg(target_vendor = "apple")]
                    {
                        use std::os::fd::AsRawFd;
                        crate::sys::apple::sendfile(sock.as_raw_fd(), f.as_raw_fd(), offset, len)
                    }
                })
                .await;
            BufResult(res, file)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            crate::stream::copy::copy_file_region(self, file, offset, len).await
        }
    }
}

crate::stream::impl_stream!([T: Ready] Stream<T>);

/// The flags of every stream send: no `SIGPIPE` where the platform takes a
/// flag for that.
#[cfg(any(target_os = "linux", target_os = "android"))]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const SEND_FLAGS: libc::c_int = 0;

/// `send(2)` with [`SEND_FLAGS`].
fn send(sock: SockRef<'_>, buf: &[u8]) -> io::Result<usize> {
    #[cfg(unix)]
    {
        sock.send_with_flags(buf, SEND_FLAGS)
    }
    #[cfg(not(unix))]
    {
        sock.send(buf)
    }
}

/// A listening stream socket on a readiness reactor.
pub struct Listener<T>(T);

impl<T> Listener<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self(inner)
    }

    /// The reactor's socket.
    #[must_use]
    pub fn get_ref(&self) -> &T {
        &self.0
    }
}

impl<T: fmt::Debug> fmt::Debug for Listener<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Listener").field(&self.0).finish()
    }
}

#[cfg(unix)]
impl<T: std::os::fd::AsFd> std::os::fd::AsFd for Listener<T> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// A datagram socket on a readiness reactor.
pub struct Datagram<T> {
    inner: T,
    max_segments: usize,
    /// Winsock has no `recvmsg` to call; this is its `WSARecvMsg`.
    #[cfg(windows)]
    recv_msg: crate::sys::winsock::RecvMsg,
}

impl<T: Ready> Datagram<T> {
    /// Wraps a registered socket, enabling segmentation offload and receive
    /// coalescing where the kernel has them.
    pub(crate) fn new(inner: T) -> io::Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            use std::os::fd::AsFd;

            let sock = inner.sock();
            let local = socket_addr(sock.local_addr()?)?;
            crate::sys::control::enable_pktinfo(sock.as_fd(), local)?;
        }
        #[cfg(windows)]
        let recv_msg = {
            use std::os::windows::io::AsSocket;

            let sock = inner.sock();
            let local = socket_addr(sock.local_addr()?)?;
            crate::sys::control::enable_pktinfo(sock.as_socket(), local)?;
            crate::sys::winsock::RecvMsg::load(sock.as_socket())?
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let max_segments = {
            use std::os::fd::AsFd;

            let sock = inner.sock();
            crate::sys::linux::enable_gro(sock.as_fd())?;
            crate::sys::linux::max_gso_segments(sock.as_fd())?
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let max_segments = 1;
        Ok(Self {
            inner,
            max_segments,
            #[cfg(windows)]
            recv_msg,
        })
    }
}

impl<T> Datagram<T> {
    /// The reactor's socket.
    #[must_use]
    pub fn get_ref(&self) -> &T {
        &self.inner
    }
}

impl<T: fmt::Debug> fmt::Debug for Datagram<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Datagram")
            .field("inner", &self.inner)
            .field("max_segments", &self.max_segments)
            .finish()
    }
}

#[cfg(unix)]
impl<T: std::os::fd::AsFd> std::os::fd::AsFd for Datagram<T> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

impl<T: Ready> Datagram<T> {
    async fn send_one<B: IoBuf>(
        &self,
        buf: B,
        segment: Option<NonZeroU16>,
        target: SockAddr,
        source: Option<IpAddr>,
    ) -> BufResult<usize, B> {
        let res = self
            .inner
            .write_io(|sock| match (segment, source) {
                (None, None) => sock.send_to(buf.as_init(), &target),
                #[cfg(any(
                    target_os = "linux",
                    target_os = "android",
                    target_vendor = "apple",
                    windows
                ))]
                (segment, source) => {
                    let control = crate::sys::control::ControlBuf::send(segment, source);
                    let bufs = [IoSlice::new(buf.as_init())];
                    let msg = socket2::MsgHdr::new()
                        .with_addr(&target)
                        .with_buffers(&bufs)
                        .with_control(control.as_init());
                    sock.sendmsg(&msg, 0)
                }
                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "android",
                    target_vendor = "apple",
                    windows
                )))]
                (None, Some(_)) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "choosing a datagram's source address is not supported on this platform",
                )),
                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "android",
                    target_vendor = "apple",
                    windows
                )))]
                (Some(_), _) => unreachable!("segmented sends need segmentation offload"),
            })
            .await;
        BufResult(res, buf)
    }
}

impl<T: Ready> DatagramSocket for Datagram<T> {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        socket_addr(self.inner.sock().local_addr()?)
    }

    fn max_send_segments(&self) -> usize {
        self.max_segments
    }

    fn send_from<B: IoBuf>(
        &self,
        buf: B,
        target: SocketAddr,
        source: Option<IpAddr>,
    ) -> impl Future<Output = BufResult<usize, B>> {
        self.send_one(buf, None, SockAddr::from(target), source)
    }

    fn send_segments_from<B: IoBuf>(
        &self,
        buf: B,
        segment_size: NonZeroU16,
        target: SocketAddr,
        source: Option<IpAddr>,
    ) -> impl Future<Output = BufResult<usize, B>> {
        let target = SockAddr::from(target);
        send_batched(buf, segment_size, self.max_segments, move |slice, gso| {
            self.send_one(slice, gso, target.clone(), source)
        })
    }

    async fn recv_from<B: IoBufMut>(&self, mut buf: B) -> BufResult<RecvMeta, B> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        let res = {
            use socket2::{MaybeUninitSlice, SockAddrStorage};

            let mut control = crate::sys::control::ControlBuf::new();
            self.inner
                .read_io(|sock| {
                    // SAFETY: a zeroed storage of its full size is a valid
                    // (unspecified) address for the kernel to overwrite.
                    let mut from = unsafe {
                        SockAddr::new(
                            SockAddrStorage::zeroed(),
                            size_of::<SockAddrStorage>() as libc::socklen_t,
                        )
                    };
                    // SAFETY: `recvmsg` only writes initialized bytes into the
                    // payload and control buffers.
                    let mut bufs = [MaybeUninitSlice::new(unsafe { buf.as_uninit() })];
                    let mut msg = socket2::MsgHdrMut::new()
                        .with_addr(&mut from)
                        .with_buffers(&mut bufs)
                        // SAFETY: `control` starts zero-initialized and the kernel
                        // only writes initialized ancillary bytes.
                        .with_control(unsafe { control.as_uninit() });
                    let n = sock.recvmsg(&mut msg, 0)?;
                    let (truncated, control_len) = (msg.flags().is_truncated(), msg.control_len());
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if truncated {
                        return Err(crate::datagram::truncated_coalesced());
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    let _ = truncated;
                    let received = control.parse(control_len);
                    let segment = received.segment.unwrap_or(n);
                    Ok(RecvMeta::new(n, segment, socket_addr(from)?)
                        .with_destination(received.destination))
                })
                .await
        };
        #[cfg(windows)]
        let res = {
            use std::os::windows::io::AsSocket;

            let mut control = crate::sys::control::ControlBuf::new();
            self.inner
                .read_io(|sock| {
                    // SAFETY: `WSARecvMsg` only writes initialized bytes into
                    // the payload and control buffers.
                    let (n, control_len, from) = self.recv_msg.recv(
                        sock.as_socket(),
                        unsafe { buf.as_uninit() },
                        unsafe { control.as_uninit() },
                    )?;
                    let received = control.parse(control_len);
                    let segment = received.segment.unwrap_or(n);
                    Ok(RecvMeta::new(n, segment, socket_addr(from)?)
                        .with_destination(received.destination))
                })
                .await
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            windows
        )))]
        let res = self
            .inner
            .read_io(|sock| {
                // SAFETY: `recv_from` only writes initialized bytes.
                let (n, from) = sock.recv_from(unsafe { buf.as_uninit() })?;
                Ok(RecvMeta::single(n, socket_addr(from)?))
            })
            .await;
        if let Ok(meta) = &res {
            // SAFETY: the receive initialized the first `len` bytes.
            unsafe { buf.set_len(meta.len()) };
        }
        BufResult(res, buf)
    }
}
