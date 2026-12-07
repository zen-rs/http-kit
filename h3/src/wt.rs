//! WebTransport sessions, streams, and datagrams multiplexed over HTTP/3.
//!
//! Both [`Server`](crate::Server) and [`Client`](crate::Client) expose the same
//! [`WebTransportSession`], [`WtSendStream`], and [`WtRecvStream`] handles.
//! Handles are `Send` (and [`WebTransportSession`] is `Clone + Send + Sync`)
//! and communicate with the single-threaded connection driver through its
//! mailbox, keeping QUIC flow control and backpressure intact.

use std::{
    collections::{HashMap, VecDeque},
    fmt, io,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
};

use async_channel::{Receiver, Sender};
use bytes::{Buf as _, Bytes, BytesMut};
use futures_lite::{
    Stream as _,
    io::{AsyncRead, AsyncWrite},
};
use http::StatusCode;
use http_kit::{
    utils::ByteStr,
    wt::{
        Capsule, CloseInfo, WEBTRANSPORT_BUFFERED_STREAM_REJECTED, WEBTRANSPORT_SESSION_GONE,
        WireError, app_error_to_h3, decode_capsule, decode_datagram, encode_bi_stream_header,
        encode_capsule, encode_datagram, encode_uni_stream_header, h3_error_to_app,
        quarter_stream_id, varint_len,
    },
};
use quiche::Shutdown;

use crate::{Error, body::Command, conn::ConnKey, h3_proto::H3Connection};

/// Maximum early streams buffered per session ID before the Extended `CONNECT`
/// response activates the session (`draft-ietf-webtrans-http3` §4.1).
const MAX_EARLY_STREAMS: usize = 16;

/// Bounded incoming datagram queue per session. Datagrams are unreliable;
/// newer datagrams are dropped if the receiver falls behind.
const DATAGRAM_QUEUE_CAPACITY: usize = 64;

/// Bounded incoming stream queue per session (`accept_bi` / `accept_uni`).
const STREAM_ACCEPT_QUEUE_CAPACITY: usize = 128;

/// Maximum incoming capsule buffer size on a CONNECT stream before closing the
/// session with a protocol error (1024-byte max reason + framing overhead).
const MAX_CAPSULE_BUF: usize = 16 * 1024;

/// Error returned by WebTransport session and stream operations.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum WtError {
    /// The WebTransport session closed.
    #[error("WebTransport session closed (code {}: {})", .0.code, .0.reason)]
    Closed(CloseInfo),
    /// The peer reset the stream with a WebTransport application error code.
    #[error("WebTransport stream reset by peer with code {0}")]
    StreamReset(u32),
    /// The peer sent `STOP_SENDING` with a WebTransport application error code.
    #[error("WebTransport stream stopped by peer with code {0}")]
    StreamStopped(u32),
    /// The peer did not advertise WebTransport support in HTTP/3 SETTINGS.
    #[error("peer does not support WebTransport")]
    Unsupported,
    /// The server rejected the WebTransport Extended `CONNECT` request.
    #[error("WebTransport handshake rejected with HTTP {0}")]
    Rejected(StatusCode),
    /// The datagram exceeded the peer/path maximum datagram payload size.
    #[error("WebTransport datagram of {len} bytes exceeds maximum {max} bytes")]
    DatagramTooLarge {
        /// Attempted payload length in bytes.
        len: usize,
        /// Current maximum payload length in bytes.
        max: usize,
    },
    /// A WebTransport framing or capsule violation occurred.
    #[error("WebTransport protocol error: {0}")]
    Protocol(String),
    /// The underlying HTTP/3 or QUIC connection failed.
    #[error("WebTransport connection failed: {0}")]
    Connection(#[from] Error),
}

impl From<WireError> for WtError {
    fn from(error: WireError) -> Self {
        Self::Protocol(error.to_string())
    }
}

/// Commands routed from WebTransport handles to the connection driver.
pub(crate) enum WtCommand {
    OpenBi {
        session_id: u64,
        reply: Sender<Result<(WtSendStream, WtRecvStream), WtError>>,
    },
    OpenUni {
        session_id: u64,
        reply: Sender<Result<WtSendStream, WtError>>,
    },
    SendDatagram {
        session_id: u64,
        payload: Bytes,
        reply: Sender<Result<(), WtError>>,
    },
    CloseSession {
        session_id: u64,
        info: CloseInfo,
    },
    SendData {
        stream_id: u64,
        data: Bytes,
    },
    SendFin {
        stream_id: u64,
    },
    ResetStream {
        stream_id: u64,
        code: u32,
    },
    RecvDemand {
        stream_id: u64,
        max_len: usize,
    },
    StopStream {
        stream_id: u64,
        code: u32,
    },
}

/// Request extension attached by [`Server`](crate::Server) to an incoming
/// HTTP/3 Extended `CONNECT` request whose `:protocol` is `"webtransport"`.
///
/// Call [`accept`](Self::accept), insert the returned [`WebTransportAccepted`]
/// into a `2xx` response's extensions, and await [`WebTransportPending::ready`]
/// once the response is returned to the server.
#[derive(Clone)]
pub struct WebTransportRequest {
    session_id: u64,
}

impl fmt::Debug for WebTransportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportRequest")
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl WebTransportRequest {
    pub(crate) const fn new(session_id: u64) -> Self {
        Self { session_id }
    }

    /// The HTTP/3 request stream ID that identifies this WebTransport session.
    #[must_use]
    pub const fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Accepts the WebTransport session.
    ///
    /// Insert the returned [`WebTransportAccepted`] into the `2xx` response's
    /// extensions; the server activates the session when sending the response
    /// head and resolves [`WebTransportPending::ready`] with the live
    /// [`WebTransportSession`].
    #[must_use]
    pub fn accept(self) -> (WebTransportAccepted, WebTransportPending) {
        let (tx, rx) = async_channel::bounded(1);
        (
            WebTransportAccepted {
                session_id: self.session_id,
                deliver: tx,
            },
            WebTransportPending { receiver: rx },
        )
    }
}

/// Response extension signaling [`Server`](crate::Server) to keep the Extended
/// `CONNECT` stream open and activate a WebTransport session.
#[derive(Clone)]
pub struct WebTransportAccepted {
    pub(crate) session_id: u64,
    pub(crate) deliver: Sender<Result<WebTransportSession, WtError>>,
}

impl fmt::Debug for WebTransportAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportAccepted")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// Resolves to a server-side [`WebTransportSession`] once the accepting `2xx`
/// response is written by [`Server`](crate::Server).
pub struct WebTransportPending {
    receiver: Receiver<Result<WebTransportSession, WtError>>,
}

impl fmt::Debug for WebTransportPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportPending")
            .finish_non_exhaustive()
    }
}

impl WebTransportPending {
    /// Waits for the server to activate the WebTransport session.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::Closed`] or [`WtError::Connection`] if the response
    /// was dropped, not `2xx`, or the QUIC connection ended first.
    pub async fn ready(self) -> Result<WebTransportSession, WtError> {
        self.receiver
            .recv()
            .await
            .unwrap_or_else(|_| Err(WtError::Connection(Error::ConnectionClosed)))
    }
}

/// Shared lifecycle state of a [`WebTransportSession`].
struct SessionClosed {
    info: Arc<OnceLock<CloseInfo>>,
    done: Receiver<()>,
}

struct SessionClosedSignal {
    info: Arc<OnceLock<CloseInfo>>,
    done: Sender<()>,
}

impl SessionClosedSignal {
    fn new() -> (Self, Arc<SessionClosed>) {
        let info = Arc::new(OnceLock::new());
        let (done, rx) = async_channel::bounded(1);
        (
            Self {
                info: Arc::clone(&info),
                done,
            },
            Arc::new(SessionClosed { info, done: rx }),
        )
    }

    fn finish(&self, close: CloseInfo) {
        if self.info.set(close).is_ok() {
            self.done.close();
        }
    }
}

impl Drop for SessionClosedSignal {
    fn drop(&mut self) {
        self.finish(CloseInfo::clean());
    }
}

struct SessionInner {
    conn: ConnKey,
    session_id: u64,
    mailbox: Sender<Command>,
    bi_rx: Receiver<(WtSendStream, WtRecvStream)>,
    uni_rx: Receiver<WtRecvStream>,
    dgram_rx: Receiver<Bytes>,
    max_dgram: Arc<AtomicUsize>,
    closed: Arc<SessionClosed>,
}

/// A live WebTransport session over an HTTP/3 connection.
///
/// Cheap to clone and safe to share across tasks or threads.
#[derive(Clone)]
pub struct WebTransportSession {
    inner: Arc<SessionInner>,
}

impl fmt::Debug for WebTransportSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportSession")
            .field("session_id", &self.inner.session_id)
            .finish_non_exhaustive()
    }
}

impl WebTransportSession {
    /// The HTTP/3 request stream ID identifying this session.
    #[must_use]
    pub fn session_id(&self) -> u64 {
        self.inner.session_id
    }

    /// Opens a new bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session or underlying QUIC connection closed.
    pub async fn open_bi(&self) -> Result<(WtSendStream, WtRecvStream), WtError> {
        let (reply, rx) = async_channel::bounded(1);
        self.send_cmd(WtCommand::OpenBi {
            session_id: self.inner.session_id,
            reply,
        })?;
        rx.recv().await.map_err(|_| self.closed_error())?
    }

    /// Accepts the next peer-initiated bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::Closed`] once the session ends.
    pub async fn accept_bi(&self) -> Result<(WtSendStream, WtRecvStream), WtError> {
        self.inner
            .bi_rx
            .recv()
            .await
            .map_err(|_| self.closed_error())
    }

    /// Opens a new unidirectional WebTransport send stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session or underlying QUIC connection closed.
    pub async fn open_uni(&self) -> Result<WtSendStream, WtError> {
        let (reply, rx) = async_channel::bounded(1);
        self.send_cmd(WtCommand::OpenUni {
            session_id: self.inner.session_id,
            reply,
        })?;
        rx.recv().await.map_err(|_| self.closed_error())?
    }

    /// Accepts the next peer-initiated unidirectional WebTransport receive stream.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::Closed`] once the session ends.
    pub async fn accept_uni(&self) -> Result<WtRecvStream, WtError> {
        self.inner
            .uni_rx
            .recv()
            .await
            .map_err(|_| self.closed_error())
    }

    /// Sends an unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::DatagramTooLarge`] if `payload` exceeds the current
    /// datagram budget, or [`WtError::Closed`] if the session ended.
    pub async fn send_datagram(&self, payload: Bytes) -> Result<(), WtError> {
        let (reply, rx) = async_channel::bounded(1);
        self.send_cmd(WtCommand::SendDatagram {
            session_id: self.inner.session_id,
            payload,
            reply,
        })?;
        rx.recv().await.map_err(|_| self.closed_error())?
    }

    /// Receives the next unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::Closed`] once the session ends.
    pub async fn recv_datagram(&self) -> Result<Bytes, WtError> {
        self.inner
            .dgram_rx
            .recv()
            .await
            .map_err(|_| self.closed_error())
    }

    /// Current maximum application payload size for a single datagram, or
    /// `None` if datagrams are unavailable.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        let max = self.inner.max_dgram.load(Ordering::Relaxed);
        (max > 0).then_some(max)
    }

    /// Gracefully closes the session with `code` and `reason`
    /// (`CLOSE_WEBTRANSPORT_SESSION`).
    pub fn close(&self, code: u32, reason: impl Into<ByteStr>) {
        let _ = self.send_cmd(WtCommand::CloseSession {
            session_id: self.inner.session_id,
            info: CloseInfo::new(code, reason),
        });
    }

    /// Resolves with the session's [`CloseInfo`] once the session closes.
    pub async fn closed(&self) -> CloseInfo {
        let _ = self.inner.closed.done.recv().await;
        self.inner.closed.info.get().cloned().unwrap_or_default()
    }

    fn send_cmd(&self, cmd: WtCommand) -> Result<(), WtError> {
        self.inner
            .mailbox
            .try_send(Command::Wt(self.inner.conn, cmd))
            .map_err(|_| self.closed_error())
    }

    fn closed_error(&self) -> WtError {
        WtError::Closed(self.inner.closed.info.get().cloned().unwrap_or_default())
    }
}

/// Sending half of a WebTransport stream.
pub struct WtSendStream {
    conn: ConnKey,
    stream_id: u64,
    mailbox: Sender<Command>,
    credit: Pin<Box<Receiver<Result<(), WtError>>>>,
    has_credit: bool,
    finished: bool,
}

impl fmt::Debug for WtSendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WtSendStream")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

impl WtSendStream {
    fn new(
        conn: ConnKey,
        stream_id: u64,
        mailbox: Sender<Command>,
        credit: Receiver<Result<(), WtError>>,
    ) -> Self {
        Self {
            conn,
            stream_id,
            mailbox,
            credit: Box::pin(credit),
            has_credit: true,
            finished: false,
        }
    }

    /// Underlying QUIC stream ID.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.stream_id
    }

    /// Writes `chunk` to the stream, awaiting QUIC flow-control credit as needed.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::StreamStopped`] or [`WtError::Closed`] if the peer
    /// stopped the stream or the session ended.
    pub async fn write_chunk(&mut self, chunk: Bytes) -> Result<(), WtError> {
        if self.finished {
            return Err(WtError::Closed(CloseInfo::clean()));
        }
        if !self.has_credit {
            let outcome = self
                .credit
                .recv()
                .await
                .unwrap_or_else(|_| Err(WtError::Closed(CloseInfo::clean())));
            outcome?;
            self.has_credit = true;
        }
        if chunk.is_empty() {
            return Ok(());
        }
        self.mailbox
            .try_send(Command::Wt(
                self.conn,
                WtCommand::SendData {
                    stream_id: self.stream_id,
                    data: chunk,
                },
            ))
            .map_err(|_| WtError::Closed(CloseInfo::clean()))?;
        self.has_credit = false;
        Ok(())
    }

    /// Cleanly finishes the send half (`FIN`) after waiting for queued bytes to
    /// be accepted by QUIC.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer stopped the stream or the connection closed.
    pub async fn finish(&mut self) -> Result<(), WtError> {
        if self.finished {
            return Ok(());
        }
        if !self.has_credit {
            let outcome = self
                .credit
                .recv()
                .await
                .unwrap_or_else(|_| Err(WtError::Closed(CloseInfo::clean())));
            outcome?;
            self.has_credit = true;
        }
        self.finished = true;
        self.mailbox
            .try_send(Command::Wt(
                self.conn,
                WtCommand::SendFin {
                    stream_id: self.stream_id,
                },
            ))
            .map_err(|_| WtError::Closed(CloseInfo::clean()))
    }

    /// Abruptly resets the send half with a WebTransport application error code.
    pub fn reset(&mut self, code: u32) {
        if !self.finished {
            self.finished = true;
            let _ = self.mailbox.try_send(Command::Wt(
                self.conn,
                WtCommand::ResetStream {
                    stream_id: self.stream_id,
                    code,
                },
            ));
        }
    }
}

impl Drop for WtSendStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.mailbox.try_send(Command::Wt(
                self.conn,
                WtCommand::SendFin {
                    stream_id: self.stream_id,
                },
            ));
        }
    }
}

impl AsyncWrite for WtSendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.finished {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebTransport send stream is finished",
            )));
        }
        if !this.has_credit {
            match ready!(this.credit.as_mut().poll_next(cx)) {
                Some(Ok(())) => this.has_credit = true,
                Some(Err(error)) => {
                    this.finished = true;
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                None => {
                    this.finished = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WebTransport stream closed",
                    )));
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len();
        if this
            .mailbox
            .try_send(Command::Wt(
                this.conn,
                WtCommand::SendData {
                    stream_id: this.stream_id,
                    data: Bytes::copy_from_slice(buf),
                },
            ))
            .is_err()
        {
            this.finished = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebTransport connection closed",
            )));
        }
        this.has_credit = false;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.has_credit || this.finished {
            return Poll::Ready(Ok(()));
        }
        match ready!(this.credit.as_mut().poll_next(cx)) {
            Some(Ok(())) => {
                this.has_credit = true;
                Poll::Ready(Ok(()))
            }
            Some(Err(error)) => {
                this.finished = true;
                Poll::Ready(Err(io::Error::other(error)))
            }
            None => {
                this.finished = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WebTransport stream closed",
                )))
            }
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let this = &mut *self;
        if !this.finished {
            this.finished = true;
            let _ = this.mailbox.try_send(Command::Wt(
                this.conn,
                WtCommand::SendFin {
                    stream_id: this.stream_id,
                },
            ));
        }
        Poll::Ready(Ok(()))
    }
}

enum WtRecvMsg {
    Data(Bytes),
    End,
    Error(WtError),
}

/// Receiving half of a WebTransport stream.
pub struct WtRecvStream {
    conn: ConnKey,
    stream_id: u64,
    mailbox: Sender<Command>,
    frames: Pin<Box<Receiver<WtRecvMsg>>>,
    buffered: Bytes,
    waiting: bool,
    done: bool,
}

impl fmt::Debug for WtRecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WtRecvStream")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

impl WtRecvStream {
    fn new(
        conn: ConnKey,
        stream_id: u64,
        mailbox: Sender<Command>,
        frames: Receiver<WtRecvMsg>,
    ) -> Self {
        Self {
            conn,
            stream_id,
            mailbox,
            frames: Box::pin(frames),
            buffered: Bytes::new(),
            waiting: false,
            done: false,
        }
    }

    /// Underlying QUIC stream ID.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.stream_id
    }

    /// Reads up to `max_len` bytes from the stream, returning `Ok(None)` on
    /// clean `FIN`.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::StreamReset`] or [`WtError::Closed`] on error.
    pub async fn read_chunk(&mut self, max_len: usize) -> Result<Option<Bytes>, WtError> {
        if !self.buffered.is_empty() {
            let take = max_len.min(self.buffered.len());
            return Ok(Some(self.buffered.split_to(take)));
        }
        if self.done {
            return Ok(None);
        }
        if max_len == 0 {
            return Ok(Some(Bytes::new()));
        }
        if !self.waiting {
            self.mailbox
                .try_send(Command::Wt(
                    self.conn,
                    WtCommand::RecvDemand {
                        stream_id: self.stream_id,
                        max_len,
                    },
                ))
                .map_err(|_| WtError::Closed(CloseInfo::clean()))?;
            self.waiting = true;
        }
        let msg = self.frames.recv().await;
        self.waiting = false;
        match msg {
            Ok(WtRecvMsg::Data(bytes)) => Ok(Some(bytes)),
            Ok(WtRecvMsg::End) => {
                self.done = true;
                Ok(None)
            }
            Ok(WtRecvMsg::Error(error)) => {
                self.done = true;
                Err(error)
            }
            Err(_) => {
                self.done = true;
                Err(WtError::Closed(CloseInfo::clean()))
            }
        }
    }

    /// Sends `STOP_SENDING` with a WebTransport application error code.
    pub fn stop(&mut self, code: u32) {
        if !self.done {
            self.done = true;
            let _ = self.mailbox.try_send(Command::Wt(
                self.conn,
                WtCommand::StopStream {
                    stream_id: self.stream_id,
                    code,
                },
            ));
        }
    }
}

impl Drop for WtRecvStream {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.mailbox.try_send(Command::Wt(
                self.conn,
                WtCommand::StopStream {
                    stream_id: self.stream_id,
                    code: 0,
                },
            ));
        }
    }
}

impl AsyncRead for WtRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.buffered.is_empty() {
            let take = buf.len().min(this.buffered.len());
            buf[..take].copy_from_slice(&this.buffered[..take]);
            this.buffered.advance(take);
            return Poll::Ready(Ok(take));
        }
        if this.done || buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.waiting {
            if this
                .mailbox
                .try_send(Command::Wt(
                    this.conn,
                    WtCommand::RecvDemand {
                        stream_id: this.stream_id,
                        max_len: buf.len(),
                    },
                ))
                .is_err()
            {
                this.done = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WebTransport connection closed",
                )));
            }
            this.waiting = true;
        }
        let msg = ready!(this.frames.as_mut().poll_next(cx));
        this.waiting = false;
        Poll::Ready(match msg {
            Some(WtRecvMsg::Data(mut bytes)) => {
                let take = buf.len().min(bytes.len());
                buf[..take].copy_from_slice(&bytes[..take]);
                bytes.advance(take);
                if !bytes.is_empty() {
                    this.buffered = bytes;
                }
                Ok(take)
            }
            Some(WtRecvMsg::End) => {
                this.done = true;
                Ok(0)
            }
            Some(WtRecvMsg::Error(error)) => {
                this.done = true;
                Err(io::Error::other(error))
            }
            None => {
                this.done = true;
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WebTransport stream closed",
                ))
            }
        })
    }
}

// ============================================================================
// Driver-side state owned by `Conn`
// ============================================================================

struct EarlyStream {
    stream_id: u64,
    bidi: bool,
    initial: Bytes,
    fin: bool,
}

struct WtSendDriver {
    credit: Sender<Result<(), WtError>>,
    pending: Bytes,
    fin: bool,
    owed: bool,
    done: bool,
}

struct WtRecvDriver {
    frames: Sender<WtRecvMsg>,
    initial: Bytes,
    demanded: Option<usize>,
    fin: bool,
    done: bool,
}

struct WtStreamDriver {
    session_id: u64,
    send: Option<WtSendDriver>,
    recv: Option<WtRecvDriver>,
}

struct WtSessionDriver {
    bi_tx: Sender<(WtSendStream, WtRecvStream)>,
    uni_tx: Sender<WtRecvStream>,
    dgram_tx: Sender<Bytes>,
    max_dgram: Arc<AtomicUsize>,
    closed: SessionClosedSignal,
    capsule_buf: BytesMut,
    pending_bi_opens: VecDeque<Sender<Result<(WtSendStream, WtRecvStream), WtError>>>,
    pending_uni_opens: VecDeque<Sender<Result<WtSendStream, WtError>>>,
    close_capsule_pending: Option<Bytes>,
}

/// Per-connection WebTransport state owned by `Conn`.
#[derive(Default)]
pub(crate) struct WtConnState {
    sessions: HashMap<u64, WtSessionDriver>,
    early: HashMap<u64, Vec<EarlyStream>>,
    streams: HashMap<u64, WtStreamDriver>,
}

/// Metadata for a peer-opened WebTransport stream classified by `H3Connection`.
pub(crate) struct IncomingWtStream {
    pub(crate) session_id: u64,
    pub(crate) stream_id: u64,
    pub(crate) bidi: bool,
    pub(crate) initial: Bytes,
    pub(crate) fin: bool,
}

impl WtConnState {
    /// Whether any WebTransport session is active on this connection.
    pub(crate) fn has_sessions(&self) -> bool {
        !self.sessions.is_empty()
    }

    /// Whether `stream_id` is the CONNECT stream of an active WebTransport session.
    pub(crate) fn is_session(&self, stream_id: u64) -> bool {
        self.sessions.contains_key(&stream_id)
    }

    /// Activates a WebTransport session on `session_id` and returns its public
    /// handle, draining any early-arrived streams for that session.
    pub(crate) fn activate_session(
        &mut self,
        conn: ConnKey,
        session_id: u64,
        mailbox: &Sender<Command>,
        quic: &quiche::Connection,
    ) -> WebTransportSession {
        let (bi_tx, bi_rx) = async_channel::bounded(STREAM_ACCEPT_QUEUE_CAPACITY);
        let (uni_tx, uni_rx) = async_channel::bounded(STREAM_ACCEPT_QUEUE_CAPACITY);
        let (dgram_tx, dgram_rx) = async_channel::bounded(DATAGRAM_QUEUE_CAPACITY);
        let max_dgram = Arc::new(AtomicUsize::new(compute_max_dgram(quic, session_id)));
        let (closed_signal, closed_handle) = SessionClosedSignal::new();

        self.sessions.insert(
            session_id,
            WtSessionDriver {
                bi_tx,
                uni_tx,
                dgram_tx,
                max_dgram: Arc::clone(&max_dgram),
                closed: closed_signal,
                capsule_buf: BytesMut::new(),
                pending_bi_opens: VecDeque::new(),
                pending_uni_opens: VecDeque::new(),
                close_capsule_pending: None,
            },
        );

        let session = WebTransportSession {
            inner: Arc::new(SessionInner {
                conn,
                session_id,
                mailbox: mailbox.clone(),
                bi_rx,
                uni_rx,
                dgram_rx,
                max_dgram,
                closed: closed_handle,
            }),
        };

        if let Some(early) = self.early.remove(&session_id) {
            for item in early {
                if item.bidi {
                    self.register_incoming_bi(
                        conn,
                        mailbox,
                        session_id,
                        item.stream_id,
                        item.initial,
                        item.fin,
                    );
                } else {
                    self.register_incoming_uni(
                        conn,
                        mailbox,
                        session_id,
                        item.stream_id,
                        item.initial,
                        item.fin,
                    );
                }
            }
        }
        session
    }

    /// Rejects any early streams buffered for a rejected `session_id`.
    pub(crate) fn reject_early(
        &mut self,
        session_id: u64,
        quic: &mut quiche::Connection,
        h3: Option<&mut H3Connection>,
    ) {
        if let Some(early) = self.early.remove(&session_id) {
            let mut h3 = h3;
            for item in early {
                let _ =
                    quic.stream_shutdown(item.stream_id, Shutdown::Read, WEBTRANSPORT_SESSION_GONE);
                if item.bidi {
                    let _ = quic.stream_shutdown(
                        item.stream_id,
                        Shutdown::Write,
                        WEBTRANSPORT_SESSION_GONE,
                    );
                }
                if let Some(h3) = h3.as_deref_mut() {
                    h3.release_wt_stream(item.stream_id);
                }
            }
        }
    }

    /// Handles a peer-opened WebTransport bidirectional or unidirectional stream
    /// classified by `H3Connection`.
    pub(crate) fn on_incoming_stream(
        &mut self,
        conn: ConnKey,
        mailbox: &Sender<Command>,
        quic: &mut quiche::Connection,
        h3: &mut H3Connection,
        incoming: IncomingWtStream,
    ) {
        let IncomingWtStream {
            session_id,
            stream_id,
            bidi,
            initial,
            fin,
        } = incoming;
        if self.sessions.contains_key(&session_id) {
            if bidi {
                self.register_incoming_bi(conn, mailbox, session_id, stream_id, initial, fin);
            } else {
                self.register_incoming_uni(conn, mailbox, session_id, stream_id, initial, fin);
            }
            return;
        }
        let queue = self.early.entry(session_id).or_default();
        if queue.len() >= MAX_EARLY_STREAMS {
            let _ = quic.stream_shutdown(
                stream_id,
                Shutdown::Read,
                WEBTRANSPORT_BUFFERED_STREAM_REJECTED,
            );
            if bidi {
                let _ = quic.stream_shutdown(
                    stream_id,
                    Shutdown::Write,
                    WEBTRANSPORT_BUFFERED_STREAM_REJECTED,
                );
            }
            h3.release_wt_stream(stream_id);
            return;
        }
        queue.push(EarlyStream {
            stream_id,
            bidi,
            initial,
            fin,
        });
    }

    fn register_incoming_bi(
        &mut self,
        conn: ConnKey,
        mailbox: &Sender<Command>,
        session_id: u64,
        stream_id: u64,
        initial: Bytes,
        fin: bool,
    ) {
        let Some(session) = self.sessions.get(&session_id) else {
            return;
        };
        let (credit_tx, credit_rx) = async_channel::bounded(1);
        let (frames_tx, frames_rx) = async_channel::bounded(1);
        let send = WtSendStream::new(conn, stream_id, mailbox.clone(), credit_rx);
        let recv = WtRecvStream::new(conn, stream_id, mailbox.clone(), frames_rx);
        if session.bi_tx.try_send((send, recv)).is_ok() {
            self.streams.insert(
                stream_id,
                WtStreamDriver {
                    session_id,
                    send: Some(WtSendDriver {
                        credit: credit_tx,
                        pending: Bytes::new(),
                        fin: false,
                        owed: false,
                        done: false,
                    }),
                    recv: Some(WtRecvDriver {
                        frames: frames_tx,
                        initial,
                        demanded: None,
                        fin,
                        done: false,
                    }),
                },
            );
        }
    }

    fn register_incoming_uni(
        &mut self,
        conn: ConnKey,
        mailbox: &Sender<Command>,
        session_id: u64,
        stream_id: u64,
        initial: Bytes,
        fin: bool,
    ) {
        let Some(session) = self.sessions.get(&session_id) else {
            return;
        };
        let (frames_tx, frames_rx) = async_channel::bounded(1);
        let recv = WtRecvStream::new(conn, stream_id, mailbox.clone(), frames_rx);
        if session.uni_tx.try_send(recv).is_ok() {
            self.streams.insert(
                stream_id,
                WtStreamDriver {
                    session_id,
                    send: None,
                    recv: Some(WtRecvDriver {
                        frames: frames_tx,
                        initial,
                        demanded: None,
                        fin,
                        done: false,
                    }),
                },
            );
        }
    }

    /// Processes a command from a WebTransport handle.
    pub(crate) fn apply(
        &mut self,
        conn: ConnKey,
        mailbox: &Sender<Command>,
        quic: &mut quiche::Connection,
        h3: Option<&mut H3Connection>,
        command: WtCommand,
    ) {
        match command {
            WtCommand::OpenBi { session_id, reply } => {
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.pending_bi_opens.push_back(reply);
                    if let Some(h3) = h3 {
                        self.try_open_pending(conn, mailbox, quic, h3, session_id);
                    }
                } else {
                    let _ = reply.try_send(Err(WtError::Closed(CloseInfo::clean())));
                }
            }
            WtCommand::OpenUni { session_id, reply } => {
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.pending_uni_opens.push_back(reply);
                    if let Some(h3) = h3 {
                        self.try_open_pending(conn, mailbox, quic, h3, session_id);
                    }
                } else {
                    let _ = reply.try_send(Err(WtError::Closed(CloseInfo::clean())));
                }
            }
            WtCommand::SendDatagram {
                session_id,
                payload,
                reply,
            } => {
                let result = self.send_datagram(quic, session_id, &payload);
                let _ = reply.try_send(result);
            }
            WtCommand::CloseSession { session_id, info } => {
                self.close_session_local(quic, h3, session_id, info);
            }
            WtCommand::SendData { stream_id, data } => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(send) = stream.send.as_mut()
                {
                    if send.pending.is_empty() {
                        send.pending = data;
                    } else {
                        let mut combined = BytesMut::with_capacity(send.pending.len() + data.len());
                        combined.extend_from_slice(&send.pending);
                        combined.extend_from_slice(&data);
                        send.pending = combined.freeze();
                    }
                    send.owed = true;
                    self.flush_send(quic, h3, stream_id);
                }
            }
            WtCommand::SendFin { stream_id } => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(send) = stream.send.as_mut()
                {
                    send.fin = true;
                    self.flush_send(quic, h3, stream_id);
                }
            }
            WtCommand::ResetStream { stream_id, code } => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(send) = stream.send.as_mut()
                    && !send.done
                {
                    send.done = true;
                    send.pending = Bytes::new();
                    let _ = quic.stream_shutdown(stream_id, Shutdown::Write, app_error_to_h3(code));
                    self.prune_stream(h3, stream_id);
                }
            }
            WtCommand::RecvDemand { stream_id, max_len } => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(recv) = stream.recv.as_mut()
                {
                    recv.demanded = Some(max_len);
                    self.flush_recv(quic, h3, stream_id);
                }
            }
            WtCommand::StopStream { stream_id, code } => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(recv) = stream.recv.as_mut()
                    && !recv.done
                {
                    recv.done = true;
                    let _ = quic.stream_shutdown(stream_id, Shutdown::Read, app_error_to_h3(code));
                    self.prune_stream(h3, stream_id);
                }
            }
        }
    }

    /// Drives WebTransport readable streams, datagrams, pending opens, and close
    /// capsules on each driver tick.
    pub(crate) fn poll(
        &mut self,
        conn: ConnKey,
        mailbox: &Sender<Command>,
        quic: &mut quiche::Connection,
        h3: Option<&mut H3Connection>,
    ) {
        // Refresh max datagram sizes.
        for (&session_id, session) in &self.sessions {
            session
                .max_dgram
                .store(compute_max_dgram(quic, session_id), Ordering::Relaxed);
        }

        // Drain incoming QUIC datagrams and route by Quarter Stream ID.
        let mut dgram_buf = [0u8; 65_535];
        while let Ok(len) = quic.dgram_recv(&mut dgram_buf) {
            let frame = Bytes::copy_from_slice(&dgram_buf[..len]);
            if let Ok((session_id, payload)) = decode_datagram(frame)
                && let Some(session) = self.sessions.get(&session_id)
            {
                let _ = session.dgram_tx.try_send(payload);
            }
        }

        let mut h3 = h3;
        // Retry any pending stream opens blocked by QUIC stream limits.
        if let Some(h3_ref) = h3.as_deref_mut() {
            let session_ids: Vec<u64> = self.sessions.keys().copied().collect();
            for session_id in session_ids {
                self.try_open_pending(conn, mailbox, quic, h3_ref, session_id);
                self.flush_close_capsule(quic, h3_ref, session_id);
            }
        }

        // Service readable WebTransport streams that have a waiting consumer.
        let readable_wt: Vec<u64> = quic
            .readable()
            .filter(|id| self.streams.contains_key(id))
            .collect();
        for stream_id in readable_wt {
            self.flush_recv(quic, h3.as_deref_mut(), stream_id);
        }
    }

    /// Retries writing on a WebTransport stream that became writable in QUIC.
    pub(crate) fn on_writable(
        &mut self,
        quic: &mut quiche::Connection,
        h3: Option<&mut H3Connection>,
        stream_id: u64,
    ) {
        if self.streams.contains_key(&stream_id) {
            self.flush_send(quic, h3, stream_id);
        } else if self.sessions.contains_key(&stream_id)
            && let Some(h3) = h3
        {
            self.flush_close_capsule(quic, h3, stream_id);
        }
    }

    /// Feeds incoming `DATA` bytes from a session's Extended `CONNECT` stream
    /// into its capsule decoder.
    pub(crate) fn on_connect_data(
        &mut self,
        quic: &mut quiche::Connection,
        h3: &mut H3Connection,
        session_id: u64,
    ) {
        let mut chunk = BytesMut::new();
        loop {
            chunk.clear();
            match h3.recv_body_buf(quic, session_id, &mut chunk, 4096) {
                Ok(0) | Err(quiche::h3::Error::Done) => break,
                Ok(_) => {
                    let Some(session) = self.sessions.get_mut(&session_id) else {
                        return;
                    };
                    if session.capsule_buf.len() + chunk.len() > MAX_CAPSULE_BUF {
                        self.finish_session(
                            quic,
                            Some(h3),
                            session_id,
                            CloseInfo::new(0, "capsule buffer exceeded"),
                        );
                        return;
                    }
                    session.capsule_buf.extend_from_slice(&chunk);
                }
                Err(_) => break,
            }
        }

        loop {
            let decoded = {
                let Some(session) = self.sessions.get(&session_id) else {
                    return;
                };
                if session.capsule_buf.is_empty() {
                    return;
                }
                decode_capsule(&session.capsule_buf)
            };
            match decoded {
                Ok((capsule, consumed)) => {
                    if let Some(session) = self.sessions.get_mut(&session_id) {
                        session.capsule_buf.advance(consumed);
                    }
                    match capsule {
                        Capsule::CloseSession(info) => {
                            self.finish_session(quic, Some(h3), session_id, info);
                            return;
                        }
                        Capsule::DrainSession => {
                            tracing::debug!(session_id, "peer sent DRAIN_WEBTRANSPORT_SESSION");
                        }
                        Capsule::Unknown { .. } => {}
                    }
                }
                Err(WireError::UnexpectedEof) => return,
                Err(_) => {
                    self.finish_session(
                        quic,
                        Some(h3),
                        session_id,
                        CloseInfo::new(0, "malformed capsule"),
                    );
                    return;
                }
            }
        }
    }

    /// Handles clean `FIN` or reset on a session's Extended `CONNECT` stream.
    pub(crate) fn on_connect_ended(
        &mut self,
        quic: &mut quiche::Connection,
        h3: Option<&mut H3Connection>,
        session_id: u64,
    ) {
        if self.sessions.contains_key(&session_id) {
            self.finish_session(quic, h3, session_id, CloseInfo::clean());
        }
    }

    /// Closes all active sessions when the underlying QUIC connection closes.
    pub(crate) fn fail_all(&mut self, error: &Error) {
        let info = CloseInfo::new(0, error.to_string());
        for (_, session) in self.sessions.drain() {
            session.closed.finish(info.clone());
            for reply in session.pending_bi_opens {
                let _ = reply.try_send(Err(WtError::Connection(error.clone())));
            }
            for reply in session.pending_uni_opens {
                let _ = reply.try_send(Err(WtError::Connection(error.clone())));
            }
        }
        for (_, stream) in self.streams.drain() {
            if let Some(send) = stream.send {
                let _ = send
                    .credit
                    .try_send(Err(WtError::Connection(error.clone())));
            }
            if let Some(recv) = stream.recv {
                let _ = recv
                    .frames
                    .force_send(WtRecvMsg::Error(WtError::Connection(error.clone())));
            }
        }
        self.early.clear();
    }

    fn try_open_pending(
        &mut self,
        conn: ConnKey,
        mailbox: &Sender<Command>,
        quic: &mut quiche::Connection,
        h3: &mut H3Connection,
        session_id: u64,
    ) {
        loop {
            let has_bi = self
                .sessions
                .get(&session_id)
                .is_some_and(|s| !s.pending_bi_opens.is_empty());
            if !has_bi {
                break;
            }
            match h3.allocate_wt_bidi(quic) {
                Ok(stream_id) => {
                    let reply = self
                        .sessions
                        .get_mut(&session_id)
                        .and_then(|s| s.pending_bi_opens.pop_front())
                        .expect("checked above");
                    let mut prefix = BytesMut::with_capacity(16);
                    encode_bi_stream_header(session_id, &mut prefix).expect("valid session_id");
                    let (credit_tx, credit_rx) = async_channel::bounded(1);
                    let (frames_tx, frames_rx) = async_channel::bounded(1);
                    self.streams.insert(
                        stream_id,
                        WtStreamDriver {
                            session_id,
                            send: Some(WtSendDriver {
                                credit: credit_tx,
                                pending: prefix.freeze(),
                                fin: false,
                                owed: false,
                                done: false,
                            }),
                            recv: Some(WtRecvDriver {
                                frames: frames_tx,
                                initial: Bytes::new(),
                                demanded: None,
                                fin: false,
                                done: false,
                            }),
                        },
                    );
                    self.flush_send(quic, Some(h3), stream_id);
                    let send = WtSendStream::new(conn, stream_id, mailbox.clone(), credit_rx);
                    let recv = WtRecvStream::new(conn, stream_id, mailbox.clone(), frames_rx);
                    let _ = reply.try_send(Ok((send, recv)));
                }
                Err(quiche::Error::StreamLimit | quiche::Error::Done) => break,
                Err(error) => {
                    if let Some(reply) = self
                        .sessions
                        .get_mut(&session_id)
                        .and_then(|s| s.pending_bi_opens.pop_front())
                    {
                        let _ = reply.try_send(Err(WtError::Connection(Error::Quic(error))));
                    }
                    break;
                }
            }
        }

        loop {
            let has_uni = self
                .sessions
                .get(&session_id)
                .is_some_and(|s| !s.pending_uni_opens.is_empty());
            if !has_uni {
                break;
            }
            match h3.allocate_wt_uni(quic) {
                Ok(stream_id) => {
                    let reply = self
                        .sessions
                        .get_mut(&session_id)
                        .and_then(|s| s.pending_uni_opens.pop_front())
                        .expect("checked above");
                    let mut prefix = BytesMut::with_capacity(16);
                    encode_uni_stream_header(session_id, &mut prefix).expect("valid session_id");
                    let (credit_tx, credit_rx) = async_channel::bounded(1);
                    self.streams.insert(
                        stream_id,
                        WtStreamDriver {
                            session_id,
                            send: Some(WtSendDriver {
                                credit: credit_tx,
                                pending: prefix.freeze(),
                                fin: false,
                                owed: false,
                                done: false,
                            }),
                            recv: None,
                        },
                    );
                    self.flush_send(quic, Some(h3), stream_id);
                    let send = WtSendStream::new(conn, stream_id, mailbox.clone(), credit_rx);
                    let _ = reply.try_send(Ok(send));
                }
                Err(quiche::Error::StreamLimit | quiche::Error::Done) => break,
                Err(error) => {
                    if let Some(reply) = self
                        .sessions
                        .get_mut(&session_id)
                        .and_then(|s| s.pending_uni_opens.pop_front())
                    {
                        let _ = reply.try_send(Err(WtError::Connection(Error::Quic(error))));
                    }
                    break;
                }
            }
        }
    }

    fn send_datagram(
        &self,
        quic: &mut quiche::Connection,
        session_id: u64,
        payload: &[u8],
    ) -> Result<(), WtError> {
        if !self.sessions.contains_key(&session_id) {
            return Err(WtError::Closed(CloseInfo::clean()));
        }
        let max = compute_max_dgram(quic, session_id);
        if max == 0 {
            return Err(WtError::Unsupported);
        }
        if payload.len() > max {
            return Err(WtError::DatagramTooLarge {
                len: payload.len(),
                max,
            });
        }
        let framed = encode_datagram(session_id, payload)?;
        match quic.dgram_send(&framed) {
            Ok(()) | Err(quiche::Error::Done) => Ok(()),
            Err(error) => Err(WtError::Connection(Error::Quic(error))),
        }
    }

    fn close_session_local(
        &mut self,
        quic: &mut quiche::Connection,
        mut h3: Option<&mut H3Connection>,
        session_id: u64,
        info: CloseInfo,
    ) {
        let mut capsule = BytesMut::new();
        if encode_capsule(&Capsule::CloseSession(info.clone()), &mut capsule).is_ok()
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            session.close_capsule_pending = Some(capsule.freeze());
            if let Some(h3_ref) = h3.as_deref_mut() {
                self.flush_close_capsule(quic, h3_ref, session_id);
            }
        }
        self.finish_session(quic, h3, session_id, info);
    }

    fn flush_close_capsule(
        &mut self,
        quic: &mut quiche::Connection,
        h3: &mut H3Connection,
        session_id: u64,
    ) {
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return;
        };
        let Some(mut data) = session.close_capsule_pending.take() else {
            return;
        };
        match h3.send_body(quic, session_id, &data, true) {
            Ok(written) if written == data.len() => {}
            Ok(written) => {
                data.advance(written);
                session.close_capsule_pending = Some(data);
            }
            Err(quiche::h3::Error::Done) => {
                session.close_capsule_pending = Some(data);
            }
            Err(_) => {}
        }
    }

    fn finish_session(
        &mut self,
        quic: &mut quiche::Connection,
        mut h3: Option<&mut H3Connection>,
        session_id: u64,
        info: CloseInfo,
    ) {
        let Some(session) = self.sessions.remove(&session_id) else {
            return;
        };
        session.closed.finish(info.clone());
        for reply in session.pending_bi_opens {
            let _ = reply.try_send(Err(WtError::Closed(info.clone())));
        }
        for reply in session.pending_uni_opens {
            let _ = reply.try_send(Err(WtError::Closed(info.clone())));
        }
        let child_ids: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, s)| s.session_id == session_id)
            .map(|(&id, _)| id)
            .collect();
        for stream_id in child_ids {
            if let Some(stream) = self.streams.remove(&stream_id) {
                if let Some(send) = stream.send {
                    if !send.done {
                        let _ = quic.stream_shutdown(
                            stream_id,
                            Shutdown::Write,
                            WEBTRANSPORT_SESSION_GONE,
                        );
                    }
                    let _ = send.credit.try_send(Err(WtError::Closed(info.clone())));
                }
                if let Some(recv) = stream.recv {
                    if !recv.done {
                        let _ = quic.stream_shutdown(
                            stream_id,
                            Shutdown::Read,
                            WEBTRANSPORT_SESSION_GONE,
                        );
                    }
                    let _ = recv
                        .frames
                        .force_send(WtRecvMsg::Error(WtError::Closed(info.clone())));
                }
            }
            if let Some(h3_ref) = h3.as_deref_mut() {
                h3_ref.release_wt_stream(stream_id);
            }
        }
        if let Some(h3_ref) = h3 {
            h3_ref.remove_stream(quic, session_id);
        }
        // Finish our send side of the Extended CONNECT stream so QUIC can
        // collect the stream cleanly (draft-ietf-webtrans-http3 §5).
        let _ = quic.stream_send(session_id, b"", true);
    }

    fn flush_send(
        &mut self,
        quic: &mut quiche::Connection,
        h3: Option<&mut H3Connection>,
        stream_id: u64,
    ) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        let Some(send) = stream.send.as_mut() else {
            return;
        };
        if send.done {
            return;
        }
        while !send.pending.is_empty() {
            let send_fin = send.fin;
            match quic.stream_send(stream_id, &send.pending, send_fin) {
                Ok(written) => {
                    send.pending.advance(written);
                    if send.pending.is_empty() && send_fin {
                        send.done = true;
                        break;
                    }
                    if written == 0 {
                        let _ = quic.stream_writable(stream_id, 1);
                        return;
                    }
                }
                Err(quiche::Error::Done) => {
                    let _ = quic.stream_writable(stream_id, 1);
                    return;
                }
                Err(quiche::Error::StreamStopped(h3_code)) => {
                    let app = h3_error_to_app(h3_code).unwrap_or(0);
                    send.done = true;
                    send.pending = Bytes::new();
                    let _ = send.credit.try_send(Err(WtError::StreamStopped(app)));
                    self.prune_stream(h3, stream_id);
                    return;
                }
                Err(error) => {
                    send.done = true;
                    send.pending = Bytes::new();
                    let _ = send
                        .credit
                        .try_send(Err(WtError::Connection(Error::Quic(error))));
                    self.prune_stream(h3, stream_id);
                    return;
                }
            }
        }
        if !send.done && send.fin {
            match quic.stream_send(stream_id, b"", true) {
                Ok(_) => send.done = true,
                Err(quiche::Error::Done) => {
                    let _ = quic.stream_writable(stream_id, 1);
                    return;
                }
                Err(quiche::Error::StreamStopped(h3_code)) => {
                    let app = h3_error_to_app(h3_code).unwrap_or(0);
                    send.done = true;
                    let _ = send.credit.try_send(Err(WtError::StreamStopped(app)));
                }
                Err(error) => {
                    send.done = true;
                    let _ = send
                        .credit
                        .try_send(Err(WtError::Connection(Error::Quic(error))));
                }
            }
        }
        if send.owed && send.pending.is_empty() {
            send.owed = false;
            let _ = send.credit.try_send(Ok(()));
        }
        self.prune_stream(h3, stream_id);
    }

    fn flush_recv(
        &mut self,
        quic: &mut quiche::Connection,
        h3: Option<&mut H3Connection>,
        stream_id: u64,
    ) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        let Some(recv) = stream.recv.as_mut() else {
            return;
        };
        if recv.done {
            return;
        }
        let Some(max_len) = recv.demanded else {
            return;
        };
        if !recv.initial.is_empty() {
            let take = max_len.min(recv.initial.len());
            let chunk = recv.initial.split_to(take);
            recv.demanded = None;
            let _ = recv.frames.try_send(WtRecvMsg::Data(chunk));
            return;
        }
        if recv.fin {
            recv.done = true;
            recv.demanded = None;
            let _ = recv.frames.try_send(WtRecvMsg::End);
            self.prune_stream(h3, stream_id);
            return;
        }
        let mut buf = vec![0u8; max_len.clamp(1, 64 * 1024)];
        match quic.stream_recv(stream_id, &mut buf) {
            Ok((n, fin)) => {
                recv.fin |= fin;
                if n > 0 {
                    buf.truncate(n);
                    recv.demanded = None;
                    let _ = recv.frames.try_send(WtRecvMsg::Data(Bytes::from(buf)));
                } else if fin {
                    recv.done = true;
                    recv.demanded = None;
                    let _ = recv.frames.try_send(WtRecvMsg::End);
                    self.prune_stream(h3, stream_id);
                }
            }
            Err(quiche::Error::Done) => {}
            Err(quiche::Error::StreamReset(h3_code)) => {
                let app = h3_error_to_app(h3_code).unwrap_or(0);
                recv.done = true;
                recv.demanded = None;
                let _ = recv
                    .frames
                    .force_send(WtRecvMsg::Error(WtError::StreamReset(app)));
                self.prune_stream(h3, stream_id);
            }
            Err(error) => {
                recv.done = true;
                recv.demanded = None;
                let _ = recv
                    .frames
                    .force_send(WtRecvMsg::Error(WtError::Connection(Error::Quic(error))));
                self.prune_stream(h3, stream_id);
            }
        }
    }

    fn prune_stream(&mut self, h3: Option<&mut H3Connection>, stream_id: u64) {
        let done = self.streams.get(&stream_id).is_some_and(|s| {
            s.send.as_ref().is_none_or(|send| send.done)
                && s.recv.as_ref().is_none_or(|recv| recv.done)
        });
        if done {
            self.streams.remove(&stream_id);
            if let Some(h3) = h3 {
                h3.release_wt_stream(stream_id);
            }
        }
    }
}

fn compute_max_dgram(quic: &quiche::Connection, session_id: u64) -> usize {
    let Some(raw) = quic.dgram_max_writable_len() else {
        return 0;
    };
    let Ok(qsid) = quarter_stream_id(session_id) else {
        return 0;
    };
    let Ok(overhead) = varint_len(qsid) else {
        return 0;
    };
    raw.saturating_sub(overhead)
}
