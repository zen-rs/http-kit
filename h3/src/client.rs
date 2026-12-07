//! Sending HTTP/3 requests on one connection.
//!
//! [`Client::connect`] splits a connection into a [`SendRequest`] handle and
//! the [`Connection`] that owns its socket. The connection must be driven —
//! awaited, or spawned on the thread's local executor — for anything to make
//! progress: the handshake, and every request on it, which run concurrently
//! as QUIC streams. Requests sent before the handshake completes wait for it.
//!
//! The handle is `Clone` and `Send`, so a connection pool can hold it while
//! the connection itself, like every future here, stays on one thread.

use std::{
    collections::VecDeque,
    fmt,
    net::SocketAddr,
    pin::pin,
    sync::{Arc, OnceLock},
    task::Poll,
    time::Instant,
};

use async_channel::{Receiver, Sender};
use futures_lite::Stream as _;
use futures_util::stream::FuturesUnordered;
use http::{Method, StatusCode};
use http_kit::{Body, Deadlines, Request, Response, utils::ByteStr};
use http_kit_io::{BufResult, DatagramSocket, Timer, datagram::MAX_COALESCED_BYTES};
use quiche::h3::{self, Header, WireErrorCode};

use crate::{
    ClientConfig, Error, TrySendError,
    body::{self, Command},
    config::H3Settings,
    conn::{Bounds, Conn, Outgoing, Recv, Send, Stream, StreamRef, code},
    driver::{Sources, Transmit, peer_error},
    fields::{self, ConnectProtocol},
    h3_proto::{H3Connection, H3Event},
    wt::{IncomingWtStream, WebTransportSession, WtError},
};

/// A prepared client configuration: TLS context and QUIC settings, built
/// once and used for each connection.
pub struct Client {
    quic: quiche::Config,
    h3: H3Settings,
    read_size: usize,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Prepares `config`.
    ///
    /// # Errors
    ///
    /// The trust roots cannot be loaded, or quiche rejects a setting.
    pub fn new(config: &ClientConfig) -> Result<Self, Error> {
        let (quic, h3) = config.quiche()?;
        Ok(Self {
            quic,
            h3,
            read_size: config.read_size,
        })
    }

    /// Starts a connection to `peer` over `socket`, verifying the server's
    /// certificate for `server_name` (also sent as SNI, and the name a
    /// [`Verifier`](crate::Verifier) is given). Its QUIC timers are driven by
    /// `timer`.
    ///
    /// # Errors
    ///
    /// The socket cannot report its address, or quiche cannot start the
    /// connection (an invalid server name, among others).
    pub fn connect<S: DatagramSocket, T: Timer>(
        &mut self,
        socket: S,
        timer: T,
        server_name: &str,
        peer: SocketAddr,
    ) -> Result<(SendRequest, Connection<S, T>), Error> {
        let local = socket.local_addr()?;
        let mut id = vec![0; quiche::MAX_CONN_ID_LEN];
        boring::rand::rand_bytes(&mut id).expect("BoringSSL's random generator does not fail");
        let scid = quiche::ConnectionId::from_vec(id);
        let quic = Box::new(quiche::connect(
            Some(server_name),
            &scid,
            local,
            peer,
            &mut self.quic,
        )?);
        let (send, exchanges) = async_channel::bounded(1);
        let (wt_tx, wt_rx) = async_channel::unbounded();
        let (migrations_tx, migrations_rx) = async_channel::unbounded();
        let (mailbox, inbox) = async_channel::unbounded();
        let (ready, handshake) = Readiness::new();
        Ok((
            SendRequest {
                exchanges: send,
                wt_opens: wt_tx,
                handshake,
            },
            Connection {
                socket,
                timer,
                conn: Conn::new(0, quic, local, peer, self.read_size),
                h3: self.h3,
                exchanges,
                wt_opens: wt_rx,
                migrations_tx,
                migrations_rx,
                mailbox,
                inbox,
                ready,
            },
        ))
    }
}

/// A request on its way to the connection.
///
/// One that is dropped before the connection took it (the connection ended
/// while it waited in the queue) hands its request back to the caller that
/// sent it: nothing of it was sent.
struct Exchange {
    request: Option<Request>,
    respond: Sender<Result<Response, TrySendError>>,
}

impl Exchange {
    fn new(request: Request, respond: Sender<Result<Response, TrySendError>>) -> Self {
        Self {
            request: Some(request),
            respond,
        }
    }

    /// The request and where its answer goes; the connection has taken it.
    fn take(mut self) -> (Request, Sender<Result<Response, TrySendError>>) {
        let request = self
            .request
            .take()
            .expect("an exchange holds its request until taken");
        (request, self.respond.clone())
    }

    /// Answers with `error`, handing the request back.
    fn refuse(mut self, error: Error) {
        if let Some(request) = self.request.take() {
            self.respond
                .try_send(Err(TrySendError::unsent(error, request)))
                .ok();
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            self.respond
                .try_send(Err(TrySendError::unsent(Error::ConnectionClosed, request)))
                .ok();
        }
    }
}

/// A pending WebTransport Extended `CONNECT` open request.
struct WtOpen {
    parts: http::request::Parts,
    reply: Sender<Result<(Response, WebTransportSession), WtError>>,
}

/// A pending active QUIC path migration onto a fresh datagram socket.
struct Migrate<S> {
    socket: S,
    reply: Sender<Result<(), Error>>,
}

/// Migrates a running client [`Connection`] onto a newly bound datagram socket
/// (RFC 9000 §9 active connection migration).
///
/// Obtained via [`Connection::migrator`] before calling [`Connection::run`].
pub struct Migrator<S> {
    tx: Sender<Migrate<S>>,
}

impl<S> Clone for Migrator<S> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl<S> fmt::Debug for Migrator<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Migrator")
            .field("closed", &self.tx.is_closed())
            .finish()
    }
}

impl<S: DatagramSocket> Migrator<S> {
    /// Migrates the connection onto `socket` using
    /// `quiche::Connection::migrate_source`, swapping the driver's active
    /// datagram socket and immediately flushing path-validation packets.
    ///
    /// If the peer disabled active migration or migration cannot start (for
    /// example, no spare connection IDs are available or the handshake has not
    /// completed), this returns an error without disturbing the existing
    /// socket.
    ///
    /// # Errors
    ///
    /// The socket cannot report its address, the connection is not established
    /// or has closed, or QUIC rejected active migration.
    pub async fn migrate(&self, socket: S) -> Result<(), Error> {
        let (reply, rx) = async_channel::bounded(1);
        self.tx
            .try_send(Migrate { socket, reply })
            .map_err(|_| Error::ConnectionClosed)?;
        rx.recv().await.map_err(|_| Error::ConnectionClosed)?
    }
}

/// Sends requests on a connection.
#[derive(Clone)]
pub struct SendRequest {
    exchanges: Sender<Exchange>,
    wt_opens: Sender<WtOpen>,
    handshake: Handshake,
}

impl fmt::Debug for SendRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendRequest")
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl SendRequest {
    /// Sends `request` and waits for the head of its response. The request
    /// body streams to the server while the response body streams back, as
    /// each is read.
    ///
    /// The URI's authority, or else its `Host` field, becomes `:authority`;
    /// its scheme `:scheme` (`https` when absent).
    ///
    /// # Errors
    ///
    /// The request cannot be sent as given, the server reset or refused it
    /// ([`Error::RequestRejected`] is safe to retry), or the connection
    /// failed or closed before the response head arrived. Once the server's
    /// GOAWAY has been read the handle is closed, and a request fails with
    /// [`Error::ConnectionClosed`] without being sent.
    pub async fn send(&self, request: Request) -> Result<Response, Error> {
        self.try_send(request).await.map_err(Error::from)
    }

    /// As [`send`](Self::send), but a failure that left the request unsent
    /// gives it back, its body unread: the handle was closed (the
    /// connection ended, or the server's GOAWAY was read), the connection
    /// ended or read a GOAWAY before it opened a stream for the request
    /// (including a handshake that failed), or the server refused the
    /// request unprocessed ([`Error::RequestRejected`]). A pool can send it
    /// again on another connection, whatever its method or body.
    ///
    /// A request refused after its stream opened is given back only when its
    /// body is known to be empty: a body that may hold data was handed to
    /// the stream as soon as it opened, and is not recoverable.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send), with the request in the [`TrySendError`]
    /// when it can be recovered.
    pub async fn try_send(&self, request: Request) -> Result<Response, TrySendError> {
        let (respond, response) = async_channel::bounded(1);
        if let Err(refused) = self.exchanges.send(Exchange::new(request, respond)).await {
            refused.into_inner().refuse(Error::ConnectionClosed);
        }
        response
            .recv()
            .await
            .map_err(|_| TrySendError::from(Error::ConnectionClosed))?
    }

    /// Resolves when the connection's handshake completes: the server's
    /// certificate was accepted and requests can be answered. Until then
    /// they wait. It fails with the handshake's error (a refused chain
    /// closes the connection with the TLS alert's code) or, if the
    /// connection ends first, [`Error::ConnectionClosed`].
    ///
    /// The [`Connection`] must be driven for it to resolve. Every clone of
    /// the handle may wait, and each gets the same answer, also after the
    /// fact.
    ///
    /// # Errors
    ///
    /// As above.
    pub async fn ready(&self) -> Result<(), Error> {
        self.handshake.done.recv().await.ok();
        self.handshake
            .outcome
            .get()
            .cloned()
            .expect("the connection reports before it closes the channel")
    }

    /// Opens a WebTransport session on this HTTP/3 connection using an Extended
    /// `CONNECT` request (`:protocol = webtransport`).
    ///
    /// The request's method is set to `CONNECT` and `:protocol` to
    /// `"webtransport"` if not already set. Waits for the server's HTTP/3
    /// `SETTINGS` to confirm WebTransport support before sending.
    ///
    /// # Errors
    ///
    /// Returns [`WtError::Unsupported`] if the server did not advertise
    /// WebTransport support, [`WtError::Rejected`] for a non-2xx response, or
    /// [`WtError::Connection`] if the connection failed.
    pub async fn open_webtransport(
        &self,
        mut request: Request,
    ) -> Result<(Response, WebTransportSession), WtError> {
        *request.method_mut() = Method::CONNECT;
        request
            .extensions_mut()
            .insert(ConnectProtocol(ByteStr::from_static(
                http_kit::wt::PROTOCOL_WEBTRANSPORT,
            )));
        let (parts, _body) = request.into_parts();
        let (reply, rx) = async_channel::bounded(1);
        self.wt_opens
            .try_send(WtOpen { parts, reply })
            .map_err(|_| WtError::Connection(Error::ConnectionClosed))?;
        rx.recv()
            .await
            .map_err(|_| WtError::Connection(Error::ConnectionClosed))?
    }

    /// Whether the connection has stopped taking requests: it closed, or
    /// the server sent GOAWAY.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.exchanges.is_closed()
    }
}

/// The socket side of a client connection: drive it with
/// [`run`](Self::run).
pub struct Connection<S, T> {
    socket: S,
    timer: T,
    conn: Conn,
    h3: H3Settings,
    exchanges: Receiver<Exchange>,
    wt_opens: Receiver<WtOpen>,
    migrations_tx: Sender<Migrate<S>>,
    migrations_rx: Receiver<Migrate<S>>,
    mailbox: Sender<Command>,
    inbox: Receiver<Command>,
    ready: Readiness,
}

impl<S, T> Connection<S, T> {
    /// Returns a [`Migrator`] handle that can migrate this connection onto a
    /// newly bound datagram socket while [`run`](Self::run) is executing.
    #[must_use]
    pub fn migrator(&self) -> Migrator<S> {
        Migrator {
            tx: self.migrations_tx.clone(),
        }
    }
}

impl<S, T> fmt::Debug for Connection<S, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("peer", &self.conn.info.peer_addr())
            .field("streams", &self.conn.streams.len())
            .finish_non_exhaustive()
    }
}

/// A request waiting for a stream.
struct Queued {
    fields: Vec<Header>,
    fin: bool,
    declared: Option<u64>,
    head: bool,
    /// The request's receive deadlines, applied once a stream opens.
    deadlines: Deadlines,
    /// The request, until a stream took it. Dropped queued, it goes back to
    /// the caller: nothing of it was sent.
    request: Option<(http::request::Parts, Body)>,
    respond: Sender<Result<Response, TrySendError>>,
}

impl Queued {
    fn new(exchange: Exchange) -> Option<Self> {
        let (request, respond) = exchange.take();
        let (parts, body) = request.into_parts();
        let len = body.len().map(|len| len as u64);
        let deadlines = parts
            .extensions
            .get::<Deadlines>()
            .copied()
            .unwrap_or_default();
        match fields::encode_request(&parts, len) {
            Ok(fields) => {
                let fin = body.is_empty() == Some(true);
                Some(Self {
                    fields,
                    fin,
                    declared: (!fin)
                        .then(|| fields::declared_length(&parts.headers).or(len))
                        .flatten(),
                    head: parts.method == Method::HEAD,
                    deadlines,
                    request: Some((parts, body)),
                    respond,
                })
            }
            Err(error) => {
                respond.try_send(Err(error.into())).ok();
                None
            }
        }
    }

    /// Fails the request with `error`, handing it back.
    fn refuse(mut self, error: Error) {
        if let Some((parts, body)) = self.request.take() {
            self.respond
                .try_send(Err(TrySendError::unsent(
                    error,
                    Request::from_parts(parts, body),
                )))
                .ok();
        }
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        if let Some((parts, body)) = self.request.take() {
            self.respond
                .try_send(Err(TrySendError::unsent(
                    Error::ConnectionClosed,
                    Request::from_parts(parts, body),
                )))
                .ok();
        }
    }
}

/// Feeds a request body to the driver.
async fn pump(body: Body, stream: StreamRef, mailbox: Sender<Command>, credit: Receiver<()>) {
    body::pump(body, stream, &mailbox, &credit).await;
}

impl<S: DatagramSocket, T: Timer> Connection<S, T> {
    /// Runs the connection until every [`SendRequest`] is dropped (or the
    /// server sent GOAWAY) and every exchange has finished, then closes it
    /// with `H3_NO_ERROR`. An idle timeout closes it too.
    ///
    /// An error is delivered to each request it affected, as the result of
    /// [`SendRequest::send`] or through its response body.
    ///
    /// The returned future is a pointer to the driver's state, which lives
    /// on the heap as long as the connection runs, so a caller that wraps it
    /// in futures of its own does not carry that state inline in each.
    ///
    /// # Errors
    ///
    /// The socket failed, the handshake failed, or either side closed the
    /// connection with an error.
    pub fn run(self) -> impl Future<Output = Result<(), Error>> {
        Box::pin(self.drive())
    }

    async fn drive(self) -> Result<(), Error> {
        let Self {
            mut socket,
            timer,
            mut conn,
            h3: settings,
            exchanges,
            wt_opens,
            migrations_tx,
            migrations_rx,
            mailbox,
            inbox,
            ready,
        } = self;
        // Drop the internal sender so `migrations_rx` closes immediately if no
        // caller ever requested a `Migrator`.
        drop(migrations_tx);
        let mut sleep = pin!(timer.sleep_until(Instant::now()));
        let mut inbox = pin!(inbox);
        let mut exchanges = pin!(exchanges);
        let mut wt_opens = pin!(wt_opens);
        let mut migrations = pin!(migrations_rx);
        let mut migrations_open = true;
        let mut sleep_at = None;
        let mut tasks = FuturesUnordered::new();
        let mut transmit = Transmit::new(socket.max_send_segments(), conn.info.local_addr());
        let mut commands = Vec::new();
        let mut waiting: VecDeque<Queued> = VecDeque::new();
        let mut wt_waiting: VecDeque<WtOpen> = VecDeque::new();
        let mut accepting = true;
        let mut closing = false;
        let mut dirty = true;

        'socket: loop {
            let (new_socket, new_local, reply) = {
                let recv = pin!(socket.recv_from(Vec::with_capacity(MAX_COALESCED_BYTES)));
                let mut sources =
                    Sources::with_parts(recv, sleep.as_mut(), sleep_at, inbox.as_mut(), tasks);
                let swap = loop {
                    let woken = sources
                        .wait(&mut commands, dirty, |cx| {
                            if migrations_open {
                                match migrations.as_mut().poll_next(cx) {
                                    Poll::Ready(Some(migrate)) => {
                                        return Some(ClientWake::Migrate(migrate));
                                    }
                                    Poll::Ready(None) => migrations_open = false,
                                    Poll::Pending => {}
                                }
                            }
                            if accepting
                                && let Poll::Ready(Some(wt_open)) = wt_opens.as_mut().poll_next(cx)
                            {
                                return Some(ClientWake::Wt(wt_open));
                            }
                            if !accepting || !waiting.is_empty() {
                                return None;
                            }
                            match exchanges.as_mut().poll_next(cx) {
                                Poll::Ready(Some(exchange)) => Some(ClientWake::Http(exchange)),
                                Poll::Ready(None) => Some(ClientWake::Closed),
                                Poll::Pending => None,
                            }
                        })
                        .await;
                    dirty = false;
                    let mut pending_migrate = None;
                    match woken.extra {
                        Some(ClientWake::Http(exchange)) => waiting.extend(Queued::new(exchange)),
                        Some(ClientWake::Wt(wt_open)) => wt_waiting.push_back(wt_open),
                        Some(ClientWake::Migrate(migrate)) => pending_migrate = Some(migrate),
                        Some(ClientWake::Closed) => accepting = false,
                        None => {}
                    }
                    while let Ok(wt_open) = wt_opens.try_recv() {
                        wt_waiting.push_back(wt_open);
                    }
                    if let Some(BufResult(received, mut buf)) = woken.received {
                        match received {
                            Ok(meta) => {
                                let info = quiche::RecvInfo {
                                    from: meta.from(),
                                    to: conn.info.local_addr(),
                                };
                                for range in meta.segments() {
                                    match conn.quic.recv(&mut buf[range], info) {
                                        Ok(_) | Err(quiche::Error::Done) => {}
                                        Err(error) => tracing::debug!(%error, "packet rejected"),
                                    }
                                }
                            }
                            Err(error) if peer_error(&error) => {
                                tracing::debug!(%error, "receive reported the server's error");
                            }
                            Err(error) => {
                                let error = Error::from(error);
                                ready.report(Err(error.clone()));
                                migrations.close();
                                if let Some(migrate) = pending_migrate {
                                    let _ = migrate.reply.try_send(Err(error.clone()));
                                }
                                while let Ok(migrate) = migrations.try_recv() {
                                    let _ = migrate.reply.try_send(Err(error.clone()));
                                }
                                return Err(error);
                            }
                        }
                        sources.rearm_recv(socket.recv_from(buf));
                    }
                    for command in commands.drain(..) {
                        conn.apply(command, &mailbox);
                    }

                    conn.on_timer(Instant::now());
                    conn.expire(Instant::now());
                    if conn.quic.is_established() {
                        ready.report(Ok(()));
                        replenish_client_cids(&mut conn.quic);
                        drain_client_path_events(&mut conn.quic);
                    }
                    if let Some(migrate) = pending_migrate {
                        if conn.quic.is_closed() {
                            let _ = migrate.reply.try_send(Err(Error::ConnectionClosed));
                        } else if !conn.quic.is_established()
                            || conn
                                .quic
                                .peer_transport_params()
                                .is_some_and(|params| params.disable_active_migration)
                        {
                            let _ = migrate
                                .reply
                                .try_send(Err(Error::Quic(quiche::Error::InvalidState)));
                        } else {
                            match migrate.socket.local_addr() {
                                Err(error) => {
                                    let _ = migrate.reply.try_send(Err(Error::from(error)));
                                }
                                Ok(new_local) => match conn.quic.migrate_source(new_local) {
                                    Ok(_) => {
                                        break (migrate.socket, new_local, migrate.reply);
                                    }
                                    Err(error) => {
                                        let _ = migrate.reply.try_send(Err(Error::from(error)));
                                    }
                                },
                            }
                        }
                    }
                    if conn.h3.is_none() && conn.quic.is_established() {
                        match H3Connection::with_transport(&mut conn.quic, settings) {
                            Ok(h3) => conn.h3 = Some(h3),
                            Err(error) => tracing::debug!(%error, "HTTP/3 setup failed"),
                        }
                    }
                    while let Some(opened) = open_next(&mut conn, &mut waiting, &mailbox) {
                        sources.tasks.extend(opened);
                    }
                    open_wt_next(&mut conn, &mut wt_waiting);
                    if events(&mut conn, &mailbox) {
                        // GOAWAY: nothing new will be processed.
                        accepting = false;
                        exchanges.close();
                        wt_opens.close();
                        for queued in waiting.drain(..) {
                            queued.refuse(Error::RequestRejected);
                        }
                        for wt_open in wt_waiting.drain(..) {
                            let _ = wt_open
                                .reply
                                .try_send(Err(WtError::Connection(Error::RequestRejected)));
                        }
                        // Sent before the handle closed, and not yet taken.
                        while let Ok(exchange) = exchanges.try_recv() {
                            exchange.refuse(Error::RequestRejected);
                        }
                        while let Ok(wt_open) = wt_opens.try_recv() {
                            let _ = wt_open
                                .reply
                                .try_send(Err(WtError::Connection(Error::RequestRejected)));
                        }
                    }
                    open_wt_next(&mut conn, &mut wt_waiting);
                    conn.wt
                        .poll(conn.key, &mailbox, &mut conn.quic, conn.h3.as_mut());
                    conn.write_unblocked();
                    // Checked on every pass, which also forgets delivered streams.
                    let delivered = conn.delivered();
                    if !accepting
                        && waiting.is_empty()
                        && wt_waiting.is_empty()
                        && conn.streams.is_empty()
                        && !conn.wt.has_sessions()
                        && delivered
                        && !closing
                    {
                        closing = true;
                        conn.quic
                            .close(true, code(WireErrorCode::NoError), b"")
                            .ok();
                    }

                    let local = conn.info.local_addr();
                    let peer = conn.info.peer_addr();
                    transmit.flush_path(&socket, &mut conn, local, peer).await;
                    if conn.quic.is_closed() {
                        let outcome = conn.outcome();
                        let error = outcome.clone().err().unwrap_or(Error::ConnectionClosed);
                        ready.report(Err(error.clone()));
                        conn.fail_all(&error);
                        for queued in waiting.drain(..) {
                            queued.refuse(error.clone());
                        }
                        for wt_open in wt_waiting.drain(..) {
                            let _ = wt_open
                                .reply
                                .try_send(Err(WtError::Connection(error.clone())));
                        }
                        exchanges.close();
                        wt_opens.close();
                        migrations.close();
                        while let Ok(exchange) = exchanges.try_recv() {
                            exchange.refuse(error.clone());
                        }
                        while let Ok(wt_open) = wt_opens.try_recv() {
                            let _ = wt_open
                                .reply
                                .try_send(Err(WtError::Connection(error.clone())));
                        }
                        while let Ok(migrate) = migrations.try_recv() {
                            let _ = migrate.reply.try_send(Err(error.clone()));
                        }
                        return outcome;
                    }
                    sources.arm_timer(
                        [conn.next_deadline(), conn.stream_deadline()]
                            .into_iter()
                            .flatten()
                            .min(),
                        |at| timer.sleep_until(at),
                    );
                };
                (sleep_at, tasks) = sources.into_parts();
                swap
            };

            socket = new_socket;
            conn.info.set_local(new_local);
            conn.held = None;
            transmit.set_bound(socket.max_send_segments(), new_local);
            let peer = conn.info.peer_addr();
            transmit
                .flush_path(&socket, &mut conn, new_local, peer)
                .await;
            let _ = reply.try_send(Ok(()));
            dirty = true;
            continue 'socket;
        }
    }
}

/// Opens a stream for the first waiting request, which leaves the queue
/// unless no stream can be opened yet (`None`). Otherwise returns the
/// request body's pump, when there is one to run.
fn open_next(
    conn: &mut Conn,
    waiting: &mut VecDeque<Queued>,
    mailbox: &Sender<Command>,
) -> Option<Option<impl Future<Output = ()> + use<>>> {
    let queued = waiting.front()?;
    let h3 = conn.h3.as_mut()?;
    match h3.send_request(&mut conn.quic, &queued.fields, queued.fin) {
        Ok(id) => {
            let mut queued = waiting.pop_front().expect("looked at above");
            let (parts, body) = queued
                .request
                .take()
                .expect("a queued request holds its request until a stream takes it");
            let stream = conn.stream_ref(id);
            tracing::trace!(stream = id, "request");
            let (credit, credits) = async_channel::bounded(1);
            // A body known to be empty is never read, so it stays whole for
            // the caller if the server rejects the stream unprocessed.
            let (unsent, body) = if queued.fin {
                (Some((parts, body)), None)
            } else {
                (None, Some(body))
            };
            conn.streams.insert(
                id,
                Stream {
                    recv: None,
                    send: if queued.fin {
                        Send::Done
                    } else {
                        Send::Body(Outgoing::new(queued.declared))
                    },
                    credit: (!queued.fin).then_some(credit),
                    respond: Some(queued.respond.clone()),
                    wt_open: None,
                    wt_session: false,
                    unsent,
                    head_request: queued.head,
                    bounds: Bounds {
                        // Counted from when the stream opens.
                        head_at: queued
                            .deadlines
                            .response_head
                            .and_then(|head| Instant::now().checked_add(head)),
                        body_idle: queued.deadlines.body_idle,
                    },
                },
            );
            let Some(body) = body else {
                return Some(None);
            };
            conn.write(id);
            Some(Some(pump(body, stream, mailbox.clone(), credits)))
        }
        Err(h3::Error::StreamBlocked | h3::Error::TransportError(quiche::Error::StreamLimit)) => {
            None
        }
        Err(error) => {
            let queued = waiting.pop_front().expect("looked at above");
            queued.refuse(error.into());
            Some(None)
        }
    }
}

/// What woke the client driver's extra event source.
enum ClientWake<S> {
    Http(Exchange),
    Wt(WtOpen),
    Migrate(Migrate<S>),
    Closed,
}

/// Supplies spare source connection IDs so active migration has identifiers
/// ready on the client side as well.
fn replenish_client_cids(quic: &mut quiche::Connection) {
    while quic.scids_left() > 0 {
        let mut id = vec![0; quiche::MAX_CONN_ID_LEN];
        boring::rand::rand_bytes(&mut id).expect("BoringSSL's random generator does not fail");
        let scid = quiche::ConnectionId::from_vec(id);
        let mut token = [0u8; 16];
        boring::rand::rand_bytes(&mut token).expect("BoringSSL's random generator does not fail");
        if quic
            .new_scid(&scid, u128::from_be_bytes(token), false)
            .is_err()
        {
            break;
        }
    }
    while quic.retired_scid_next().is_some() {}
}

/// Drains client-side path validation/lifecycle events for tracing.
fn drain_client_path_events(quic: &mut quiche::Connection) {
    while let Some(event) = quic.path_event_next() {
        match event {
            quiche::PathEvent::Validated(local, peer) => {
                tracing::debug!(%local, %peer, "migrated path validated");
            }
            quiche::PathEvent::FailedValidation(local, peer) => {
                tracing::debug!(%local, %peer, "migrated path validation failed");
            }
            quiche::PathEvent::Closed(local, peer) => {
                tracing::trace!(%local, %peer, "path closed");
            }
            other => {
                tracing::trace!(?other, "path event");
            }
        }
    }
}

/// Opens queued WebTransport Extended `CONNECT` streams once the server's
/// HTTP/3 `SETTINGS` have been received.
fn open_wt_next(conn: &mut Conn, waiting: &mut VecDeque<WtOpen>) {
    while !waiting.is_empty() {
        let Some(h3) = conn.h3.as_mut() else {
            return;
        };
        let peer = h3.peer_settings();
        if !peer.received {
            return;
        }
        if !peer.supports_webtransport() {
            while let Some(open) = waiting.pop_front() {
                let _ = open.reply.try_send(Err(WtError::Unsupported));
            }
            return;
        }
        let open = waiting.front().expect("checked non-empty");
        let fields = match fields::encode_request(&open.parts, None) {
            Ok(fields) => fields,
            Err(error) => {
                let open = waiting.pop_front().expect("checked non-empty");
                let _ = open.reply.try_send(Err(WtError::Connection(error)));
                continue;
            }
        };
        match h3.send_request(&mut conn.quic, &fields, false) {
            Ok(id) => {
                let open = waiting.pop_front().expect("checked non-empty");
                conn.streams.insert(
                    id,
                    Stream {
                        recv: None,
                        send: Send::WtSession,
                        credit: None,
                        respond: None,
                        wt_open: Some(open.reply),
                        wt_session: true,
                        unsent: None,
                        head_request: false,
                        bounds: Bounds::default(),
                    },
                );
            }
            Err(
                h3::Error::StreamBlocked | h3::Error::TransportError(quiche::Error::StreamLimit),
            ) => return,
            Err(error) => {
                let open = waiting.pop_front().expect("checked non-empty");
                let _ = open
                    .reply
                    .try_send(Err(WtError::Connection(Error::H3(error))));
            }
        }
    }
}

/// Handles the connection's HTTP/3 events; `true` when the server sent
/// GOAWAY.
fn events(conn: &mut Conn, mailbox: &Sender<Command>) -> bool {
    let mut goaway = false;
    while let Some(h3) = conn.h3.as_mut() {
        let (id, event) = match h3.poll(&mut conn.quic) {
            Ok(event) => event,
            Err(h3::Error::Done) => break,
            Err(error) => {
                // H3Connection has closed the connection with the matching code.
                tracing::debug!(%error, "HTTP/3 connection error");
                break;
            }
        };
        match event {
            H3Event::Settings => {}
            H3Event::Headers { list, more_frames } => {
                headers(conn, mailbox, id, &list, more_frames);
            }
            H3Event::Data => {
                if conn.wt.is_session(id) {
                    if let Some(h3) = conn.h3.as_mut() {
                        conn.wt.on_connect_data(&mut conn.quic, h3, id);
                    }
                    if !conn.wt.is_session(id) {
                        conn.streams.remove(&id);
                    }
                } else {
                    conn.on_data(id);
                }
            }
            H3Event::Finished => {
                if conn.wt.is_session(id) {
                    conn.wt
                        .on_connect_ended(&mut conn.quic, conn.h3.as_mut(), id);
                    conn.streams.remove(&id);
                } else {
                    conn.on_finished(id);
                }
            }
            H3Event::Reset(reset) => {
                if conn.wt.is_session(id) {
                    conn.wt
                        .on_connect_ended(&mut conn.quic, conn.h3.as_mut(), id);
                    conn.streams.remove(&id);
                } else {
                    let error = if reset == code(WireErrorCode::RequestRejected) {
                        Error::RequestRejected
                    } else {
                        Error::StreamReset(reset)
                    };
                    conn.on_reset(id, &error);
                }
            }
            H3Event::GoAway(first_refused) => {
                tracing::debug!(first_refused, "server sent GOAWAY");
                conn.reject_from(first_refused);
                goaway = true;
            }
            H3Event::WtBidiStream {
                session_id,
                initial,
                fin,
            } => {
                if let Some(h3) = conn.h3.as_mut() {
                    conn.wt.on_incoming_stream(
                        conn.key,
                        mailbox,
                        &mut conn.quic,
                        h3,
                        IncomingWtStream {
                            session_id,
                            stream_id: id,
                            bidi: true,
                            initial,
                            fin,
                        },
                    );
                }
            }
            H3Event::WtUniStream {
                session_id,
                initial,
                fin,
            } => {
                if let Some(h3) = conn.h3.as_mut() {
                    conn.wt.on_incoming_stream(
                        conn.key,
                        mailbox,
                        &mut conn.quic,
                        h3,
                        IncomingWtStream {
                            session_id,
                            stream_id: id,
                            bidi: false,
                            initial,
                            fin,
                        },
                    );
                }
            }
        }
    }
    goaway
}

/// A response head, an interim response, or trailers.
fn headers(
    conn: &mut Conn,
    mailbox: &Sender<Command>,
    id: u64,
    list: &[Header],
    more_frames: bool,
) {
    let key = conn.stream_ref(id);
    let Some(stream) = conn.streams.get_mut(&id) else {
        return;
    };
    if let Some(wt_open) = stream.wt_open.take() {
        let (parts, _expected) = match fields::decode_response(list) {
            Ok(decoded) => decoded,
            Err(malformed) => {
                let _ = wt_open.try_send(Err(WtError::Connection(Error::Malformed(malformed))));
                conn.wt.reject_early(id, &mut conn.quic, conn.h3.as_mut());
                return conn.malformed(id, malformed);
            }
        };
        if parts.status.is_informational() {
            stream.wt_open = Some(wt_open);
            return;
        }
        if parts.status.is_success() {
            let session = conn.wt.activate_session(conn.key, id, mailbox, &conn.quic);
            let _ = wt_open.try_send(Ok((Response::from_parts(parts, Body::empty()), session)));
            if !more_frames {
                conn.wt
                    .on_connect_ended(&mut conn.quic, conn.h3.as_mut(), id);
                conn.streams.remove(&id);
            }
        } else {
            let status = parts.status;
            conn.wt.reject_early(id, &mut conn.quic, conn.h3.as_mut());
            let _ = wt_open.try_send(Err(WtError::Rejected(status)));
            conn.streams.remove(&id);
            if let Some(h3) = conn.h3.as_mut() {
                h3.remove_stream(&mut conn.quic, id);
            }
        }
        return;
    }
    if stream.respond.is_none() {
        if stream.recv.is_some() {
            conn.on_trailers(id, list, more_frames);
        }
        return;
    }
    let (parts, expected) = match fields::decode_response(list) {
        Ok(decoded) => decoded,
        Err(malformed) => return conn.malformed(id, malformed),
    };
    if parts.status.is_informational() {
        tracing::trace!(stream = id, status = %parts.status, "interim response");
        return;
    }
    tracing::trace!(stream = id, status = %parts.status, "response");
    // A response to HEAD, a 204 and a 304 describe a body they do not carry.
    let bodiless = stream.head_request
        || parts.status == StatusCode::NO_CONTENT
        || parts.status == StatusCode::NOT_MODIFIED;
    let expected = expected.filter(|_| !bodiless);
    let body = if more_frames {
        let (frames, body) = body::incoming(key, mailbox.clone());
        let mut recv = Recv::new(frames, expected);
        recv.idle = stream.bounds.body_idle;
        stream.recv = Some(recv);
        body
    } else {
        Body::empty()
    };
    let respond = stream.respond.take().expect("checked above");
    respond.try_send(Ok(Response::from_parts(parts, body))).ok();
    if !more_frames && expected.is_some_and(|len| len > 0) {
        conn.malformed(id, crate::Malformed::ContentLengthMismatch);
        return;
    }
    conn.settle(id);
}

/// The handshake's outcome, shared between a connection and the handles to
/// it: set once, then the channel closes to wake whoever waits.
#[derive(Clone)]
struct Handshake {
    outcome: Arc<OnceLock<Result<(), Error>>>,
    done: Receiver<()>,
}

/// The connection's end of a [`Handshake`]. A connection dropped before it
/// reported fails it as closed.
struct Readiness {
    outcome: Arc<OnceLock<Result<(), Error>>>,
    done: Sender<()>,
}

impl Readiness {
    fn new() -> (Self, Handshake) {
        let outcome = Arc::new(OnceLock::new());
        let (done, waiting) = async_channel::bounded(1);
        (
            Self {
                outcome: outcome.clone(),
                done,
            },
            Handshake {
                outcome,
                done: waiting,
            },
        )
    }

    /// Records the outcome unless one was recorded already: the first is the
    /// handshake's.
    fn report(&self, outcome: Result<(), Error>) {
        if self.outcome.set(outcome).is_ok() {
            self.done.close();
        }
    }
}

impl Drop for Readiness {
    fn drop(&mut self) {
        self.report(Err(Error::ConnectionClosed));
    }
}
