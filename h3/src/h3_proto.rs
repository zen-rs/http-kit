//! HTTP/3 and WebTransport-over-HTTP/3 framing over `quiche::Connection`.
//!
//! `quiche::h3::Connection` consumes every readable QUIC stream on a
//! connection, draining unknown unidirectional stream types (`0x54`) and
//! misparsing length-less bidirectional `WEBTRANSPORT_STREAM` headers (`0x41`).
//! Driving HTTP/3 framing directly over `quiche::Connection` (reusing
//! `quiche::h3::qpack` for static-table header compression) lets regular HTTP/3
//! requests and WebTransport sessions share one QUIC connection and UDP port.

use std::collections::{HashMap, HashSet, VecDeque};

use bytes::{Buf as _, Bytes, BytesMut};
use http_kit::wt::{
    SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_ENABLE_WEBTRANSPORT, SETTINGS_H3_DATAGRAM,
    SETTINGS_MAX_FIELD_SECTION_SIZE, SETTINGS_QPACK_BLOCKED_STREAMS,
    SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_WEBTRANSPORT_MAX_SESSIONS,
    WEBTRANSPORT_BI_STREAM_FRAME_TYPE, WEBTRANSPORT_UNI_STREAM_TYPE, WireError, decode_varint,
    encode_varint, varint_len,
};
use quiche::{
    Shutdown,
    h3::{self, Header, NameValue as _, WireErrorCode, qpack},
};

use crate::config::H3Settings;

/// HTTP/3 frame types (RFC 9114 §7.2).
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_CANCEL_PUSH: u64 = 0x03;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_PUSH_PROMISE: u64 = 0x05;
const FRAME_GOAWAY: u64 = 0x07;
const FRAME_MAX_PUSH_ID: u64 = 0x0d;

/// HTTP/3 unidirectional stream types (RFC 9114 §6.2).
const UNI_STREAM_CONTROL: u64 = 0x00;
const UNI_STREAM_PUSH: u64 = 0x01;
const UNI_STREAM_QPACK_ENCODER: u64 = 0x02;
const UNI_STREAM_QPACK_DECODER: u64 = 0x03;

/// Hard cap on a single SETTINGS frame payload to bound control-stream memory.
const MAX_SETTINGS_PAYLOAD: usize = 16 * 1024;

/// HTTP/3 and WebTransport settings received from the peer.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PeerSettings {
    pub(crate) received: bool,
    pub(crate) max_field_section_size: Option<u64>,
    pub(crate) enable_connect_protocol: bool,
    pub(crate) h3_datagram: bool,
    pub(crate) webtransport_max_sessions: u64,
}

impl PeerSettings {
    /// Whether the peer advertised all capabilities required for WebTransport.
    pub(crate) const fn supports_webtransport(&self) -> bool {
        self.received
            && self.enable_connect_protocol
            && self.h3_datagram
            && self.webtransport_max_sessions > 0
    }
}

/// An event surfaced by [`H3Connection::poll`].
pub(crate) enum H3Event {
    /// The peer's `SETTINGS` frame arrived on its control stream.
    Settings,
    /// A `HEADERS` frame on an HTTP/3 request/response stream.
    Headers {
        list: Vec<Header>,
        more_frames: bool,
    },
    /// A `DATA` frame has payload available to read via [`H3Connection::recv_body_buf`].
    Data,
    /// The peer finished the HTTP/3 stream (`FIN`).
    Finished,
    /// The peer reset the HTTP/3 stream with `code`.
    Reset(u64),
    /// The peer sent `GOAWAY` with stream identifier `id`.
    GoAway(u64),
    /// The peer opened a WebTransport bidirectional stream for `session_id`.
    /// Ownership of `stream_id` transfers out of [`H3Connection`].
    WtBidiStream {
        session_id: u64,
        initial: Bytes,
        fin: bool,
    },
    /// The peer opened a WebTransport unidirectional stream for `session_id`.
    /// Ownership of `stream_id` transfers out of [`H3Connection`].
    WtUniStream {
        session_id: u64,
        initial: Bytes,
        fin: bool,
    },
}

/// State of a unidirectional peer stream still handled by HTTP/3.
struct UniStream {
    buf: BytesMut,
    state: UniState,
    fin: bool,
}

enum UniState {
    StreamType,
    Control {
        settings_received: bool,
        frame: FrameParse,
    },
    Qpack,
    WtSessionId,
    Drain,
}

/// State of a bidirectional HTTP/3 stream.
struct BidiStream {
    buf: BytesMut,
    state: BidiState,
    fin: bool,
    fin_emitted: bool,
    data_emitted: bool,
}

enum BidiState {
    /// Brand-new peer-initiated bidirectional stream: first varint may be
    /// `0x41` (`WEBTRANSPORT_STREAM`, no length) or an HTTP/3 frame type.
    InitialFrameType,
    /// Saw `0x41`; waiting for `session_id` varint.
    WtSessionId,
    /// Normal HTTP/3 stream reading frames.
    Frame(FrameParse),
    /// Currently inside an HTTP/3 `DATA` frame with `remaining` bytes left.
    Data { remaining: u64 },
}

enum FrameParse {
    Type,
    Length { frame_type: u64 },
    Payload { frame_type: u64, len: usize },
    Skip { remaining: u64 },
}

/// Scratch buffer size for reading from QUIC streams into parser state.
const PARSE_CHUNK: usize = 16 * 1024;

/// HTTP/3 + WebTransport framing state machine on one `quiche::Connection`.
pub(crate) struct H3Connection {
    is_server: bool,
    local_settings: H3Settings,
    peer_settings: PeerSettings,
    local_control_stream_id: u64,
    peer_control_stream_id: Option<u64>,
    peer_qpack_encoder_id: Option<u64>,
    peer_qpack_decoder_id: Option<u64>,
    peer_goaway_id: Option<u64>,
    next_bidi_id: u64,
    next_uni_id: u64,
    qpack_encoder: qpack::Encoder,
    qpack_decoder: qpack::Decoder,
    uni_streams: HashMap<u64, UniStream>,
    bidi_streams: HashMap<u64, BidiStream>,
    /// Streams handed over to WebTransport; skipped by HTTP/3 polling.
    wt_streams: HashSet<u64>,
    /// Bidirectional streams discarded locally before the peer's read half
    /// finished; remaining bytes are drained and ignored instead of re-parsed.
    discarded_streams: HashSet<u64>,
    /// Buffered outgoing bytes for control/header frames that could not be
    /// accepted in a single `stream_send`.
    pending_writes: HashMap<u64, (Bytes, bool)>,
    pending_events: VecDeque<(u64, H3Event)>,
}

impl H3Connection {
    /// Initializes HTTP/3 on an established QUIC connection by opening the
    /// local control and QPACK unidirectional streams and queueing `SETTINGS`.
    pub(crate) fn with_transport(
        quic: &mut quiche::Connection,
        settings: H3Settings,
    ) -> Result<Self, h3::Error> {
        let is_server = quic.is_server();
        let (control_id, qpack_enc_id, qpack_dec_id, next_bidi_id, next_uni_id) = if is_server {
            (3, 7, 11, 1, 15)
        } else {
            (2, 6, 10, 0, 14)
        };

        let mut engine = Self {
            is_server,
            local_settings: settings,
            peer_settings: PeerSettings::default(),
            local_control_stream_id: control_id,
            peer_control_stream_id: None,
            peer_qpack_encoder_id: None,
            peer_qpack_decoder_id: None,
            peer_goaway_id: None,
            next_bidi_id,
            next_uni_id,
            qpack_encoder: qpack::Encoder::new(),
            qpack_decoder: qpack::Decoder::new(),
            uni_streams: HashMap::new(),
            bidi_streams: HashMap::new(),
            wt_streams: HashSet::new(),
            discarded_streams: HashSet::new(),
            pending_writes: HashMap::new(),
            pending_events: VecDeque::new(),
        };

        // Control stream header + SETTINGS frame.
        let mut control = BytesMut::with_capacity(64);
        encode_varint(UNI_STREAM_CONTROL, &mut control).expect("small varint");
        let mut settings_payload = BytesMut::with_capacity(48);
        let pairs: &[(u64, u64)] = if settings.webtransport_max_sessions > 0 {
            &[
                (
                    SETTINGS_MAX_FIELD_SECTION_SIZE,
                    settings.max_field_section_size,
                ),
                (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0),
                (SETTINGS_QPACK_BLOCKED_STREAMS, 0),
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                (SETTINGS_H3_DATAGRAM, 1),
                (SETTINGS_ENABLE_WEBTRANSPORT, 1),
                (
                    SETTINGS_WEBTRANSPORT_MAX_SESSIONS,
                    settings.webtransport_max_sessions,
                ),
            ]
        } else {
            &[
                (
                    SETTINGS_MAX_FIELD_SECTION_SIZE,
                    settings.max_field_section_size,
                ),
                (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0),
                (SETTINGS_QPACK_BLOCKED_STREAMS, 0),
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                (SETTINGS_H3_DATAGRAM, 1),
            ]
        };
        for &(id, value) in pairs {
            encode_varint(id, &mut settings_payload).expect("setting id");
            encode_varint(value, &mut settings_payload).expect("setting value");
        }
        encode_varint(FRAME_SETTINGS, &mut control).expect("frame type");
        encode_varint(settings_payload.len() as u64, &mut control).expect("frame len");
        control.extend_from_slice(&settings_payload);
        engine.queue_write(quic, control_id, control.freeze(), false)?;

        // QPACK encoder and decoder unidirectional stream type headers.
        let mut enc_hdr = BytesMut::with_capacity(1);
        encode_varint(UNI_STREAM_QPACK_ENCODER, &mut enc_hdr).expect("small varint");
        engine.queue_write(quic, qpack_enc_id, enc_hdr.freeze(), false)?;

        let mut dec_hdr = BytesMut::with_capacity(1);
        encode_varint(UNI_STREAM_QPACK_DECODER, &mut dec_hdr).expect("small varint");
        engine.queue_write(quic, qpack_dec_id, dec_hdr.freeze(), false)?;

        Ok(engine)
    }

    /// Returns the peer's negotiated HTTP/3 and WebTransport settings.
    pub(crate) const fn peer_settings(&self) -> PeerSettings {
        self.peer_settings
    }

    /// Allocates a locally-initiated bidirectional QUIC stream ID for a
    /// WebTransport stream and registers it so HTTP/3 polling ignores it.
    pub(crate) fn allocate_wt_bidi(
        &mut self,
        quic: &mut quiche::Connection,
    ) -> Result<u64, quiche::Error> {
        let id = self.next_bidi_id;
        // Touch the stream in quiche so stream limits are checked immediately.
        quic.stream_send(id, b"", false)?;
        self.next_bidi_id += 4;
        self.wt_streams.insert(id);
        Ok(id)
    }

    /// Allocates a locally-initiated unidirectional QUIC stream ID for a
    /// WebTransport stream and registers it so HTTP/3 polling ignores it.
    pub(crate) fn allocate_wt_uni(
        &mut self,
        quic: &mut quiche::Connection,
    ) -> Result<u64, quiche::Error> {
        let id = self.next_uni_id;
        quic.stream_send(id, b"", false)?;
        self.next_uni_id += 4;
        self.wt_streams.insert(id);
        Ok(id)
    }

    /// Stops tracking a closed WebTransport stream ID.
    pub(crate) fn release_wt_stream(&mut self, id: u64) {
        self.wt_streams.remove(&id);
    }

    /// Flushes any pending control or header writes on `stream_id`.
    pub(crate) fn flush_write(&mut self, quic: &mut quiche::Connection, stream_id: u64) {
        let Some((mut buf, fin)) = self.pending_writes.remove(&stream_id) else {
            return;
        };
        match quic.stream_send(stream_id, &buf, fin) {
            Ok(written) => {
                if written < buf.len() {
                    buf.advance(written);
                    self.pending_writes.insert(stream_id, (buf, fin));
                    let _ = quic.stream_writable(stream_id, 1);
                }
            }
            Err(quiche::Error::Done) => {
                self.pending_writes.insert(stream_id, (buf, fin));
                let _ = quic.stream_writable(stream_id, 1);
            }
            Err(_) => {}
        }
    }

    /// Opens a new client request stream and writes its `HEADERS` frame.
    pub(crate) fn send_request(
        &mut self,
        quic: &mut quiche::Connection,
        headers: &[Header],
        fin: bool,
    ) -> Result<u64, h3::Error> {
        if self.peer_goaway_id.is_some() {
            return Err(h3::Error::FrameUnexpected);
        }
        let frame = self.encode_headers_frame(headers)?;
        let id = self.next_bidi_id;
        // Materialize the QUIC stream state first so `stream_capacity` works,
        // matching `quiche::h3::Connection::send_request`.
        if let Err(error) = quic.stream_send(id, b"", false) {
            if error == quiche::Error::Done {
                return Err(h3::Error::StreamBlocked);
            }
            return Err(h3::Error::TransportError(error));
        }
        match quic.stream_capacity(id) {
            Ok(cap) if cap >= frame.len() => {}
            Ok(_) => {
                let _ = quic.stream_writable(id, frame.len());
                return Err(h3::Error::StreamBlocked);
            }
            Err(quiche::Error::Done) => return Err(h3::Error::StreamBlocked),
            Err(error) => return Err(h3::Error::TransportError(error)),
        }
        let written = quic
            .stream_send(id, &frame, fin)
            .map_err(h3::Error::TransportError)?;
        self.next_bidi_id += 4;
        if written < frame.len() {
            self.pending_writes
                .insert(id, (frame.slice(written..), fin));
            let _ = quic.stream_writable(id, 1);
        }
        self.bidi_streams.insert(
            id,
            BidiStream {
                buf: BytesMut::new(),
                state: BidiState::Frame(FrameParse::Type),
                fin: false,
                fin_emitted: false,
                data_emitted: false,
            },
        );
        Ok(id)
    }

    /// Writes a `HEADERS` frame (response head or trailers) on `stream_id`.
    pub(crate) fn send_headers(
        &mut self,
        quic: &mut quiche::Connection,
        stream_id: u64,
        headers: &[Header],
        fin: bool,
    ) -> Result<(), h3::Error> {
        if self.pending_writes.contains_key(&stream_id) {
            return Err(h3::Error::StreamBlocked);
        }
        let frame = self.encode_headers_frame(headers)?;
        match quic.stream_capacity(stream_id) {
            Ok(cap) if cap >= frame.len() => {}
            Ok(_) => {
                let _ = quic.stream_writable(stream_id, frame.len());
                return Err(h3::Error::StreamBlocked);
            }
            Err(quiche::Error::Done) => return Err(h3::Error::StreamBlocked),
            Err(error) => return Err(h3::Error::TransportError(error)),
        }
        let written = quic
            .stream_send(stream_id, &frame, fin)
            .map_err(h3::Error::TransportError)?;
        if written < frame.len() {
            self.pending_writes
                .insert(stream_id, (frame.slice(written..), fin));
            let _ = quic.stream_writable(stream_id, 1);
        }
        Ok(())
    }

    /// Writes an HTTP/3 `DATA` frame (or empty FIN) on `stream_id`.
    pub(crate) fn send_body(
        &mut self,
        quic: &mut quiche::Connection,
        stream_id: u64,
        body: &[u8],
        fin: bool,
    ) -> Result<usize, h3::Error> {
        if self.pending_writes.contains_key(&stream_id) {
            self.flush_write(quic, stream_id);
            if self.pending_writes.contains_key(&stream_id) {
                return Err(h3::Error::Done);
            }
        }
        if body.is_empty() {
            if !fin {
                return Ok(0);
            }
            return match quic.stream_send(stream_id, b"", true) {
                Ok(_) => Ok(0),
                Err(quiche::Error::Done) => Err(h3::Error::Done),
                Err(error) => Err(h3::Error::TransportError(error)),
            };
        }
        let cap = match quic.stream_capacity(stream_id) {
            Ok(cap) => cap,
            Err(quiche::Error::Done) => return Err(h3::Error::Done),
            Err(error) => return Err(h3::Error::TransportError(error)),
        };
        // Worst-case DATA frame header is 1 byte type + 8 bytes varint length.
        let max_payload = body.len().min(cap);
        let len_bytes = varint_len(max_payload as u64).unwrap_or(8);
        let overhead = 1 + len_bytes;
        if cap <= overhead {
            let _ = quic.stream_writable(stream_id, overhead + 1);
            return Err(h3::Error::Done);
        }
        let payload_len = body.len().min(cap - overhead);
        let actual_fin = fin && payload_len == body.len();
        let mut header = BytesMut::with_capacity(9);
        encode_varint(FRAME_DATA, &mut header).expect("small varint");
        encode_varint(payload_len as u64, &mut header).expect("payload len");
        let hdr_written = quic
            .stream_send(stream_id, &header, false)
            .map_err(h3::Error::TransportError)?;
        if hdr_written != header.len() {
            return Err(h3::Error::InternalError);
        }
        let written = quic
            .stream_send(stream_id, &body[..payload_len], actual_fin)
            .map_err(h3::Error::TransportError)?;
        if written != payload_len {
            return Err(h3::Error::InternalError);
        }
        if written < body.len() {
            let _ = quic.stream_writable(stream_id, overhead + 1);
        }
        Ok(written)
    }

    /// Sends an HTTP/3 `GOAWAY` frame naming `id` on the local control stream.
    pub(crate) fn send_goaway(
        &mut self,
        quic: &mut quiche::Connection,
        id: u64,
    ) -> Result<(), h3::Error> {
        let mut buf = BytesMut::with_capacity(16);
        let id_len = varint_len(id).map_err(|_| h3::Error::IdError)?;
        encode_varint(FRAME_GOAWAY, &mut buf).expect("frame type");
        encode_varint(id_len as u64, &mut buf).expect("frame len");
        encode_varint(id, &mut buf).expect("goaway id");
        self.queue_write(quic, self.local_control_stream_id, buf.freeze(), false)
    }

    /// Reads up to `max_len` bytes of HTTP/3 `DATA` payload for `stream_id`
    /// into `out`.
    pub(crate) fn recv_body_buf(
        &mut self,
        quic: &mut quiche::Connection,
        stream_id: u64,
        out: &mut BytesMut,
        max_len: usize,
    ) -> Result<usize, h3::Error> {
        let Some(stream) = self.bidi_streams.get_mut(&stream_id) else {
            return Err(h3::Error::Done);
        };
        let BidiState::Data { remaining } = &mut stream.state else {
            return Err(h3::Error::Done);
        };
        let want = max_len.min(usize::try_from(*remaining).unwrap_or(usize::MAX));
        if want == 0 {
            stream.state = BidiState::Frame(FrameParse::Type);
            stream.data_emitted = false;
            return Err(h3::Error::Done);
        }
        // Serve any bytes already buffered ahead of the DATA frame first.
        if !stream.buf.is_empty() {
            let take = want.min(stream.buf.len());
            out.extend_from_slice(&stream.buf.split_to(take));
            *remaining -= take as u64;
            if *remaining == 0 {
                stream.state = BidiState::Frame(FrameParse::Type);
                stream.data_emitted = false;
            }
            return Ok(take);
        }
        if stream.fin {
            close_h3(quic, WireErrorCode::FrameError, b"truncated DATA frame");
            return Err(h3::Error::FrameError);
        }
        // Read directly from QUIC into `out`.
        let start = out.len();
        out.resize(start + want, 0);
        match quic.stream_recv(stream_id, &mut out[start..start + want]) {
            Ok((read, fin)) => {
                out.truncate(start + read);
                *remaining -= read as u64;
                if fin {
                    stream.fin = true;
                    if *remaining > 0 {
                        close_h3(quic, WireErrorCode::FrameError, b"truncated DATA frame");
                        return Err(h3::Error::FrameError);
                    }
                }
                if *remaining == 0 {
                    stream.state = BidiState::Frame(FrameParse::Type);
                    stream.data_emitted = false;
                }
                if read == 0 {
                    stream.data_emitted = false;
                    return Err(h3::Error::Done);
                }
                Ok(read)
            }
            Err(quiche::Error::Done) => {
                out.truncate(start);
                stream.data_emitted = false;
                Err(h3::Error::Done)
            }
            Err(error) => {
                out.truncate(start);
                Err(h3::Error::TransportError(error))
            }
        }
    }

    /// Forgets HTTP/3 parser state for a finished/failed bidirectional stream,
    /// draining any already-buffered bytes so `quic.readable()` does not
    /// re-introduce the stream as a fresh request/response stream.
    pub(crate) fn remove_stream(&mut self, quic: &mut quiche::Connection, stream_id: u64) {
        let was_fin = self.bidi_streams.remove(&stream_id).is_some_and(|s| s.fin);
        self.pending_writes.remove(&stream_id);
        if was_fin || drain_discarded(quic, stream_id) {
            self.discarded_streams.remove(&stream_id);
        } else {
            self.discarded_streams.insert(stream_id);
        }
    }

    /// Polls the next HTTP/3 or WebTransport-classification event from `quic`.
    pub(crate) fn poll(
        &mut self,
        quic: &mut quiche::Connection,
    ) -> Result<(u64, H3Event), h3::Error> {
        if let Some(event) = self.pending_events.pop_front() {
            return Ok(event);
        }
        if quic.local_error().is_some() {
            return Err(h3::Error::Done);
        }

        // First service control stream if known.
        if let Some(ctrl_id) = self.peer_control_stream_id {
            self.poll_uni_stream(quic, ctrl_id)?;
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(event);
            }
        }

        // Collect readable stream IDs (skipping streams already owned by WebTransport).
        let readable: Vec<u64> = quic
            .readable()
            .filter(|id| !self.wt_streams.contains(id))
            .collect();

        for stream_id in readable {
            if self.discarded_streams.contains(&stream_id) {
                if drain_discarded(quic, stream_id) {
                    self.discarded_streams.remove(&stream_id);
                }
                continue;
            }
            if is_uni(stream_id) {
                self.poll_uni_stream(quic, stream_id)?;
            } else {
                self.poll_bidi_stream(quic, stream_id)?;
            }
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(event);
            }
        }

        // Also check any bidi streams that have buffered bytes or pending FIN.
        let buffered_ids: Vec<u64> = self
            .bidi_streams
            .iter()
            .filter(|(_, s)| {
                !matches!(s.state, BidiState::Data { .. })
                    && (!s.buf.is_empty() || (s.fin && !s.fin_emitted))
            })
            .map(|(&id, _)| id)
            .collect();
        for stream_id in buffered_ids {
            self.poll_bidi_stream(quic, stream_id)?;
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(event);
            }
        }

        Err(h3::Error::Done)
    }

    fn poll_uni_stream(
        &mut self,
        quic: &mut quiche::Connection,
        stream_id: u64,
    ) -> Result<(), h3::Error> {
        // Only peer-initiated unidirectional streams can be read.
        self.uni_streams
            .entry(stream_id)
            .or_insert_with(|| UniStream {
                buf: BytesMut::new(),
                state: UniState::StreamType,
                fin: false,
            });

        loop {
            let Some(stream) = self.uni_streams.get_mut(&stream_id) else {
                return Ok(());
            };
            match &mut stream.state {
                UniState::StreamType => {
                    read_varint_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                    match decode_varint(&stream.buf) {
                        Ok((ty, n)) => {
                            stream.buf.advance(n);
                            match ty {
                                UNI_STREAM_CONTROL => {
                                    if self.peer_control_stream_id.is_some() {
                                        close_h3(
                                            quic,
                                            WireErrorCode::StreamCreationError,
                                            b"duplicate control stream",
                                        );
                                        return Err(h3::Error::StreamCreationError);
                                    }
                                    self.peer_control_stream_id = Some(stream_id);
                                    stream.state = UniState::Control {
                                        settings_received: false,
                                        frame: FrameParse::Type,
                                    };
                                }
                                UNI_STREAM_QPACK_ENCODER => {
                                    if self.peer_qpack_encoder_id.is_some() {
                                        close_h3(
                                            quic,
                                            WireErrorCode::StreamCreationError,
                                            b"duplicate QPACK encoder stream",
                                        );
                                        return Err(h3::Error::StreamCreationError);
                                    }
                                    self.peer_qpack_encoder_id = Some(stream_id);
                                    stream.state = UniState::Qpack;
                                }
                                UNI_STREAM_QPACK_DECODER => {
                                    if self.peer_qpack_decoder_id.is_some() {
                                        close_h3(
                                            quic,
                                            WireErrorCode::StreamCreationError,
                                            b"duplicate QPACK decoder stream",
                                        );
                                        return Err(h3::Error::StreamCreationError);
                                    }
                                    self.peer_qpack_decoder_id = Some(stream_id);
                                    stream.state = UniState::Qpack;
                                }
                                UNI_STREAM_PUSH => {
                                    let code = if self.is_server {
                                        WireErrorCode::StreamCreationError
                                    } else {
                                        WireErrorCode::IdError
                                    };
                                    close_h3(quic, code, b"unexpected push stream");
                                    return Err(h3::Error::StreamCreationError);
                                }
                                WEBTRANSPORT_UNI_STREAM_TYPE => {
                                    stream.state = UniState::WtSessionId;
                                }
                                _ => {
                                    stream.state = UniState::Drain;
                                }
                            }
                        }
                        Err(WireError::UnexpectedEof) => {
                            if stream.fin {
                                self.uni_streams.remove(&stream_id);
                            }
                            return Ok(());
                        }
                        Err(_) => {
                            close_h3(quic, WireErrorCode::FrameError, b"bad uni stream type");
                            return Err(h3::Error::FrameError);
                        }
                    }
                }
                UniState::WtSessionId => {
                    read_varint_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                    match decode_varint(&stream.buf) {
                        Ok((session_id, n)) => {
                            stream.buf.advance(n);
                            let taken = self.uni_streams.remove(&stream_id).expect("present");
                            self.wt_streams.insert(stream_id);
                            self.pending_events.push_back((
                                stream_id,
                                H3Event::WtUniStream {
                                    session_id,
                                    initial: taken.buf.freeze(),
                                    fin: taken.fin,
                                },
                            ));
                            return Ok(());
                        }
                        Err(WireError::UnexpectedEof) => {
                            if stream.fin {
                                let _ = quic.stream_shutdown(
                                    stream_id,
                                    Shutdown::Read,
                                    WireErrorCode::FrameError as u64,
                                );
                                self.uni_streams.remove(&stream_id);
                            }
                            return Ok(());
                        }
                        Err(_) => {
                            close_h3(quic, WireErrorCode::FrameError, b"bad WT uni session id");
                            return Err(h3::Error::FrameError);
                        }
                    }
                }
                UniState::Qpack => {
                    read_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                    stream.buf.clear();
                    if stream.fin {
                        close_h3(
                            quic,
                            WireErrorCode::ClosedCriticalStream,
                            b"QPACK stream closed",
                        );
                        return Err(h3::Error::ClosedCriticalStream);
                    }
                    return Ok(());
                }
                UniState::Drain => {
                    read_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                    stream.buf.clear();
                    if stream.fin {
                        self.uni_streams.remove(&stream_id);
                    }
                    return Ok(());
                }
                UniState::Control {
                    settings_received,
                    frame,
                } => {
                    read_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                    if stream.fin && stream.buf.is_empty() {
                        close_h3(
                            quic,
                            WireErrorCode::ClosedCriticalStream,
                            b"control stream closed",
                        );
                        return Err(h3::Error::ClosedCriticalStream);
                    }
                    match parse_control_step(&mut stream.buf, frame, *settings_received) {
                        Ok(ControlStep::NeedMore) => {
                            if stream.fin {
                                close_h3(
                                    quic,
                                    WireErrorCode::ClosedCriticalStream,
                                    b"control stream closed",
                                );
                                return Err(h3::Error::ClosedCriticalStream);
                            }
                            return Ok(());
                        }
                        Ok(ControlStep::Progress) => {}
                        Ok(ControlStep::Frame(frame_type, payload)) => {
                            match frame_type {
                                FRAME_SETTINGS => {
                                    *settings_received = true;
                                    self.apply_peer_settings(quic, &payload)?;
                                    self.pending_events
                                        .push_back((stream_id, H3Event::Settings));
                                    return Ok(());
                                }
                                FRAME_GOAWAY => {
                                    let (goaway_id, consumed) = decode_varint(&payload)
                                        .map_err(|_| h3::Error::FrameError)?;
                                    if consumed != payload.len() {
                                        close_h3(
                                            quic,
                                            WireErrorCode::FrameError,
                                            b"trailing bytes in GOAWAY",
                                        );
                                        return Err(h3::Error::FrameError);
                                    }
                                    self.peer_goaway_id = Some(goaway_id);
                                    self.pending_events
                                        .push_back((goaway_id, H3Event::GoAway(goaway_id)));
                                    return Ok(());
                                }
                                _ => {
                                    // MAX_PUSH_ID / CANCEL_PUSH / PRIORITY_UPDATE / unknown.
                                }
                            }
                        }
                        Err(code) => {
                            close_h3(quic, code, b"control stream protocol error");
                            return Err(wire_to_h3_error(code));
                        }
                    }
                }
            }
        }
    }

    fn poll_bidi_stream(
        &mut self,
        quic: &mut quiche::Connection,
        stream_id: u64,
    ) -> Result<(), h3::Error> {
        let is_peer_initiated = (stream_id & 0x01) != u64::from(self.is_server);
        let stream = self
            .bidi_streams
            .entry(stream_id)
            .or_insert_with(|| BidiStream {
                buf: BytesMut::new(),
                state: if is_peer_initiated {
                    BidiState::InitialFrameType
                } else {
                    BidiState::Frame(FrameParse::Type)
                },
                fin: false,
                fin_emitted: false,
                data_emitted: false,
            });
        if matches!(stream.state, BidiState::Data { .. }) {
            if !stream.data_emitted {
                stream.data_emitted = true;
                self.pending_events.push_back((stream_id, H3Event::Data));
            }
            return Ok(());
        }
        match self.advance_bidi(quic, stream_id) {
            Ok(()) => Ok(()),
            Err(h3::Error::TransportError(quiche::Error::StreamReset(code))) => {
                self.bidi_streams.remove(&stream_id);
                self.pending_writes.remove(&stream_id);
                self.pending_events
                    .push_back((stream_id, H3Event::Reset(code)));
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn advance_bidi(
        &mut self,
        quic: &mut quiche::Connection,
        stream_id: u64,
    ) -> Result<(), h3::Error> {
        loop {
            let Some(stream) = self.bidi_streams.get_mut(&stream_id) else {
                return Ok(());
            };
            match &mut stream.state {
                BidiState::InitialFrameType => {
                    read_varint_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                    match decode_varint(&stream.buf) {
                        Ok((ty, n)) => {
                            stream.buf.advance(n);
                            if ty == WEBTRANSPORT_BI_STREAM_FRAME_TYPE {
                                stream.state = BidiState::WtSessionId;
                            } else {
                                stream.state =
                                    BidiState::Frame(FrameParse::Length { frame_type: ty });
                            }
                        }
                        Err(WireError::UnexpectedEof) => {
                            if stream.fin && !stream.fin_emitted {
                                stream.fin_emitted = true;
                                self.pending_events
                                    .push_back((stream_id, H3Event::Finished));
                            }
                            return Ok(());
                        }
                        Err(_) => {
                            close_h3(quic, WireErrorCode::FrameError, b"bad frame type");
                            return Err(h3::Error::FrameError);
                        }
                    }
                }
                BidiState::WtSessionId => {
                    read_varint_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                    match decode_varint(&stream.buf) {
                        Ok((session_id, n)) => {
                            stream.buf.advance(n);
                            let taken = self.bidi_streams.remove(&stream_id).expect("present");
                            self.wt_streams.insert(stream_id);
                            self.pending_events.push_back((
                                stream_id,
                                H3Event::WtBidiStream {
                                    session_id,
                                    initial: taken.buf.freeze(),
                                    fin: taken.fin,
                                },
                            ));
                            return Ok(());
                        }
                        Err(WireError::UnexpectedEof) => {
                            if stream.fin {
                                let _ = quic.stream_shutdown(
                                    stream_id,
                                    Shutdown::Read,
                                    WireErrorCode::FrameError as u64,
                                );
                                self.bidi_streams.remove(&stream_id);
                            }
                            return Ok(());
                        }
                        Err(_) => {
                            close_h3(quic, WireErrorCode::FrameError, b"bad WT bi session id");
                            return Err(h3::Error::FrameError);
                        }
                    }
                }
                BidiState::Data { .. } => {
                    if !stream.data_emitted {
                        stream.data_emitted = true;
                        self.pending_events.push_back((stream_id, H3Event::Data));
                    }
                    return Ok(());
                }
                BidiState::Frame(parse) => match parse {
                    FrameParse::Type => {
                        read_varint_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                        match decode_varint(&stream.buf) {
                            Ok((frame_type, n)) => {
                                stream.buf.advance(n);
                                *parse = FrameParse::Length { frame_type };
                            }
                            Err(WireError::UnexpectedEof) => {
                                if stream.fin && !stream.fin_emitted {
                                    if !stream.buf.is_empty() {
                                        close_h3(
                                            quic,
                                            WireErrorCode::FrameError,
                                            b"truncated frame type",
                                        );
                                        return Err(h3::Error::FrameError);
                                    }
                                    stream.fin_emitted = true;
                                    self.pending_events
                                        .push_back((stream_id, H3Event::Finished));
                                }
                                return Ok(());
                            }
                            Err(_) => {
                                close_h3(quic, WireErrorCode::FrameError, b"bad frame type");
                                return Err(h3::Error::FrameError);
                            }
                        }
                    }
                    FrameParse::Length { frame_type } => {
                        let frame_type = *frame_type;
                        read_varint_into(quic, stream_id, &mut stream.buf, &mut stream.fin)?;
                        match decode_varint(&stream.buf) {
                            Ok((len, n)) => {
                                stream.buf.advance(n);
                                match frame_type {
                                    FRAME_SETTINGS | FRAME_GOAWAY | FRAME_MAX_PUSH_ID
                                    | FRAME_CANCEL_PUSH => {
                                        close_h3(
                                            quic,
                                            WireErrorCode::FrameUnexpected,
                                            b"control frame on request stream",
                                        );
                                        return Err(h3::Error::FrameUnexpected);
                                    }
                                    FRAME_DATA => {
                                        if len == 0 {
                                            *parse = FrameParse::Type;
                                        } else {
                                            stream.state = BidiState::Data { remaining: len };
                                            stream.data_emitted = true;
                                            self.pending_events
                                                .push_back((stream_id, H3Event::Data));
                                            return Ok(());
                                        }
                                    }
                                    FRAME_HEADERS => {
                                        let max_wire =
                                            self.local_settings.max_field_section_size as usize;
                                        let payload_len =
                                            usize::try_from(len).unwrap_or(usize::MAX);
                                        if payload_len > max_wire.saturating_mul(2).max(64 * 1024) {
                                            close_h3(
                                                quic,
                                                WireErrorCode::ExcessiveLoad,
                                                b"HEADERS frame too large",
                                            );
                                            return Err(h3::Error::ExcessiveLoad);
                                        }
                                        *parse = FrameParse::Payload {
                                            frame_type,
                                            len: payload_len,
                                        };
                                    }
                                    _ => {
                                        *parse = FrameParse::Skip { remaining: len };
                                    }
                                }
                            }
                            Err(WireError::UnexpectedEof) => {
                                if stream.fin {
                                    close_h3(
                                        quic,
                                        WireErrorCode::FrameError,
                                        b"truncated frame length",
                                    );
                                    return Err(h3::Error::FrameError);
                                }
                                return Ok(());
                            }
                            Err(_) => {
                                close_h3(quic, WireErrorCode::FrameError, b"bad frame length");
                                return Err(h3::Error::FrameError);
                            }
                        }
                    }
                    FrameParse::Payload { frame_type, len } => {
                        let frame_type = *frame_type;
                        let len = *len;
                        if stream.buf.len() < len {
                            let missing = len - stream.buf.len();
                            read_upto(quic, stream_id, &mut stream.buf, &mut stream.fin, missing)?;
                        }
                        if stream.buf.len() < len {
                            if stream.fin {
                                close_h3(
                                    quic,
                                    WireErrorCode::FrameError,
                                    b"truncated HEADERS frame",
                                );
                                return Err(h3::Error::FrameError);
                            }
                            return Ok(());
                        }
                        let payload = stream.buf.split_to(len);
                        *parse = FrameParse::Type;
                        let more_frames = !stream.fin || !stream.buf.is_empty();
                        if !more_frames {
                            stream.fin_emitted = true;
                        }
                        debug_assert_eq!(frame_type, FRAME_HEADERS);
                        let list = match self
                            .qpack_decoder
                            .decode(&payload, self.local_settings.max_field_section_size)
                        {
                            Ok(list) => list,
                            Err(qpack::Error::HeaderListTooLarge) => {
                                close_h3(
                                    quic,
                                    WireErrorCode::ExcessiveLoad,
                                    b"field section exceeds limit",
                                );
                                return Err(h3::Error::ExcessiveLoad);
                            }
                            Err(_) => {
                                // RFC 9204 §6: QPACK_DECOMPRESSION_FAILED = 0x200.
                                let _ = quic.close(true, 0x0200, b"QPACK decode failed");
                                return Err(h3::Error::QpackDecompressionFailed);
                            }
                        };
                        self.pending_events
                            .push_back((stream_id, H3Event::Headers { list, more_frames }));
                        return Ok(());
                    }
                    FrameParse::Skip { remaining } => {
                        if !stream.buf.is_empty() {
                            let take = usize::try_from(*remaining)
                                .unwrap_or(usize::MAX)
                                .min(stream.buf.len());
                            stream.buf.advance(take);
                            *remaining -= take as u64;
                        }
                        while *remaining > 0 && !stream.fin {
                            let want = usize::try_from(*remaining)
                                .unwrap_or(PARSE_CHUNK)
                                .min(PARSE_CHUNK);
                            let mut scratch = [0u8; PARSE_CHUNK];
                            match quic.stream_recv(stream_id, &mut scratch[..want]) {
                                Ok((n, is_fin)) => {
                                    *remaining -= n as u64;
                                    if is_fin {
                                        stream.fin = true;
                                    }
                                    if n == 0 {
                                        break;
                                    }
                                }
                                Err(quiche::Error::Done) => break,
                                Err(error) => return Err(h3::Error::TransportError(error)),
                            }
                        }
                        if *remaining == 0 {
                            *parse = FrameParse::Type;
                        } else {
                            if stream.fin {
                                close_h3(
                                    quic,
                                    WireErrorCode::FrameError,
                                    b"truncated unknown frame",
                                );
                                return Err(h3::Error::FrameError);
                            }
                            return Ok(());
                        }
                    }
                },
            }
        }
    }

    fn apply_peer_settings(
        &mut self,
        quic: &mut quiche::Connection,
        payload: &[u8],
    ) -> Result<(), h3::Error> {
        let mut cursor = payload;
        let mut seen = HashSet::new();
        while !cursor.is_empty() {
            let (id, n1) = decode_varint(cursor).map_err(|_| {
                close_h3(quic, WireErrorCode::FrameError, b"bad SETTINGS id");
                h3::Error::FrameError
            })?;
            cursor = &cursor[n1..];
            let (val, n2) = decode_varint(cursor).map_err(|_| {
                close_h3(quic, WireErrorCode::FrameError, b"bad SETTINGS value");
                h3::Error::FrameError
            })?;
            cursor = &cursor[n2..];
            if !seen.insert(id) {
                close_h3(quic, WireErrorCode::SettingsError, b"duplicate setting");
                return Err(h3::Error::SettingsError);
            }
            match id {
                SETTINGS_MAX_FIELD_SECTION_SIZE => {
                    self.peer_settings.max_field_section_size = Some(val);
                }
                SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                    if val > 1 {
                        close_h3(
                            quic,
                            WireErrorCode::SettingsError,
                            b"invalid ENABLE_CONNECT_PROTOCOL",
                        );
                        return Err(h3::Error::SettingsError);
                    }
                    self.peer_settings.enable_connect_protocol = val == 1;
                }
                SETTINGS_H3_DATAGRAM => {
                    if val > 1 {
                        close_h3(quic, WireErrorCode::SettingsError, b"invalid H3_DATAGRAM");
                        return Err(h3::Error::SettingsError);
                    }
                    self.peer_settings.h3_datagram = val == 1;
                }
                SETTINGS_ENABLE_WEBTRANSPORT => {
                    if val > 1 {
                        close_h3(
                            quic,
                            WireErrorCode::SettingsError,
                            b"invalid ENABLE_WEBTRANSPORT",
                        );
                        return Err(h3::Error::SettingsError);
                    }
                    if val == 1 && self.peer_settings.webtransport_max_sessions == 0 {
                        self.peer_settings.webtransport_max_sessions = 1;
                    }
                }
                SETTINGS_WEBTRANSPORT_MAX_SESSIONS => {
                    self.peer_settings.webtransport_max_sessions = val;
                }
                _ => {}
            }
        }
        self.peer_settings.received = true;
        Ok(())
    }

    fn encode_headers_frame(&mut self, headers: &[Header]) -> Result<Bytes, h3::Error> {
        let mut cap = headers
            .iter()
            .map(|h| h.name().len() + h.value().len() + 4)
            .sum::<usize>()
            + 16;
        let encoded_len;
        let mut encoded;
        loop {
            encoded = vec![0u8; cap];
            match self.qpack_encoder.encode(headers, &mut encoded) {
                Ok(n) => {
                    encoded_len = n;
                    break;
                }
                Err(qpack::Error::BufferTooShort) => {
                    cap = cap.saturating_mul(2);
                }
                Err(_) => return Err(h3::Error::InternalError),
            }
        }
        let mut frame = BytesMut::with_capacity(9 + encoded_len);
        encode_varint(FRAME_HEADERS, &mut frame).expect("frame type");
        encode_varint(encoded_len as u64, &mut frame).expect("frame len");
        frame.extend_from_slice(&encoded[..encoded_len]);
        Ok(frame.freeze())
    }

    fn queue_write(
        &mut self,
        quic: &mut quiche::Connection,
        stream_id: u64,
        data: Bytes,
        fin: bool,
    ) -> Result<(), h3::Error> {
        if let Some((existing, _)) = self.pending_writes.get_mut(&stream_id) {
            let mut combined = BytesMut::with_capacity(existing.len() + data.len());
            combined.extend_from_slice(existing);
            combined.extend_from_slice(&data);
            *existing = combined.freeze();
            return Ok(());
        }
        match quic.stream_send(stream_id, &data, fin) {
            Ok(written) => {
                if written < data.len() {
                    self.pending_writes
                        .insert(stream_id, (data.slice(written..), fin));
                    let _ = quic.stream_writable(stream_id, 1);
                }
                Ok(())
            }
            Err(quiche::Error::Done) => {
                self.pending_writes.insert(stream_id, (data, fin));
                let _ = quic.stream_writable(stream_id, 1);
                Ok(())
            }
            Err(error) => Err(h3::Error::TransportError(error)),
        }
    }
}

enum ControlStep {
    NeedMore,
    Progress,
    Frame(u64, Bytes),
}

fn parse_control_step(
    buf: &mut BytesMut,
    frame: &mut FrameParse,
    settings_received: bool,
) -> Result<ControlStep, WireErrorCode> {
    match frame {
        FrameParse::Type => match decode_varint(buf) {
            Ok((frame_type, n)) => {
                buf.advance(n);
                if !settings_received && frame_type != FRAME_SETTINGS {
                    return Err(WireErrorCode::MissingSettings);
                }
                if settings_received && frame_type == FRAME_SETTINGS {
                    return Err(WireErrorCode::FrameUnexpected);
                }
                if matches!(frame_type, FRAME_DATA | FRAME_HEADERS | FRAME_PUSH_PROMISE) {
                    return Err(WireErrorCode::FrameUnexpected);
                }
                *frame = FrameParse::Length { frame_type };
                Ok(ControlStep::Progress)
            }
            Err(WireError::UnexpectedEof) => Ok(ControlStep::NeedMore),
            Err(_) => Err(WireErrorCode::FrameError),
        },
        FrameParse::Length { frame_type } => {
            let frame_type = *frame_type;
            match decode_varint(buf) {
                Ok((len, n)) => {
                    buf.advance(n);
                    if frame_type == FRAME_SETTINGS || frame_type == FRAME_GOAWAY {
                        let len = usize::try_from(len).unwrap_or(usize::MAX);
                        if len > MAX_SETTINGS_PAYLOAD {
                            return Err(WireErrorCode::ExcessiveLoad);
                        }
                        *frame = FrameParse::Payload { frame_type, len };
                    } else {
                        *frame = FrameParse::Skip { remaining: len };
                    }
                    Ok(ControlStep::Progress)
                }
                Err(WireError::UnexpectedEof) => Ok(ControlStep::NeedMore),
                Err(_) => Err(WireErrorCode::FrameError),
            }
        }
        FrameParse::Payload { frame_type, len } => {
            let frame_type = *frame_type;
            let len = *len;
            if buf.len() < len {
                return Ok(ControlStep::NeedMore);
            }
            let payload = buf.split_to(len).freeze();
            *frame = FrameParse::Type;
            Ok(ControlStep::Frame(frame_type, payload))
        }
        FrameParse::Skip { remaining } => {
            let take = usize::try_from(*remaining)
                .unwrap_or(usize::MAX)
                .min(buf.len());
            buf.advance(take);
            *remaining -= take as u64;
            if *remaining == 0 {
                *frame = FrameParse::Type;
                Ok(ControlStep::Progress)
            } else {
                Ok(ControlStep::NeedMore)
            }
        }
    }
}

fn read_upto(
    quic: &mut quiche::Connection,
    stream_id: u64,
    buf: &mut BytesMut,
    fin: &mut bool,
    mut want: usize,
) -> Result<(), h3::Error> {
    if *fin || want == 0 {
        return Ok(());
    }
    let mut scratch = [0u8; PARSE_CHUNK];
    while want > 0 {
        let cap = want.min(scratch.len());
        match quic.stream_recv(stream_id, &mut scratch[..cap]) {
            Ok((n, is_fin)) => {
                if n > 0 {
                    buf.extend_from_slice(&scratch[..n]);
                    want -= n;
                }
                if is_fin {
                    *fin = true;
                    return Ok(());
                }
                if n < cap {
                    return Ok(());
                }
            }
            Err(quiche::Error::Done) => return Ok(()),
            Err(error) => return Err(h3::Error::TransportError(error)),
        }
    }
    Ok(())
}

/// Reads just enough bytes from `quic` into `buf` to complete one QUIC varint,
/// leaving any following frame payload untouched in the QUIC receive buffer.
fn read_varint_into(
    quic: &mut quiche::Connection,
    stream_id: u64,
    buf: &mut BytesMut,
    fin: &mut bool,
) -> Result<(), h3::Error> {
    if buf.is_empty() {
        read_upto(quic, stream_id, buf, fin, 1)?;
    }
    if let Some(&first) = buf.first() {
        let width = 1usize << (first >> 6);
        if buf.len() < width {
            read_upto(quic, stream_id, buf, fin, width - buf.len())?;
        }
    }
    Ok(())
}

fn read_into(
    quic: &mut quiche::Connection,
    stream_id: u64,
    buf: &mut BytesMut,
    fin: &mut bool,
) -> Result<(), h3::Error> {
    read_upto(quic, stream_id, buf, fin, PARSE_CHUNK)
}

fn drain_discarded(quic: &mut quiche::Connection, stream_id: u64) -> bool {
    let mut scratch = [0u8; PARSE_CHUNK];
    loop {
        match quic.stream_recv(stream_id, &mut scratch) {
            Ok((_, true)) => return true,
            Ok((0, false)) | Err(quiche::Error::Done) => return quic.stream_finished(stream_id),
            Ok((_, false)) => {}
            Err(_) => return true,
        }
    }
}

const fn is_uni(stream_id: u64) -> bool {
    (stream_id & 0b10) != 0
}

fn close_h3(quic: &mut quiche::Connection, code: WireErrorCode, reason: &[u8]) {
    let _ = quic.close(true, code as u64, reason);
}

const fn wire_to_h3_error(code: WireErrorCode) -> h3::Error {
    match code {
        WireErrorCode::MissingSettings => h3::Error::MissingSettings,
        WireErrorCode::FrameUnexpected => h3::Error::FrameUnexpected,
        WireErrorCode::ExcessiveLoad => h3::Error::ExcessiveLoad,
        WireErrorCode::SettingsError => h3::Error::SettingsError,
        WireErrorCode::ClosedCriticalStream => h3::Error::ClosedCriticalStream,
        WireErrorCode::StreamCreationError => h3::Error::StreamCreationError,
        WireErrorCode::IdError => h3::Error::IdError,
        _ => h3::Error::FrameError,
    }
}
