//! Shared WebTransport configuration, lifecycle types, and HTTP/3 wire codecs.
//!
//! Covers the value types shared by WebTransport clients and servers alongside
//! the `draft-ietf-webtrans-http3` wire encodings (QUIC variable-length
//! integers, stream headers, datagram Quarter-Stream-ID framing, session
//! capsules, and application error-code mapping).

use alloc::{string::String, vec::Vec};
use core::fmt;

use bytes::{BufMut, Bytes, BytesMut};
use bytestr::ByteStr;

/// Extended `CONNECT` `:protocol` pseudo-header value for WebTransport
/// (`draft-ietf-webtrans-http3` §3.3).
pub const PROTOCOL_WEBTRANSPORT: &str = "webtransport";

/// Request header advertising client-offered WebTransport subprotocols
/// (RFC 8941 Structured Field List of Strings).
pub const HEADER_WT_AVAILABLE_PROTOCOLS: &str = "wt-available-protocols";

/// Response header naming the negotiated WebTransport subprotocol
/// (RFC 8941 Structured Field String).
pub const HEADER_WT_PROTOCOL: &str = "wt-protocol";

/// HTTP/3 `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC 9204 §5).
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
/// HTTP/3 `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §7.2.4.1).
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
/// HTTP/3 `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204 §5).
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
/// HTTP/3 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220 §3).
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
/// HTTP/3 `SETTINGS_H3_DATAGRAM` (RFC 9297 §2.1.1).
pub const SETTINGS_H3_DATAGRAM: u64 = 0x33;
/// Legacy `SETTINGS_ENABLE_WEBTRANSPORT` (`draft-ietf-webtrans-http3-02`..`-06`).
pub const SETTINGS_ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;
/// `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` (`draft-ietf-webtrans-http3-07`+).
pub const SETTINGS_WEBTRANSPORT_MAX_SESSIONS: u64 = 0xc671_706a;

/// Signal value prefixing a WebTransport bidirectional stream
/// (`draft-ietf-webtrans-http3` §4.1). Followed by `session_id: varint` with no
/// length prefix.
pub const WEBTRANSPORT_BI_STREAM_FRAME_TYPE: u64 = 0x41;

/// Unidirectional HTTP/3 stream type identifying a WebTransport unidirectional
/// stream (`draft-ietf-webtrans-http3` §4.1). Followed by `session_id: varint`.
pub const WEBTRANSPORT_UNI_STREAM_TYPE: u64 = 0x54;

/// Capsule type for `CLOSE_WEBTRANSPORT_SESSION` (`draft-ietf-webtrans-http3` §5).
pub const CAPSULE_CLOSE_WEBTRANSPORT_SESSION: u64 = 0x2843;

/// Capsule type for `DRAIN_WEBTRANSPORT_SESSION` (`draft-ietf-webtrans-http3` §5).
pub const CAPSULE_DRAIN_WEBTRANSPORT_SESSION: u64 = 0x78ae;

/// Maximum UTF-8 byte length of a `CLOSE_WEBTRANSPORT_SESSION` reason string
/// (`draft-ietf-webtrans-http3` §5).
pub const MAX_CLOSE_REASON_LEN: usize = 1024;

/// Maximum value representable in a QUIC variable-length integer (RFC 9000 §16).
pub const MAX_VARINT: u64 = (1 << 62) - 1;

/// First HTTP/3 error code reserved for WebTransport application error codes
/// (`draft-ietf-webtrans-http3` §4.3).
pub const WEBTRANSPORT_ERROR_FIRST: u64 = 0x52e4_a40f_a8db;

/// Last HTTP/3 error code reserved for WebTransport application error codes
/// (`draft-ietf-webtrans-http3` §4.3).
pub const WEBTRANSPORT_ERROR_LAST: u64 = 0x52e5_ac98_3162;

/// HTTP/3 stream error indicating a buffered WebTransport stream was rejected
/// (`draft-ietf-webtrans-http3` §4.3).
pub const WEBTRANSPORT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;

/// HTTP/3 stream error indicating the referenced WebTransport session is gone
/// (`draft-ietf-webtrans-http3` §4.3).
pub const WEBTRANSPORT_SESSION_GONE: u64 = 0x170d_7b68;

/// Congestion control preference for a WebTransport session, matching W3C
/// `WebTransportCongestionControl`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CongestionControl {
    /// Use the transport's default congestion controller.
    #[default]
    Default,
    /// Favor high throughput over minimal latency.
    Throughput,
    /// Favor low latency over peak throughput.
    LowLatency,
}

/// Application-level close metadata carried by a WebTransport session close,
/// matching W3C `WebTransportCloseInfo` and `CLOSE_WEBTRANSPORT_SESSION`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloseInfo {
    /// Application error code (`0` for a clean close).
    pub code: u32,
    /// Optional UTF-8 reason string (at most [`MAX_CLOSE_REASON_LEN`] bytes on the wire).
    pub reason: ByteStr,
}

impl CloseInfo {
    /// Construct close metadata with an application error code and reason.
    #[must_use]
    pub fn new(code: u32, reason: impl Into<ByteStr>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    /// Clean session close (`code = 0`, empty reason).
    #[must_use]
    pub fn clean() -> Self {
        Self::default()
    }
}

/// Configuration applied when establishing a WebTransport session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebTransportConfig {
    /// SHA-256 digests of self-signed leaf certificates trusted for this
    /// session (W3C `serverCertificateHashes`).
    pub server_certificate_hashes: Vec<[u8; 32]>,
    /// Preferred congestion-control behavior (W3C `congestionControl`).
    pub congestion_control: CongestionControl,
    /// Whether the session may pool onto an existing QUIC connection (W3C
    /// `allowPooling`). Defaults to `false` (dedicated connection).
    pub allow_pooling: bool,
    /// Ordered list of application subprotocols to negotiate
    /// (`WT-Available-Protocols`).
    pub protocols: Vec<ByteStr>,
}

impl WebTransportConfig {
    /// Add one SHA-256 leaf certificate hash to `server_certificate_hashes`.
    #[must_use]
    pub fn with_server_certificate_hash(mut self, sha256: [u8; 32]) -> Self {
        self.server_certificate_hashes.push(sha256);
        self
    }

    /// Replace `server_certificate_hashes` with the provided SHA-256 digests.
    #[must_use]
    pub fn with_server_certificate_hashes(
        mut self,
        hashes: impl IntoIterator<Item = [u8; 32]>,
    ) -> Self {
        self.server_certificate_hashes = hashes.into_iter().collect();
        self
    }

    /// Set the preferred congestion control mode.
    #[must_use]
    pub const fn with_congestion_control(mut self, mode: CongestionControl) -> Self {
        self.congestion_control = mode;
        self
    }

    /// Set whether connection pooling is permitted.
    #[must_use]
    pub const fn with_allow_pooling(mut self, allow_pooling: bool) -> Self {
        self.allow_pooling = allow_pooling;
        self
    }

    /// Append one subprotocol to the negotiation list.
    #[must_use]
    pub fn with_protocol(mut self, protocol: impl Into<ByteStr>) -> Self {
        self.protocols.push(protocol.into());
        self
    }

    /// Replace the subprotocol negotiation list.
    #[must_use]
    pub fn with_protocols<I, S>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<ByteStr>,
    {
        self.protocols = protocols.into_iter().map(Into::into).collect();
        self
    }
}

/// Errors produced when encoding or decoding WebTransport wire frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Input ended before the frame or integer was complete.
    UnexpectedEof,
    /// Value exceeds [`MAX_VARINT`] (`2^62 - 1`).
    VarintOverflow(u64),
    /// Session ID is not a client-initiated bidirectional QUIC stream ID
    /// (must be divisible by 4 and within varint range).
    InvalidSessionId(u64),
    /// `CLOSE_WEBTRANSPORT_SESSION` capsule payload was shorter than 4 bytes.
    TruncatedCloseCapsule,
    /// `CLOSE_WEBTRANSPORT_SESSION` reason exceeded [`MAX_CLOSE_REASON_LEN`].
    ReasonTooLong(usize),
    /// `CLOSE_WEBTRANSPORT_SESSION` reason was not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of WebTransport wire input"),
            Self::VarintOverflow(v) => write!(f, "varint value {v} exceeds 2^62 - 1"),
            Self::InvalidSessionId(id) => {
                write!(
                    f,
                    "invalid WebTransport session ID {id} (must be divisible by 4)"
                )
            }
            Self::TruncatedCloseCapsule => {
                f.write_str("CLOSE_WEBTRANSPORT_SESSION capsule shorter than 4 bytes")
            }
            Self::ReasonTooLong(len) => write!(
                f,
                "WebTransport close reason of {len} bytes exceeds {MAX_CLOSE_REASON_LEN}-byte limit"
            ),
            Self::InvalidUtf8 => f.write_str("WebTransport close reason is not valid UTF-8"),
        }
    }
}

impl core::error::Error for WireError {}

/// A decoded HTTP/3 Capsule carried on a WebTransport `CONNECT` stream
/// (RFC 9297 §3.2, `draft-ietf-webtrans-http3` §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Capsule {
    /// `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`).
    CloseSession(CloseInfo),
    /// `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`).
    DrainSession,
    /// Any other capsule type, which peers must ignore per RFC 9297 §3.2.
    Unknown {
        /// Capsule type identifier.
        capsule_type: u64,
        /// Raw capsule payload bytes.
        payload: Bytes,
    },
}

/// Encoded byte length of `value` as a QUIC variable-length integer, or
/// [`WireError::VarintOverflow`] if `value > MAX_VARINT`.
pub const fn varint_len(value: u64) -> Result<usize, WireError> {
    if value < (1 << 6) {
        Ok(1)
    } else if value < (1 << 14) {
        Ok(2)
    } else if value < (1 << 30) {
        Ok(4)
    } else if value <= MAX_VARINT {
        Ok(8)
    } else {
        Err(WireError::VarintOverflow(value))
    }
}

/// Append `value` as a QUIC variable-length integer to `buf`.
pub fn encode_varint(value: u64, buf: &mut BytesMut) -> Result<(), WireError> {
    if value < (1 << 6) {
        #[allow(clippy::cast_possible_truncation)]
        buf.put_u8(value as u8);
    } else if value < (1 << 14) {
        #[allow(clippy::cast_possible_truncation)]
        buf.put_u16((value as u16) | 0x4000);
    } else if value < (1 << 30) {
        #[allow(clippy::cast_possible_truncation)]
        buf.put_u32((value as u32) | 0x8000_0000);
    } else if value <= MAX_VARINT {
        buf.put_u64(value | 0xc000_0000_0000_0000);
    } else {
        return Err(WireError::VarintOverflow(value));
    }
    Ok(())
}

/// Decode one QUIC variable-length integer from the start of `input`, returning
/// `(value, bytes_consumed)`.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), WireError> {
    let Some(&first) = input.first() else {
        return Err(WireError::UnexpectedEof);
    };
    let tag = first >> 6;
    let len = 1usize << tag;
    if input.len() < len {
        return Err(WireError::UnexpectedEof);
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &input[1..len] {
        value = (value << 8) | u64::from(byte);
    }
    Ok((value, len))
}

/// Map a 32-bit WebTransport application stream error code to its HTTP/3 wire
/// error code (`draft-ietf-webtrans-http3` §4.3).
///
/// The formula skips every HTTP/3 GREASE code (`0x1f * N + 0x21`).
#[must_use]
pub const fn app_error_to_h3(code: u32) -> u64 {
    let code = code as u64;
    WEBTRANSPORT_ERROR_FIRST + code + (code / 0x1e)
}

/// Map an HTTP/3 wire error code back to a 32-bit WebTransport application
/// stream error code, returning `None` if `h3_code` lies outside the
/// WebTransport range or hits a GREASE codepoint.
#[must_use]
pub const fn h3_error_to_app(h3_code: u64) -> Option<u32> {
    if h3_code < WEBTRANSPORT_ERROR_FIRST || h3_code > WEBTRANSPORT_ERROR_LAST {
        return None;
    }
    if (h3_code - 0x21).is_multiple_of(0x1f) {
        return None;
    }
    let shifted = h3_code - WEBTRANSPORT_ERROR_FIRST;
    #[allow(clippy::cast_possible_truncation)]
    Some((shifted - shifted / 0x1f) as u32)
}

/// Validate `session_id` (client-initiated bidirectional QUIC stream ID:
/// divisible by 4 and within [`MAX_VARINT`]) and return its Quarter Stream ID
/// (`session_id / 4`).
pub const fn quarter_stream_id(session_id: u64) -> Result<u64, WireError> {
    if session_id > MAX_VARINT || !session_id.is_multiple_of(4) {
        return Err(WireError::InvalidSessionId(session_id));
    }
    Ok(session_id / 4)
}

/// Encode the header for a WebTransport bidirectional stream:
/// `0x41` followed by `session_id` as varints.
pub fn encode_bi_stream_header(session_id: u64, buf: &mut BytesMut) -> Result<(), WireError> {
    let _ = quarter_stream_id(session_id)?;
    encode_varint(WEBTRANSPORT_BI_STREAM_FRAME_TYPE, buf)?;
    encode_varint(session_id, buf)
}

/// Encode the header for a WebTransport unidirectional stream:
/// `0x54` followed by `session_id` as varints.
pub fn encode_uni_stream_header(session_id: u64, buf: &mut BytesMut) -> Result<(), WireError> {
    let _ = quarter_stream_id(session_id)?;
    encode_varint(WEBTRANSPORT_UNI_STREAM_TYPE, buf)?;
    encode_varint(session_id, buf)
}

/// Frame an application datagram with its WebTransport Quarter Stream ID
/// prefix (`draft-ietf-webtrans-http3` §4.4).
pub fn encode_datagram(session_id: u64, payload: &[u8]) -> Result<Bytes, WireError> {
    let qsid = quarter_stream_id(session_id)?;
    let prefix_len = varint_len(qsid)?;
    let mut out = BytesMut::with_capacity(prefix_len + payload.len());
    encode_varint(qsid, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

/// Decode a WebTransport HTTP/3 datagram frame into `(session_id, payload)`.
pub fn decode_datagram(frame: Bytes) -> Result<(u64, Bytes), WireError> {
    let (qsid, consumed) = decode_varint(&frame)?;
    let session_id = qsid
        .checked_mul(4)
        .filter(|&id| id <= MAX_VARINT)
        .ok_or(WireError::VarintOverflow(qsid))?;
    Ok((session_id, frame.slice(consumed..)))
}

/// Encode a [`Capsule`] into `buf`.
///
/// For [`Capsule::CloseSession`], reasons longer than [`MAX_CLOSE_REASON_LEN`]
/// fail with [`WireError::ReasonTooLong`].
pub fn encode_capsule(capsule: &Capsule, buf: &mut BytesMut) -> Result<(), WireError> {
    match capsule {
        Capsule::CloseSession(info) => {
            let reason = info.reason.as_bytes();
            if reason.len() > MAX_CLOSE_REASON_LEN {
                return Err(WireError::ReasonTooLong(reason.len()));
            }
            encode_varint(CAPSULE_CLOSE_WEBTRANSPORT_SESSION, buf)?;
            encode_varint((4 + reason.len()) as u64, buf)?;
            buf.put_u32(info.code);
            buf.extend_from_slice(reason);
        }
        Capsule::DrainSession => {
            encode_varint(CAPSULE_DRAIN_WEBTRANSPORT_SESSION, buf)?;
            encode_varint(0, buf)?;
        }
        Capsule::Unknown {
            capsule_type,
            payload,
        } => {
            encode_varint(*capsule_type, buf)?;
            encode_varint(payload.len() as u64, buf)?;
            buf.extend_from_slice(payload);
        }
    }
    Ok(())
}

/// Decode one [`Capsule`] from the front of `input`, returning
/// `(capsule, bytes_consumed)`.
///
/// Returns [`WireError::UnexpectedEof`] when more bytes are needed to finish
/// the capsule header or payload.
pub fn decode_capsule(input: &[u8]) -> Result<(Capsule, usize), WireError> {
    let (capsule_type, n1) = decode_varint(input)?;
    let (length, n2) = decode_varint(&input[n1..])?;
    let header_len = n1 + n2;
    let payload_len = usize::try_from(length).map_err(|_| WireError::UnexpectedEof)?;
    let total_len = header_len
        .checked_add(payload_len)
        .ok_or(WireError::UnexpectedEof)?;
    if input.len() < total_len {
        return Err(WireError::UnexpectedEof);
    }
    let payload = &input[header_len..total_len];
    let capsule = match capsule_type {
        CAPSULE_CLOSE_WEBTRANSPORT_SESSION => {
            if payload.len() < 4 {
                return Err(WireError::TruncatedCloseCapsule);
            }
            let reason_bytes = &payload[4..];
            if reason_bytes.len() > MAX_CLOSE_REASON_LEN {
                return Err(WireError::ReasonTooLong(reason_bytes.len()));
            }
            let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let reason = core::str::from_utf8(reason_bytes).map_err(|_| WireError::InvalidUtf8)?;
            Capsule::CloseSession(CloseInfo::new(code, String::from(reason)))
        }
        CAPSULE_DRAIN_WEBTRANSPORT_SESSION => Capsule::DrainSession,
        other => Capsule::Unknown {
            capsule_type: other,
            payload: Bytes::copy_from_slice(payload),
        },
    };
    Ok((capsule, total_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrips_boundaries() {
        let cases = [
            (0u64, 1usize),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (MAX_VARINT, 8),
        ];
        for (value, expected_len) in cases {
            assert_eq!(varint_len(value), Ok(expected_len));
            let mut buf = BytesMut::new();
            encode_varint(value, &mut buf).unwrap();
            assert_eq!(buf.len(), expected_len);
            assert_eq!(decode_varint(&buf), Ok((value, expected_len)));
            if expected_len > 1 {
                assert_eq!(
                    decode_varint(&buf[..expected_len - 1]),
                    Err(WireError::UnexpectedEof)
                );
            }
        }
        assert_eq!(
            varint_len(MAX_VARINT + 1),
            Err(WireError::VarintOverflow(MAX_VARINT + 1))
        );
        assert_eq!(decode_varint(&[]), Err(WireError::UnexpectedEof));
    }

    #[test]
    fn app_error_code_mapping_skips_grease_and_roundtrips() {
        assert_eq!(app_error_to_h3(0), WEBTRANSPORT_ERROR_FIRST);
        assert_eq!(app_error_to_h3(u32::MAX), WEBTRANSPORT_ERROR_LAST);
        // The first skipped codepoint sits right after code 29 (0x1d) and must be a GREASE value.
        let first_grease = WEBTRANSPORT_ERROR_FIRST + 30;
        assert_eq!((first_grease - 0x21) % 0x1f, 0);
        assert_eq!(h3_error_to_app(first_grease), None);

        for code in (0u32..1024).chain([u32::MAX - 2, u32::MAX - 1, u32::MAX]) {
            let h3 = app_error_to_h3(code);
            assert!((WEBTRANSPORT_ERROR_FIRST..=WEBTRANSPORT_ERROR_LAST).contains(&h3));
            assert_ne!(
                (h3 - 0x21) % 0x1f,
                0,
                "mapped code {code} hit GREASE {h3:#x}"
            );
            assert_eq!(h3_error_to_app(h3), Some(code));
        }
        assert_eq!(h3_error_to_app(WEBTRANSPORT_ERROR_FIRST - 1), None);
        assert_eq!(h3_error_to_app(WEBTRANSPORT_ERROR_LAST + 1), None);
    }

    #[test]
    fn stream_headers_and_datagram_framing() {
        let mut bi = BytesMut::new();
        encode_bi_stream_header(8, &mut bi).unwrap();
        let (ty, n1) = decode_varint(&bi).unwrap();
        let (sid, n2) = decode_varint(&bi[n1..]).unwrap();
        assert_eq!(
            (ty, sid, n1 + n2),
            (WEBTRANSPORT_BI_STREAM_FRAME_TYPE, 8, bi.len())
        );

        let mut uni = BytesMut::new();
        encode_uni_stream_header(12, &mut uni).unwrap();
        let (ty, n1) = decode_varint(&uni).unwrap();
        let (sid, n2) = decode_varint(&uni[n1..]).unwrap();
        assert_eq!(
            (ty, sid, n1 + n2),
            (WEBTRANSPORT_UNI_STREAM_TYPE, 12, uni.len())
        );

        assert_eq!(
            encode_bi_stream_header(5, &mut BytesMut::new()),
            Err(WireError::InvalidSessionId(5))
        );

        let framed = encode_datagram(16, b"hello").unwrap();
        let (sid, payload) = decode_datagram(framed).unwrap();
        assert_eq!(sid, 16);
        assert_eq!(&payload[..], b"hello");
    }

    #[test]
    fn capsule_roundtrips_and_validation() {
        let mut buf = BytesMut::new();
        let close = Capsule::CloseSession(CloseInfo::new(42, "done"));
        encode_capsule(&close, &mut buf).unwrap();
        assert_eq!(decode_capsule(&buf), Ok((close, buf.len())));

        let mut drain_buf = BytesMut::new();
        encode_capsule(&Capsule::DrainSession, &mut drain_buf).unwrap();
        assert_eq!(
            decode_capsule(&drain_buf),
            Ok((Capsule::DrainSession, drain_buf.len()))
        );

        let mut unknown_buf = BytesMut::new();
        let unknown = Capsule::Unknown {
            capsule_type: 0x1234,
            payload: Bytes::from_static(b"abc"),
        };
        encode_capsule(&unknown, &mut unknown_buf).unwrap();
        assert_eq!(
            decode_capsule(&unknown_buf),
            Ok((unknown, unknown_buf.len()))
        );

        let too_long =
            Capsule::CloseSession(CloseInfo::new(1, "x".repeat(MAX_CLOSE_REASON_LEN + 1)));
        assert_eq!(
            encode_capsule(&too_long, &mut BytesMut::new()),
            Err(WireError::ReasonTooLong(MAX_CLOSE_REASON_LEN + 1))
        );
    }
}
