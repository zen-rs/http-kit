//! End-to-end WebTransport over HTTP/3 tests on loopback UDP (compio and tokio):
//! bidirectional & unidirectional streams in both directions, unreliable
//! datagrams, concurrent HTTP/3 requests on the same QUIC connection, stream
//! reset/stop application error codes, graceful close capsules, handshake
//! rejection, and unsupported-peer detection.
#![cfg(feature = "quiche")]

mod support;

use std::time::Duration;

use bytes::Bytes;
use futures_lite::{
    future::zip,
    io::{AsyncReadExt as _, AsyncWriteExt as _},
};
use http_kit::{Body, Method, Request, Response, StatusCode, wt::CloseInfo};
use http_kit_h3::{Client, Server, WebTransportRequest, WebTransportSession, WtError};
use http_kit_io::{Datagram, DatagramSocket as _, Timer};
use support::{CJK, client_config, loopback, on_compio, on_tokio, pki, server_config, within};

const LIMIT: Duration = Duration::from_secs(30);

fn wt_request(port: u16, path: &str) -> Request {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = format!("https://localhost:{port}{path}").parse().unwrap();
    request
}

fn get(port: u16, path: &str) -> Request {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::GET;
    *request.uri_mut() = format!("https://localhost:{port}{path}").parse().unwrap();
    request
}

async fn run_wt_session_features<I: Datagram + Timer + Clone>(io: I) {
    let pki = pki();
    let socket = io.bind_udp(loopback()).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = Server::new(socket, io.clone(), &server_config(&pki)).unwrap();

    let (stop, stopped) = async_channel::bounded::<()>(1);
    let (session_tx, session_rx) = async_channel::bounded::<http_kit_h3::WebTransportPending>(4);

    let service = move |mut request: Request| {
        let session_tx = session_tx.clone();
        async move {
            if let Some(wt_req) = request.extensions_mut().remove::<WebTransportRequest>() {
                if request.uri().path() == "/reject" {
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = StatusCode::FORBIDDEN;
                    return resp;
                }
                let (accepted, pending) = wt_req.accept();
                session_tx.send(pending).await.unwrap();
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::OK;
                resp.extensions_mut().insert(accepted);
                return resp;
            }
            // Regular HTTP/3 request sharing the same connection.
            let body = format!("http3:{}", request.uri().path());
            Response::new(Body::from_text(body))
        }
    };

    let served = server.serve_until(&service, async move {
        stopped.recv().await.ok();
    });

    let mut client = Client::new(&client_config(&pki)).unwrap();
    let client_socket = io.bind_udp(loopback()).await.unwrap();
    let peer = ([127, 0, 0, 1], port).into();
    let (send, connection) = client
        .connect(client_socket, io.clone(), "localhost", peer)
        .unwrap();

    let server_handler = async move {
        let pending = session_rx.recv().await.unwrap();
        let session: WebTransportSession = pending.ready().await.unwrap();

        // 1. Accept client-initiated bidi stream and echo via AsyncRead/AsyncWrite.
        let (mut s_send, mut s_recv) = session.accept_bi().await.unwrap();
        let mut buf = Vec::new();
        s_recv.read_to_end(&mut buf).await.unwrap();
        s_send.write_all(&buf).await.unwrap();
        s_send.close().await.unwrap();

        // 2. Open server-initiated bidi stream.
        let (mut s_send2, mut s_recv2) = session.open_bi().await.unwrap();
        s_send2
            .write_chunk(Bytes::from_static(CJK[1].as_bytes()))
            .await
            .unwrap();
        s_send2.finish().await.unwrap();
        let reply = s_recv2.read_chunk(1024).await.unwrap().unwrap();
        assert_eq!(&reply[..], CJK[2].as_bytes());
        assert!(s_recv2.read_chunk(1024).await.unwrap().is_none());

        // 3. Accept client-initiated uni stream.
        let mut uni_in = session.accept_uni().await.unwrap();
        let mut uni_data = Vec::new();
        uni_in.read_to_end(&mut uni_data).await.unwrap();
        assert_eq!(uni_data, CJK[0].as_bytes());

        // 4. Open server-initiated uni stream.
        let mut uni_out = session.open_uni().await.unwrap();
        uni_out
            .write_chunk(Bytes::from_static(CJK[2].as_bytes()))
            .await
            .unwrap();
        uni_out.finish().await.unwrap();

        // 5. Datagram echo.
        let dgram = session.recv_datagram().await.unwrap();
        session.send_datagram(dgram).await.unwrap();

        // 6. Stream reset error code propagation (code 30 crosses the first GREASE slot).
        let (mut err_send, mut err_recv) = session.accept_bi().await.unwrap();
        let _ = err_recv.read_chunk(64).await;
        err_send.reset(30);

        // 7. Wait for client close capsule.
        let close = session.closed().await;
        assert_eq!(close, CloseInfo::new(77, CJK[0]));
    };

    let client_flow = async move {
        // Rejected WebTransport handshake returns Rejected(403).
        let rejected = send.open_webtransport(wt_request(port, "/reject")).await;
        assert!(matches!(
            rejected,
            Err(WtError::Rejected(StatusCode::FORBIDDEN))
        ));

        // Regular HTTP/3 request on the exact same QUIC connection.
        let http_resp = send.send(get(port, "/ping")).await.unwrap();
        assert_eq!(http_resp.status(), StatusCode::OK);
        assert_eq!(
            http_resp.into_body().into_string().await.unwrap(),
            "http3:/ping"
        );

        // Accepted WebTransport session.
        let (resp, session) = send
            .open_webtransport(wt_request(port, "/wt"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(session.max_datagram_size().is_some_and(|n| n > 0));

        // 1. Client-initiated bidi stream with CJK payload.
        let (mut c_send, mut c_recv) = session.open_bi().await.unwrap();
        let payload = CJK.concat();
        c_send.write_all(payload.as_bytes()).await.unwrap();
        c_send.close().await.unwrap();
        let mut echoed = Vec::new();
        c_recv.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload.as_bytes());

        // 2. Server-initiated bidi stream.
        let (mut c_send2, mut c_recv2) = session.accept_bi().await.unwrap();
        let msg = c_recv2.read_chunk(1024).await.unwrap().unwrap();
        assert_eq!(&msg[..], CJK[1].as_bytes());
        assert!(c_recv2.read_chunk(1024).await.unwrap().is_none());
        c_send2
            .write_chunk(Bytes::from_static(CJK[2].as_bytes()))
            .await
            .unwrap();
        c_send2.finish().await.unwrap();

        // 3. Client-initiated uni stream.
        let mut uni_out = session.open_uni().await.unwrap();
        uni_out
            .write_chunk(Bytes::from_static(CJK[0].as_bytes()))
            .await
            .unwrap();
        uni_out.finish().await.unwrap();

        // 4. Server-initiated uni stream.
        let mut uni_in = session.accept_uni().await.unwrap();
        let mut uni_bytes = Vec::new();
        uni_in.read_to_end(&mut uni_bytes).await.unwrap();
        assert_eq!(uni_bytes, CJK[2].as_bytes());

        // 5. Datagram roundtrip & oversized rejection.
        let max_dgram = session.max_datagram_size().unwrap();
        let too_big = session
            .send_datagram(Bytes::from(vec![0u8; max_dgram + 1]))
            .await;
        assert!(matches!(too_big, Err(WtError::DatagramTooLarge { .. })));

        let dgram_payload = Bytes::from_static(CJK[1].as_bytes());
        session.send_datagram(dgram_payload.clone()).await.unwrap();
        let dgram_echo = session.recv_datagram().await.unwrap();
        assert_eq!(dgram_echo, dgram_payload);

        // Concurrent HTTP/3 request while WebTransport session is live!
        let http_resp2 = send.send(get(port, "/alongside")).await.unwrap();
        assert_eq!(
            http_resp2.into_body().into_string().await.unwrap(),
            "http3:/alongside"
        );

        // 6. Stream reset application error code 30.
        let (mut err_send, mut err_recv) = session.open_bi().await.unwrap();
        err_send
            .write_chunk(Bytes::from_static(b"go"))
            .await
            .unwrap();
        err_send.finish().await.unwrap();
        let err = err_recv.read_chunk(64).await.unwrap_err();
        assert!(matches!(err, WtError::StreamReset(30)), "got {err:?}");

        // 7. Graceful CLOSE_WEBTRANSPORT_SESSION capsule.
        session.close(77, CJK[0]);
        assert_eq!(session.closed().await, CloseInfo::new(77, CJK[0]));
        drop(send);
        stop.send(()).await.unwrap();
    };

    within(&io, LIMIT, async {
        let (server_res, (client_res, _)) = zip(
            served,
            zip(connection.run(), zip(server_handler, client_flow)),
        )
        .await;
        server_res.unwrap();
        client_res.unwrap();
    })
    .await;
}

async fn run_unsupported_peer<I: Datagram + Timer + Clone>(io: I) {
    let pki = pki();
    let socket = io.bind_udp(loopback()).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let mut cfg = server_config(&pki);
    cfg.webtransport_max_sessions = 0;
    let server = Server::new(socket, io.clone(), &cfg).unwrap();
    let (stop, stopped) = async_channel::bounded::<()>(1);
    let served = server.serve_until(
        &|_req: Request| async { Response::new(Body::empty()) },
        async move {
            stopped.recv().await.ok();
        },
    );

    let mut client = Client::new(&client_config(&pki)).unwrap();
    let client_socket = io.bind_udp(loopback()).await.unwrap();
    let peer = ([127, 0, 0, 1], port).into();
    let (send, connection) = client
        .connect(client_socket, io.clone(), "localhost", peer)
        .unwrap();

    let flow = async move {
        let err = send
            .open_webtransport(wt_request(port, "/wt"))
            .await
            .unwrap_err();
        assert!(matches!(err, WtError::Unsupported), "got {err:?}");
        drop(send);
        stop.send(()).await.unwrap();
    };

    within(&io, LIMIT, async {
        let (server_res, (client_res, ())) = zip(served, zip(connection.run(), flow)).await;
        server_res.unwrap();
        client_res.unwrap();
    })
    .await;
}

#[test]
fn webtransport_session_compio() {
    on_compio(run_wt_session_features);
}

#[test]
fn webtransport_session_tokio() {
    on_tokio(run_wt_session_features);
}

#[test]
fn webtransport_unsupported_peer_compio() {
    on_compio(run_unsupported_peer);
}

#[test]
fn webtransport_unsupported_peer_tokio() {
    on_tokio(run_unsupported_peer);
}
