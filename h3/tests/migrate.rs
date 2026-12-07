//! Client QUIC active path migration tests (`Migrator::migrate`):
//! - HTTP/3 requests continuing across multiple newly bound UDP sockets,
//!   confirming the server observes the migrated client address.
//! - An active WebTransport session exchanging streams and datagrams before
//!   and after socket migration.
//! - Graceful error when the server advertises `disable_active_migration`,
//!   leaving the original connection healthy.
#![cfg(feature = "quiche")]

mod support;

use std::time::Duration;

use bytes::Bytes;
use futures_lite::{
    future::zip,
    io::{AsyncReadExt as _, AsyncWriteExt as _},
};
use http_kit::{Body, Method, Request, Response, StatusCode, wt::CloseInfo};
use http_kit_h3::{
    Client, ConnectionInfo, Error, Server, WebTransportRequest, WebTransportSession,
};
use http_kit_io::{Datagram, DatagramSocket as _, Timer};
use support::{CJK, client_config, loopback, on_compio, on_tokio, pki, server_config, within};

const LIMIT: Duration = Duration::from_secs(30);

fn get(port: u16, path: &str) -> Request {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::GET;
    *request.uri_mut() = format!("https://localhost:{port}{path}").parse().unwrap();
    request
}

fn wt_request(port: u16, path: &str) -> Request {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = format!("https://localhost:{port}{path}").parse().unwrap();
    request
}

async fn run_http3_migration<I: Datagram + Timer + Clone>(io: I) {
    let pki = pki();
    let socket = io.bind_udp(loopback()).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = Server::new(socket, io.clone(), &server_config(&pki)).unwrap();

    let (stop, stopped) = async_channel::bounded::<()>(1);
    let service = |request: Request| async move {
        let peer = request
            .extensions()
            .get::<ConnectionInfo>()
            .expect("ConnectionInfo extension")
            .peer_addr();
        let body = format!("{peer}|{}|{}", request.uri().path(), CJK[0]);
        Response::new(Body::from_text(body))
    };

    let served = server.serve_until(&service, async move {
        stopped.recv().await.ok();
    });

    let mut client = Client::new(&client_config(&pki)).unwrap();
    let socket_1 = io.bind_udp(loopback()).await.unwrap();
    let addr_1 = socket_1.local_addr().unwrap();
    let peer = ([127, 0, 0, 1], port).into();
    let (send, connection) = client
        .connect(socket_1, io.clone(), "localhost", peer)
        .unwrap();
    let migrator = connection.migrator();

    let client_io = io.clone();
    let client_work = async move {
        send.ready().await.unwrap();

        let body = send
            .send(get(port, "/before"))
            .await
            .unwrap()
            .into_body()
            .into_string()
            .await
            .unwrap();
        assert_eq!(body, format!("{addr_1}|/before|{}", CJK[0]));

        // Migrate onto a second UDP socket and confirm the server sees the new port.
        let socket_2 = client_io.bind_udp(loopback()).await.unwrap();
        let addr_2 = socket_2.local_addr().unwrap();
        assert_ne!(addr_1, addr_2);
        migrator.migrate(socket_2).await.unwrap();

        let body = send
            .send(get(port, "/after-1"))
            .await
            .unwrap()
            .into_body()
            .into_string()
            .await
            .unwrap();
        assert_eq!(body, format!("{addr_2}|/after-1|{}", CJK[0]));

        // Migrate a second time back-to-back onto a third UDP socket.
        let socket_3 = client_io.bind_udp(loopback()).await.unwrap();
        let addr_3 = socket_3.local_addr().unwrap();
        assert_ne!(addr_2, addr_3);
        migrator.migrate(socket_3).await.unwrap();

        let body = send
            .send(get(port, "/after-2"))
            .await
            .unwrap()
            .into_body()
            .into_string()
            .await
            .unwrap();
        assert_eq!(body, format!("{addr_3}|/after-2|{}", CJK[0]));

        drop(migrator);
        drop(send);
        stop.send(()).await.ok();
    };

    let ((server_res, conn_res), ()) =
        within(&io, LIMIT, zip(zip(served, connection.run()), client_work)).await;
    server_res.unwrap();
    conn_res.unwrap();
}

async fn run_wt_migration<I: Datagram + Timer + Clone>(io: I) {
    let pki = pki();
    let socket = io.bind_udp(loopback()).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = Server::new(socket, io.clone(), &server_config(&pki)).unwrap();

    let (stop, stopped) = async_channel::bounded::<()>(1);
    let (session_tx, session_rx) = async_channel::bounded::<http_kit_h3::WebTransportPending>(2);

    let service = move |mut request: Request| {
        let session_tx = session_tx.clone();
        async move {
            let wt_req = request
                .extensions_mut()
                .remove::<WebTransportRequest>()
                .expect("WebTransport request");
            let (accepted, pending) = wt_req.accept();
            session_tx.send(pending).await.unwrap();
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::OK;
            resp.extensions_mut().insert(accepted);
            resp
        }
    };

    let served = server.serve_until(&service, async move {
        stopped.recv().await.ok();
    });

    let mut client = Client::new(&client_config(&pki)).unwrap();
    let socket_1 = io.bind_udp(loopback()).await.unwrap();
    let peer = ([127, 0, 0, 1], port).into();
    let (send, connection) = client
        .connect(socket_1, io.clone(), "localhost", peer)
        .unwrap();
    let migrator = connection.migrator();

    let server_handler = async move {
        let pending = session_rx.recv().await.unwrap();
        let session: WebTransportSession = pending.ready().await.unwrap();

        // Echo two bidirectional streams (one before migration, one after).
        for _ in 0..2 {
            let (mut s_send, mut s_recv) = session.accept_bi().await.unwrap();
            let mut buf = Vec::new();
            s_recv.read_to_end(&mut buf).await.unwrap();
            s_send.write_all(&buf).await.unwrap();
            s_send.close().await.unwrap();
        }

        // Echo one datagram after migration.
        let dgram = session.recv_datagram().await.unwrap();
        session.send_datagram(dgram).await.unwrap();

        let close = session.closed().await;
        assert_eq!(close, CloseInfo::new(0, "migrated"));
    };

    let client_io = io.clone();
    let client_work = async move {
        send.ready().await.unwrap();
        let (resp, session) = send
            .open_webtransport(wt_request(port, "/wt"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Stream before migration.
        let (mut c_send, mut c_recv) = session.open_bi().await.unwrap();
        c_send.write_all(CJK[0].as_bytes()).await.unwrap();
        c_send.close().await.unwrap();
        let mut echoed = Vec::new();
        c_recv.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, CJK[0].as_bytes());

        // Migrate onto a fresh UDP socket mid-session.
        let socket_2 = client_io.bind_udp(loopback()).await.unwrap();
        migrator.migrate(socket_2).await.unwrap();

        // Stream after migration on the same WebTransport session.
        let (mut c_send, mut c_recv) = session.open_bi().await.unwrap();
        c_send.write_all(CJK[1].as_bytes()).await.unwrap();
        c_send.close().await.unwrap();
        let mut echoed = Vec::new();
        c_recv.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, CJK[1].as_bytes());

        // Datagram after migration.
        let payload = Bytes::from_static(CJK[2].as_bytes());
        session.send_datagram(payload.clone()).await.unwrap();
        let recv_dgram = session.recv_datagram().await.unwrap();
        assert_eq!(recv_dgram, payload);

        session.close(0, "migrated");
        drop(session);
        drop(migrator);
        drop(send);
        stop.send(()).await.ok();
    };

    let (((server_res, conn_res), ()), ()) = within(
        &io,
        LIMIT,
        zip(
            zip(zip(served, connection.run()), server_handler),
            client_work,
        ),
    )
    .await;
    server_res.unwrap();
    conn_res.unwrap();
}

async fn run_disabled_migration<I: Datagram + Timer + Clone>(io: I) {
    let pki = pki();
    let socket = io.bind_udp(loopback()).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let mut srv_cfg = server_config(&pki);
    srv_cfg.transport.disable_active_migration = true;
    let server = Server::new(socket, io.clone(), &srv_cfg).unwrap();

    let (stop, stopped) = async_channel::bounded::<()>(1);
    let service = |request: Request| async move {
        Response::new(Body::from_text(request.uri().path().to_owned()))
    };

    let served = server.serve_until(&service, async move {
        stopped.recv().await.ok();
    });

    let mut client = Client::new(&client_config(&pki)).unwrap();
    let socket_1 = io.bind_udp(loopback()).await.unwrap();
    let peer = ([127, 0, 0, 1], port).into();
    let (send, connection) = client
        .connect(socket_1, io.clone(), "localhost", peer)
        .unwrap();
    let migrator = connection.migrator();

    let client_io = io.clone();
    let client_work = async move {
        send.ready().await.unwrap();
        let body = send
            .send(get(port, "/ok"))
            .await
            .unwrap()
            .into_body()
            .into_string()
            .await
            .unwrap();
        assert_eq!(body, "/ok");

        let socket_2 = client_io.bind_udp(loopback()).await.unwrap();
        let err = migrator
            .migrate(socket_2)
            .await
            .expect_err("migration must fail when server disables active migration");
        assert!(matches!(err, Error::Quic(_)), "unexpected error: {err:?}");

        // Original connection must remain healthy on socket_1.
        let body = send
            .send(get(port, "/still-alive"))
            .await
            .unwrap()
            .into_body()
            .into_string()
            .await
            .unwrap();
        assert_eq!(body, "/still-alive");

        drop(migrator);
        drop(send);
        stop.send(()).await.ok();
    };

    let ((server_res, conn_res), ()) =
        within(&io, LIMIT, zip(zip(served, connection.run()), client_work)).await;
    server_res.unwrap();
    conn_res.unwrap();
}

#[test]
fn http3_migrates_across_multiple_sockets_on_compio() {
    on_compio(run_http3_migration);
}

#[test]
fn http3_migrates_across_multiple_sockets_on_tokio() {
    on_tokio(run_http3_migration);
}

#[test]
fn webtransport_survives_socket_migration_on_compio() {
    on_compio(run_wt_migration);
}

#[test]
fn webtransport_survives_socket_migration_on_tokio() {
    on_tokio(run_wt_migration);
}

#[test]
fn migration_rejected_when_server_disables_active_migration() {
    on_compio(run_disabled_migration);
}
