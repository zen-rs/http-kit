//! MPTCP integration tests for `http-kit-io`.

#![cfg(feature = "mptcp")]

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple_nw {
    use std::io::{Read as _, Write as _};

    use http_kit_io::{
        BufResult, Dial as _, DialMptcp as _, MptcpPolicy, MultipathService, Read as _,
        ReadOwned as _, Received, SendFile as _, Split as _, TcpOptions as _, Write as _,
        nw::NwDial,
    };

    #[test]
    fn nw_dial_stream_read_owned_split_nodelay_and_send_file() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = "你好こんにちは안녕하세요 — http-kit-io NwStream!".as_bytes();
        let expected = payload.to_vec();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            stream.write_all(&received).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        });

        futures_lite::future::block_on(async move {
            let dialer = NwDial::new(MptcpPolicy::Preferred(MultipathService::Handover));
            let stream = dialer.connect(addr).await.unwrap();
            assert!(stream.nodelay().unwrap());
            stream.set_nodelay(true).unwrap();
            assert_eq!(
                stream.set_nodelay(false).unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );

            let (mut read_half, mut write_half) = stream.split();

            // Write via `write_vectored` (multiple slices) + `send_file`.
            let split_at = 9;
            let BufResult(res, _) = write_half
                .write_vectored([expected[..split_at].to_vec(), expected[split_at..].to_vec()])
                .await;
            assert_eq!(res.unwrap(), expected.len());

            // Also send a small temporary file via `SendFile`.
            let file_path = std::env::temp_dir().join(format!(
                "http-kit-io-nw-sendfile-{}.txt",
                std::process::id()
            ));
            let file_bytes = "-tail-你好こんにちは안녕하세요".as_bytes();
            std::fs::write(&file_path, file_bytes).unwrap();
            let file = std::fs::File::open(&file_path).unwrap();
            let BufResult(sent, _) = write_half.send_file_all(file, 0, file_bytes.len()).await;
            sent.unwrap();
            let _ = std::fs::remove_file(&file_path);

            write_half.shutdown().await.unwrap();

            let mut expected_total = expected;
            expected_total.extend_from_slice(file_bytes);

            let mut got = Vec::new();
            loop {
                match read_half.read_owned().await.unwrap() {
                    Received::Owned(bytes) => got.extend_from_slice(&bytes),
                    Received::End => break,
                    Received::Lent(buf) => got.extend_from_slice(&buf),
                    Received::ReadInstead => {
                        let BufResult(res, buf) = read_half.read(Vec::with_capacity(64)).await;
                        let n = res.unwrap();
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                    }
                }
            }
            assert_eq!(got, expected_total);
        });

        server.join().unwrap();
    }

    #[test]
    fn nw_dial_connect_mptcp_accepts_policy_override() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        futures_lite::future::block_on(async move {
            let dialer = NwDial::default();
            let mut stream = dialer
                .connect_mptcp(addr, MptcpPolicy::Preferred(MultipathService::Interactive))
                .await
                .unwrap();
            stream.write_all(b"ping".to_vec()).await.0.unwrap();
            let BufResult(res, buf) = stream.read(Vec::with_capacity(4)).await;
            assert_eq!(res.unwrap(), 4);
            assert_eq!(&buf[..4], b"ping");
        });

        server.join().unwrap();
    }
}

#[cfg(all(feature = "compio", target_os = "linux"))]
mod linux_compio {
    use std::io::{Read as _, Write as _};

    use http_kit_io::{
        BufResult, Dial as _, DialMptcp as _, Listen as _, Listener as _, MptcpPolicy,
        MultipathService, Read as _, Write as _, compio::Compio,
    };

    #[test]
    fn compio_mptcp_preferred_dial_and_listen_exchange_data() {
        compio::runtime::Runtime::new().unwrap().block_on(async {
            let policy = MptcpPolicy::Preferred(MultipathService::Handover);
            let io = Compio::default().with_mptcp(policy);
            let listener = io.bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let payload = "你好こんにちは안녕하세요".as_bytes().to_vec();
            let expected = payload.clone();

            let server = async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut got = Vec::new();
                while got.len() < expected.len() {
                    let BufResult(res, buf) = stream.read(Vec::with_capacity(64)).await;
                    let n = res.unwrap();
                    assert!(n > 0);
                    got.extend_from_slice(&buf[..n]);
                }
                assert_eq!(got, expected);
                stream.write_all(got).await.0.unwrap();
            };

            let client = async move {
                let mut stream = io.connect(addr).await.unwrap();
                stream.write_all(payload.clone()).await.0.unwrap();
                let mut echoed = Vec::new();
                while echoed.len() < payload.len() {
                    let BufResult(res, buf) = stream.read(Vec::with_capacity(64)).await;
                    let n = res.unwrap();
                    assert!(n > 0);
                    echoed.extend_from_slice(&buf[..n]);
                }
                assert_eq!(echoed, payload);
            };

            futures_lite::future::zip(server, client).await;
        });
    }

    #[test]
    fn compio_connect_mptcp_works_with_std_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        compio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let io = Compio::default();
                let mut stream = io
                    .connect_mptcp(addr, MptcpPolicy::Preferred(MultipathService::Handover))
                    .await
                    .unwrap();
                stream.write_all(b"pong".to_vec()).await.0.unwrap();
                let BufResult(res, buf) = stream.read(Vec::with_capacity(4)).await;
                assert_eq!(res.unwrap(), 4);
                assert_eq!(&buf[..4], b"pong");
            });

        server.join().unwrap();
    }
}

#[cfg(all(feature = "tokio", target_os = "linux"))]
mod linux_tokio {
    use http_kit_io::{
        BufResult, Dial as _, DialMptcp as _, Listen as _, Listener as _, MptcpPolicy,
        MultipathService, Read as _, Write as _, tokio::Tokio,
    };

    #[test]
    fn tokio_mptcp_preferred_dial_and_listen_exchange_data() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let policy = MptcpPolicy::Preferred(MultipathService::Handover);
            let io = Tokio.with_mptcp(policy);
            let listener = io.bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let payload = "你好こんにちは안녕하세요".as_bytes().to_vec();
            let expected = payload.clone();

            let server = async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut got = Vec::new();
                while got.len() < expected.len() {
                    let BufResult(res, buf) = stream.read(Vec::with_capacity(64)).await;
                    let n = res.unwrap();
                    assert!(n > 0);
                    got.extend_from_slice(&buf[..n]);
                }
                assert_eq!(got, expected);
                stream.write_all(got).await.0.unwrap();
            };

            let client = async move {
                let mut stream = Tokio.connect_mptcp(addr, policy).await.unwrap();
                stream.write_all(payload.clone()).await.0.unwrap();
                let mut echoed = Vec::new();
                while echoed.len() < payload.len() {
                    let BufResult(res, buf) = stream.read(Vec::with_capacity(64)).await;
                    let n = res.unwrap();
                    assert!(n > 0);
                    echoed.extend_from_slice(&buf[..n]);
                }
                assert_eq!(echoed, payload);
            };

            futures_lite::future::zip(server, client).await;
        });
    }
}

#[cfg(all(feature = "compio", not(target_os = "linux")))]
mod non_linux_compio {
    use http_kit_io::{DialMptcp as _, MptcpPolicy, MultipathService, compio::Compio};

    #[test]
    fn compio_required_mptcp_reports_unsupported_off_linux() {
        compio::runtime::Runtime::new().unwrap().block_on(async {
            let err = Compio::default()
                .connect_mptcp(
                    "127.0.0.1:1".parse().unwrap(),
                    MptcpPolicy::Required(MultipathService::Handover),
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        });
    }
}
