//! End-to-end broker test over real WebSockets on localhost.

use futures_util::{SinkExt, StreamExt};
use peerzilla_broker::wire::*;
use peerzilla_broker::Config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn start() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Config {
        allowed_origins: vec!["https://app.example".into()],
        allow_localhost: false,
        ..Config::default()
    };
    tokio::spawn(peerzilla_broker::serve(listener, config));
    addr
}

async fn connect(addr: std::net::SocketAddr, origin: &str) -> Result<Ws, ()> {
    let mut req = format!("ws://{addr}/ws").into_client_request().unwrap();
    req.headers_mut().insert("origin", origin.parse().unwrap());
    tokio_tungstenite::connect_async(req)
        .await
        .map(|(ws, _)| ws)
        .map_err(|_| ())
}

async fn send(ws: &mut Ws, m: ClientMsg) {
    ws.send(Message::Text(m.to_json().into())).await.unwrap();
}

async fn recv(ws: &mut Ws) -> ServerMsg {
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => return ServerMsg::parse(&t).unwrap(),
            _ => continue,
        }
    }
}

#[tokio::test]
async fn rejects_foreign_origin() {
    let addr = start().await;
    assert!(connect(addr, "https://evil.example").await.is_err());
}

#[tokio::test]
async fn pairing_relay_roundtrip() {
    let addr = start().await;
    let mut owner = connect(addr, "https://app.example").await.unwrap();
    let mut recv_ws = connect(addr, "https://app.example").await.unwrap();
    send(&mut owner, ClientMsg::Hello { v: BROKER_VERSION }).await;
    assert_eq!(
        recv(&mut owner).await,
        ServerMsg::Welcome { v: BROKER_VERSION }
    );
    send(
        &mut owner,
        ClientMsg::Register {
            share: b64(&[1; 16]),
            epoch: 0,
            alias: 4321,
            qr: b64(&[2; 16]),
            ttl_s: 120,
        },
    )
    .await;
    assert_eq!(recv(&mut owner).await, ServerMsg::Registered { epoch: 0 });

    let attempt = b64(&[3; 16]);
    send(
        &mut recv_ws,
        ClientMsg::Join {
            route: JoinRoute::Qr(b64(&[2; 16])),
            attempt: attempt.clone(),
            payload: b64(&[4; 32]),
        },
    )
    .await;
    assert_eq!(
        recv(&mut recv_ws).await,
        ServerMsg::JoinPending {
            attempt: attempt.clone()
        }
    );
    match recv(&mut owner).await {
        ServerMsg::Incoming {
            attempt: a,
            route,
            payload,
        } => {
            assert_eq!(a, attempt);
            assert_eq!(route, JoinRoute::Qr(b64(&[2; 16])));
            assert_eq!(payload, b64(&[4; 32]));
        }
        other => panic!("{other:?}"),
    }
    send(
        &mut owner,
        ClientMsg::Relay {
            attempt: attempt.clone(),
            kind: RelayKind::Pake1,
            payload: b64(b"p1"),
        },
    )
    .await;
    assert_eq!(
        recv(&mut recv_ws).await,
        ServerMsg::Relay {
            attempt: attempt.clone(),
            kind: RelayKind::Pake1,
            payload: b64(b"p1")
        }
    );

    // Unknown wire kinds terminate the session.
    recv_ws
        .send(Message::Text(
            r#"{"t":"upload_file","bytes":"AAAA"}"#.into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        recv(&mut recv_ws).await,
        ServerMsg::Error {
            reason: FailReason::Protocol
        }
    );
    // Owner learns the attempt closed when the receiver socket goes away.
    assert_eq!(
        recv(&mut owner).await,
        ServerMsg::Closed {
            attempt,
            reason: FailReason::Closed
        }
    );
}

#[tokio::test]
async fn invalid_route_is_generic() {
    let addr = start().await;
    let mut r = connect(addr, "https://app.example").await.unwrap();
    send(
        &mut r,
        ClientMsg::Join {
            route: JoinRoute::Alias(1),
            attempt: b64(&[9; 16]),
            payload: b64(&[0; 32]),
        },
    )
    .await;
    assert_eq!(
        recv(&mut r).await,
        ServerMsg::Closed {
            attempt: b64(&[9; 16]),
            reason: FailReason::Unavailable
        }
    );
}
