//! One WebSocket session: bounded inbound parsing, outbound queue, cleanup on exit.

use crate::admission::TokenBucket;
use crate::registry::{Out, SocketId};
use crate::wire::{ClientMsg, FailReason, ServerMsg, MAX_BROKER_MESSAGE};
use crate::Shared;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use std::time::Instant;
use tokio::sync::mpsc;

/// Per-socket outbound queue bound; a peer that cannot keep up is dropped.
pub const OUTBOUND_QUEUE: usize = 64;

pub fn deliver(shared: &Shared, out: Vec<Out>) {
    let peers = shared.peers.lock().expect("peers lock");
    for (to, msg) in out {
        if let Some(tx) = peers.get(&to) {
            // Drop on pressure, never spool.
            let _ = tx.try_send(msg);
        }
    }
}

pub async fn run(shared: Shared, socket: WebSocket, id: SocketId, ip: [u8; 16]) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::channel::<ServerMsg>(OUTBOUND_QUEUE);
    shared
        .peers
        .lock()
        .expect("peers lock")
        .insert(id, tx.clone());
    shared
        .registry
        .lock()
        .expect("registry lock")
        .connect(id, ip, Instant::now());

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if sink
                .send(Message::Text(msg.to_json().into()))
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let mut bucket = TokenBucket::new(Instant::now());
    while let Some(Ok(frame)) = stream.next().await {
        let now = Instant::now();
        if !bucket.take(now) {
            let _ = tx.try_send(ServerMsg::Error {
                reason: FailReason::RateLimited,
            });
            break;
        }
        let text = match frame {
            Message::Text(t) if t.len() <= MAX_BROKER_MESSAGE => t,
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => break,
            _ => {
                let _ = tx.try_send(ServerMsg::Error {
                    reason: FailReason::Protocol,
                });
                break;
            }
        };
        let Some(msg) = ClientMsg::parse(&text) else {
            let _ = tx.try_send(ServerMsg::Error {
                reason: FailReason::Protocol,
            });
            break;
        };
        let out = shared
            .registry
            .lock()
            .expect("registry lock")
            .handle(id, msg, now);
        deliver(&shared, out);
    }

    let out = shared
        .registry
        .lock()
        .expect("registry lock")
        .disconnect(id);
    shared.peers.lock().expect("peers lock").remove(&id);
    deliver(&shared, out);
    drop(tx);
    let _ = writer.await;
}
