use super::*;
use tokio_tungstenite::tungstenite::protocol::frame::{
    coding::{Data, OpCode},
    Frame,
};

async fn exercise_size_boundary(manual: bool, extra: usize, fragmented: bool) {
    let payload = BASE64_STANDARD.encode(vec![
        0xa5;
        crate::standalone::SELF_HOSTED_RELAY_FRAGMENT_BUDGET
    ]);
    let mut body = serde_json::json!({
        "type": "message", "id": 1, "from": "did:key:zSynthetic",
        "payload": payload, "msg_type": "message", "receiver_index": null,
        "ts": "2026-08-15T00:00:00Z", "padding": ""
    });
    let padding = MAX_RELAY_WS_MESSAGE_BYTES + extra - body.to_string().len();
    body["padding"] = serde_json::Value::String("x".repeat(padding));
    let text = body.to_string();
    assert_eq!(text.len(), MAX_RELAY_WS_MESSAGE_BYTES + extra);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (finish, finished) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        if fragmented {
            let split = text.len() / 2;
            socket
                .send(WsMessage::Frame(Frame::message(
                    text.as_bytes()[..split].to_vec(),
                    OpCode::Data(Data::Text),
                    false,
                )))
                .await
                .unwrap();
            socket
                .send(WsMessage::Frame(Frame::message(
                    text.as_bytes()[split..].to_vec(),
                    OpCode::Data(Data::Continue),
                    true,
                )))
                .await
                .unwrap();
        } else {
            socket.send(WsMessage::Text(text.into())).await.unwrap();
        }
        let _ = finished.await;
    });
    let (auto_tx, mut auto_rx) = mpsc::channel(1);
    let (manual_tx, mut manual_rx) = mpsc::channel(1);
    let (ack, mut ack_rx) = mpsc::channel(1);
    let sink = if manual {
        drop(auto_tx);
        DeliverySink::Manual {
            tx: manual_tx,
            ack,
            outstanding: Arc::new(Mutex::new(HashSet::new())),
            capacity: Arc::new(Semaphore::new(1)),
        }
    } else {
        drop(manual_tx);
        DeliverySink::Automatic(auto_tx)
    };
    let reader = tokio::spawn(async move {
        let identity = SigningIdentity::generate();
        ws_session(
            &format!("http://{address}"),
            &identity.to_did_key(),
            &Zeroizing::new(identity.signing_key_base64()),
            &Arc::new(Mutex::new(None)),
            &sink,
            &mut ack_rx,
        )
        .await
    });

    if extra == 0 {
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            if manual {
                manual_rx.recv().await.unwrap().message().payload.clone()
            } else {
                auto_rx.recv().await.unwrap().payload
            }
        })
        .await
        .unwrap();
        assert_eq!(received, payload);
        assert_eq!(
            BASE64_STANDARD.decode(received).unwrap().len(),
            crate::standalone::SELF_HOSTED_RELAY_FRAGMENT_BUDGET
        );
        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());
    } else {
        let error = tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(error.contains("Space limit exceeded"), "{error}");
        assert!(matches!(
            auto_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(matches!(
            manual_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }
    finish.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn relay_budget_base64_json_fits_automatic_and_manual_readers() {
    for manual in [false, true] {
        for fragmented in [false, true] {
            exercise_size_boundary(manual, 0, fragmented).await;
        }
    }
}

#[tokio::test]
async fn oversized_frame_and_fragmented_message_are_rejected_before_delivery() {
    for manual in [false, true] {
        for fragmented in [false, true] {
            exercise_size_boundary(manual, 1, fragmented).await;
        }
    }
}
