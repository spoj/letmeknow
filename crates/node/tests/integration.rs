//! External crate public-API integration test for `lmk-node` over real HTTPS split-host `TestBackend`.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::{EgressPolicy, HttpTransport};
use lmk_core::provider::SqliteProvider;
use lmk_node::{Config, Event, INVITE_VALID, Node, http_carriers};
use lmk_proto::group::{Carrier, PROTOCOL, Settings, UPDATE};
use lmk_testing::{TestBackend, post_trusting, resolve as testing_resolve, tls_config_trusting};
use serde_json::json;
use tokio::sync::mpsc::UnboundedReceiver;

const WAIT: Duration = Duration::from_secs(30);

async fn wait_message(events: &mut UnboundedReceiver<Event>, expected_text: &str) {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Event::Message(m) = events.recv().await.expect("events channel closed")
                && m.payload["content"] == expected_text
            {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for message '{expected_text}'"));
}

#[tokio::test(flavor = "multi_thread")]
async fn split_host_directory_full_node_lifecycle() {
    let carrier = TestBackend::start_carrier_only().await;
    let hub = TestBackend::start_membership_only(Some(carrier.carrier_url().to_owned())).await;
    let transport = HttpTransport::new(tls_config_trusting(&[&hub, &carrier]), EgressPolicy::AllowLoopback, None).unwrap();
    let cfg = |seed: u8| Config {
        home: hub.domain().to_owned(),
        post: post_trusting(&[&hub, &carrier]),
        resolve: testing_resolve(),
        carriers: http_carriers(transport.clone()),
        device: SigningKey::from_bytes(&[seed; 32]),
    };
    let settings = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: UPDATE,
        membership: hub.service(),
        carrier: Carrier::Directory,
        admins: vec![],
        admitted: vec![],
    };
    let (alice, mut alice_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap();
    let (bob, mut bob_events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap();
    alice.set_evict_wait_ms(300);
    bob.set_evict_wait_ms(300);
    let gid = alice.create(settings).unwrap();
    let link = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();
    assert_eq!(link.carrier.as_deref(), Some(carrier.carrier_url()));
    assert_eq!(bob.join(&link, None).await.unwrap(), gid);
    alice.caught_up(&gid.0).await.unwrap();
    bob.caught_up(&gid.0).await.unwrap();
    assert_eq!((alice.carrier(&gid.0).unwrap(), bob.carrier(&gid.0).unwrap()), (carrier.carrier_url().into(), carrier.carrier_url().into()));

    alice.send(&gid.0, &json!({ "type": "message", "content": "split-host-hello" }), None).await.unwrap();
    wait_message(&mut bob_events, "split-host-hello").await;
    bob.send(&gid.0, &json!({ "type": "message", "content": "split-host-reply" }), None).await.unwrap();
    wait_message(&mut alice_events, "split-host-reply").await;
    tokio::time::timeout(WAIT, async {
        while !alice.only_here(&gid.0).unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    hub.shutdown().await;
    carrier.shutdown().await;
}
