//! The service that receives signatures. It stores every result in memory and logs it.

use std::{net::Ipv4Addr, time::Duration};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use bonsai_signer_interface::{
    IDENTITY_SIGNATURE_HEADER, RequestId, SignerPush, identity_signature_payload,
};
use ed25519_dalek::{Signature, VerifyingKey};
use near_mpc_contract_interface::types::Ed25519PublicKey;
use tokio::{net::TcpListener, sync::watch, time};

const PATH: &str = "/signatures";
const DELIVERY_TIMEOUT: Duration = Duration::from_mins(2);

#[derive(Clone)]
struct Store(watch::Sender<Vec<SignerPush>>);

pub struct DeliveryEndpoint {
    url: String,
    store: Store,
}

impl DeliveryEndpoint {
    pub async fn start() -> Self {
        let store = Store(watch::Sender::new(Vec::new()));
        let app = Router::new()
            .route(PATH, post(receive))
            .with_state(store.clone());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the endpoint should bind to a free port");
        let url = format!(
            "http://{}{PATH}",
            listener.local_addr().expect("the listener should be bound")
        );
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("the endpoint should keep running");
        });
        Self { url, store }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub async fn wait_for(&self, request_id: RequestId, identity: &Ed25519PublicKey) -> SignerPush {
        let is_match =
            |push: &&SignerPush| push.request_id == request_id && push.identity_key == *identity;
        let mut results = self.store.0.subscribe();
        let results = time::timeout(
            DELIVERY_TIMEOUT,
            results.wait_for(|results| results.iter().any(|push| is_match(&push))),
        )
        .await
        .expect("the signer should deliver the result in time")
        .expect("the endpoint should keep running");
        results
            .iter()
            .find(is_match)
            .cloned()
            .expect("the result should be stored")
    }
}

async fn receive(State(store): State<Store>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let Some(push) = authenticate(&headers, &body) else {
        return StatusCode::UNAUTHORIZED;
    };
    tracing::info!(
        request_id = push.request_id,
        slot = push.slot,
        public_key = hex::encode(&push.public_key),
        signatures = push.signatures.len(),
        "stored a result"
    );
    store.0.send_modify(|results| results.push(push));
    StatusCode::OK
}

fn authenticate(headers: &HeaderMap, body: &[u8]) -> Option<SignerPush> {
    let push: SignerPush = serde_json::from_slice(body).ok()?;
    let signature = hex::decode(headers.get(IDENTITY_SIGNATURE_HEADER)?).ok()?;
    VerifyingKey::from_bytes(push.identity_key.as_bytes())
        .ok()?
        .verify_strict(
            &identity_signature_payload(body),
            &Signature::from_slice(&signature).ok()?,
        )
        .ok()?;
    Some(push)
}
