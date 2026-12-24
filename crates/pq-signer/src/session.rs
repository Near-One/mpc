//! Follows the governance contract for the lifetime of one registration.

use std::time::Duration;

use anyhow::Context as _;
use mpc_attestation::{
    attestation::{Attestation, DstackAttestation},
    report_data::{ReportData, ReportDataV1},
};
use mpc_primitives::hash::GenesisHash;
use near_account_id::AccountId;
use near_contract_transport::{Json, ViewArgs, ViewCall, ViewContract};
use pq_signer_interface::{
    EncryptedRootSecret, PUSH_VERSION, Poll, RequestId, SignatureRequest, SignerPush, SlotId,
    method_names, signer_binding,
};
use reqwest::Url;
use tee_authority::tee_authority::TeeAuthority;
use tokio::time::{self, Instant};

use crate::{keys::SessionKeys, push::HttpPusher};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// Leaves the operator time to submit a registration before the next one replaces it.
const REGISTRATION_INTERVAL: Duration = Duration::from_mins(10);

pub struct Config {
    pub contract_id: AccountId,
    pub genesis_hash: GenesisHash,
    pub slot: SlotId,
    pub delivery_url: Url,
}

/// Produces the TEE's proof that this process generated some public keys.
pub trait GenerateAttestation {
    fn generate_attestation(
        &self,
        report_data: ReportData,
    ) -> impl Future<Output = anyhow::Result<DstackAttestation>> + Send;
}

impl GenerateAttestation for TeeAuthority {
    async fn generate_attestation(
        &self,
        report_data: ReportData,
    ) -> anyhow::Result<DstackAttestation> {
        match TeeAuthority::generate_attestation(self, report_data).await? {
            Attestation::Dstack(attestation) => Ok(attestation),
            Attestation::Mock(_) => anyhow::bail!("the signer needs a real attestation"),
        }
    }
}

/// Hands the borsh arguments of `request_root_secret` to the slot's operator, who must submit them.
pub trait PublishRegistration {
    fn publish_registration(&self, args: &[u8]);
}

/// One registration of the signer. Dropping it wipes the keys.
pub struct Session<'a, Viewer, Attester, Publisher> {
    config: &'a Config,
    viewer: &'a Viewer,
    attester: &'a Attester,
    publisher: &'a Publisher,
    pusher: &'a HttpPusher,
    keys: SessionKeys,
    next_request_id: RequestId,
}

impl<'a, Viewer, Attester, Publisher> Session<'a, Viewer, Attester, Publisher>
where
    Viewer: ViewContract + Clone + Send + 'static,
    Attester: GenerateAttestation,
    Publisher: PublishRegistration,
{
    pub fn new(
        config: &'a Config,
        viewer: &'a Viewer,
        attester: &'a Attester,
        publisher: &'a Publisher,
        pusher: &'a HttpPusher,
    ) -> Self {
        Self {
            config,
            viewer,
            attester,
            publisher,
            pusher,
            keys: SessionKeys::generate(),
            next_request_id: 0,
        }
    }

    /// Registers the signer, then signs requests until the contract withdraws the registration.
    pub async fn run(mut self) {
        self.wait_until_registered().await;
        tracing::info!("the signer is registered");
        loop {
            let delay = match self.step().await {
                Ok(Step::Unauthorized) => {
                    tracing::warn!("the registration has ended");
                    return;
                }
                Ok(Step::Idle) => POLL_INTERVAL,
                Ok(Step::Progress) => continue,
                Err(err) => {
                    tracing::warn!("retrying after an error: {err:#}");
                    RETRY_INTERVAL
                }
            };
            time::sleep(delay).await;
        }
    }

    async fn wait_until_registered(&self) {
        let mut next_registration = Instant::now();
        loop {
            match self.poll().await {
                Ok(Poll::Paused | Poll::Active { .. }) => return,
                Ok(Poll::Unauthorized) if Instant::now() >= next_registration => {
                    match self.publish_registration().await {
                        Ok(()) => {
                            tracing::info!("waiting for the operator to submit the registration");
                            next_registration = Instant::now() + REGISTRATION_INTERVAL;
                        }
                        Err(err) => tracing::warn!("failed to register: {err:#}"),
                    }
                }
                Ok(Poll::Unauthorized) => {}
                Err(err) => tracing::warn!("{err:#}"),
            }
            time::sleep(RETRY_INTERVAL).await;
        }
    }

    /// Polls once and serves at most one request. The contract is asked again before every
    /// request, so that pausing it or revoking the signer takes effect quickly.
    async fn step(&mut self) -> anyhow::Result<Step> {
        match self.poll().await? {
            Poll::Unauthorized => Ok(Step::Unauthorized),
            Poll::Paused => Ok(Step::Idle),
            Poll::Active {
                root_secret,
                next_request,
            } => {
                let Some(request) = next_request else {
                    return Ok(Step::Idle);
                };
                self.serve(&root_secret, &request).await?;
                self.next_request_id = request
                    .id
                    .checked_add(1)
                    .context("the request id should fit in a u64")?;
                Ok(Step::Progress)
            }
        }
    }

    async fn serve(
        &self,
        root_secret: &EncryptedRootSecret,
        request: &SignatureRequest,
    ) -> anyhow::Result<()> {
        let signed = self.keys.decrypt_root_secret(root_secret)?.sign(request)?;
        let push = SignerPush {
            version: PUSH_VERSION,
            identity_key: self.keys.public_keys().identity,
            slot: self.config.slot,
            request_id: request.id,
            scheme: request.scheme,
            public_key: signed.public_key,
            signatures: signed.signatures,
        };
        self.pusher
            .push(&self.config.delivery_url, &self.keys, &push)
            .await?;
        tracing::info!(request_id = request.id, "delivered a request");
        Ok(())
    }

    async fn publish_registration(&self) -> anyhow::Result<()> {
        let keys = self.keys.public_keys();
        let binding = signer_binding(
            &self.config.contract_id,
            self.config.genesis_hash,
            self.config.slot,
            &keys.ckd,
        );
        let report_data = ReportDataV1::new(*keys.identity.as_bytes(), binding).into();
        let attestation = self.attester.generate_attestation(report_data).await?;
        let args = borsh::to_vec(&(self.config.slot, keys, attestation))
            .context("failed to serialize the registration")?;
        self.publisher.publish_registration(&args);
        Ok(())
    }

    async fn poll(&self) -> anyhow::Result<Poll> {
        let args = serde_json::json!({
            "slot": self.config.slot,
            "identity": self.keys.public_keys().identity,
            "from_request_id": self.next_request_id,
        });
        let observed = ViewCall::new::<Json>(
            self.viewer.clone(),
            self.config.contract_id.clone(),
            ViewArgs::new(method_names::POLL, serde_json::to_vec(&args)?),
        )
        .await
        .context("failed to poll the governance contract")?;
        Ok(observed.value)
    }
}

enum Step {
    Unauthorized,
    Idle,
    Progress,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::keys;
    use ed25519_dalek::{Signature, VerifyingKey};
    use httpmock::{Method::POST, MockServer};
    use near_contract_transport::{ObservedState, mock::MockViewContract};
    use pq_signer_interface::{
        IDENTITY_SIGNATURE_HEADER, SignatureDigest, SignatureScheme, SignerKeys,
        identity_signature_payload,
    };
    use rstest::rstest;
    use std::sync::{Arc, Mutex};

    struct FixtureAttester;

    impl GenerateAttestation for FixtureAttester {
        async fn generate_attestation(&self, _: ReportData) -> anyhow::Result<DstackAttestation> {
            Ok(test_utils::attestation::mock_dstack_attestation_inner())
        }
    }

    #[derive(Default)]
    struct RecordRegistrations(Mutex<Vec<Vec<u8>>>);

    impl PublishRegistration for RecordRegistrations {
        fn publish_registration(&self, args: &[u8]) {
            self.0.lock().unwrap().push(args.to_vec());
        }
    }

    fn config(server: &MockServer) -> Config {
        Config {
            contract_id: "governance.near".parse().unwrap(),
            genesis_hash: GenesisHash::MAINNET,
            slot: 1,
            delivery_url: server.url("/signatures").parse().unwrap(),
        }
    }

    fn viewer(poll: &Poll) -> MockViewContract {
        MockViewContract::new(Ok(observed(poll)))
    }

    fn observed(poll: &Poll) -> ObservedState<Vec<u8>> {
        ObservedState {
            observed_at: 1.into(),
            value: serde_json::to_vec(poll).unwrap(),
        }
    }

    fn active_with_request(keys: &SignerKeys) -> Poll {
        Poll::Active {
            root_secret: keys::test_utils::encrypt_root_secret(keys, 5),
            next_request: Some(SignatureRequest {
                id: 7,
                caller: "bridge.near".parse().unwrap(),
                path: "treasury".to_string(),
                scheme: SignatureScheme::BonsaiZcash,
                digests: vec![SignatureDigest::new([3; 32])],
            }),
        }
    }

    #[tokio::test]
    async fn publish_registration__should_hand_the_contract_arguments_to_the_operator() {
        // Given
        let server = MockServer::start_async().await;
        let config = config(&server);
        let viewer = viewer(&Poll::Unauthorized);
        let publisher = RecordRegistrations::default();
        let pusher = HttpPusher::new().unwrap();
        let session = Session::new(&config, &viewer, &FixtureAttester, &publisher, &pusher);

        // When
        session.publish_registration().await.unwrap();

        // Then
        let expected = borsh::to_vec(&(
            1_u8,
            session.keys.public_keys(),
            test_utils::attestation::mock_dstack_attestation_inner(),
        ))
        .unwrap();
        assert_eq!(*publisher.0.lock().unwrap(), vec![expected]);
    }

    #[tokio::test]
    async fn step__should_deliver_an_authenticated_result_and_move_on() {
        // Given
        let received = Arc::new(Mutex::new(None));
        let server = MockServer::start_async().await;
        let record = received.clone();
        server
            .mock_async(|when, then| {
                when.method(POST)
                    .path("/signatures")
                    .is_true(move |request| {
                        let signature = request
                            .headers()
                            .get(IDENTITY_SIGNATURE_HEADER)
                            .map(|value| value.as_bytes().to_vec());
                        *record.lock().unwrap() = Some((request.body_vec(), signature));
                        true
                    });
                then.status(200);
            })
            .await;
        let config = config(&server);
        let viewer = viewer(&Poll::Unauthorized);
        let publisher = RecordRegistrations::default();
        let pusher = HttpPusher::new().unwrap();
        let mut session = Session::new(&config, &viewer, &FixtureAttester, &publisher, &pusher);
        let keys = session.keys.public_keys();
        viewer.set_response(Ok(observed(&active_with_request(&keys))));

        // When
        session.step().await.unwrap();

        // Then
        let (body, signature) = received.lock().unwrap().take().unwrap();
        let signature = Signature::from_slice(&hex::decode(signature.unwrap()).unwrap()).unwrap();
        VerifyingKey::from_bytes(keys.identity.as_bytes())
            .unwrap()
            .verify_strict(&identity_signature_payload(&body), &signature)
            .unwrap();
        let push: SignerPush = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (push.request_id, push.slot, push.identity_key),
            (7, 1, keys.identity)
        );
        assert!(zpq_blake2_160::verify(
            &push.public_key,
            &[3; 32],
            b"ZcashT",
            &push.signatures[0].signature
        ));
        assert_eq!(session.next_request_id, 8);
    }

    #[rstest]
    #[case::server_error(500)]
    #[case::redirect(302)]
    #[tokio::test]
    async fn step__should_keep_a_request_that_the_endpoint_did_not_accept(#[case] status: u16) {
        // Given
        let server = MockServer::start_async().await;
        server
            .mock_async(|when, then| {
                when.method(POST);
                then.status(status).header("location", server.url("/other"));
            })
            .await;
        let config = config(&server);
        let viewer = viewer(&Poll::Unauthorized);
        let publisher = RecordRegistrations::default();
        let pusher = HttpPusher::new().unwrap();
        let mut session = Session::new(&config, &viewer, &FixtureAttester, &publisher, &pusher);
        viewer.set_response(Ok(observed(&active_with_request(
            &session.keys.public_keys(),
        ))));

        // When
        let result = session.step().await;

        // Then
        assert!(result.is_err());
        assert_eq!(session.next_request_id, 0);
    }
}
