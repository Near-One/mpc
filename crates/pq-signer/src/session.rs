//! Follows the governance contract for the lifetime of one registration.

use std::time::Duration;

use anyhow::Context as _;
use chain_gateway::transaction_sender::{SubmitFunctionCall, TransactionSigner};
use mpc_attestation::{
    attestation::{Attestation, DstackAttestation},
    report_data::{ReportData, ReportDataV1},
};
use mpc_primitives::hash::GenesisHash;
use near_account_id::AccountId;
use near_contract_transport::{
    FunctionCallArgs, Json, NearGas, ObservedState, ViewArgs, ViewCall, ViewContract,
};
use near_mpc_contract_interface::types::Ed25519PublicKey;
use pq_signer_interface::{
    Delivery, EncryptedRootSecret, PUSH_VERSION, Poll, RequestId, SignatureRequest, SignerPush,
    SignerResponse, SlotId, method_names, signer_binding,
};
use reqwest::Url;
use serde::de::DeserializeOwned;
use tee_authority::tee_authority::TeeAuthority;
use tokio::time::{self, Instant};

use crate::{
    keys::{SessionKeys, SignedRequest},
    push::HttpPusher,
    requests::RequestQueue,
};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const REGISTRATION_POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Leaves the operator time to submit a registration before the next one replaces it.
const REGISTRATION_INTERVAL: Duration = Duration::from_mins(10);
/// About twice what the largest response needs.
const RESPOND_GAS: NearGas = NearGas::from_tgas(100);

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

/// Hands a registration to the slot's operator, who must submit `args` to `request_root_secret`, and
/// add `identity` to its account as an access key for `respond`.
pub trait PublishRegistration {
    fn publish_registration(&self, identity: &Ed25519PublicKey, args: &[u8]);
}

/// One registration of the signer. Dropping it wipes the keys.
pub struct Session<'a, Viewer, Submitter, Attester, Publisher> {
    config: &'a Config,
    viewer: &'a Viewer,
    submitter: &'a Submitter,
    attester: &'a Attester,
    publisher: &'a Publisher,
    pusher: &'a HttpPusher,
    /// Outlives the session, so that a new registration does not lose requests.
    queue: &'a mut RequestQueue,
    keys: SessionKeys,
    /// Kept between transactions, because it counts their nonces.
    transaction_signer: Option<TransactionSigner>,
}

impl<'a, Viewer, Submitter, Attester, Publisher> Session<'a, Viewer, Submitter, Attester, Publisher>
where
    Viewer: ViewContract + Clone + Send + 'static,
    Submitter: SubmitFunctionCall,
    Attester: GenerateAttestation,
    Publisher: PublishRegistration,
{
    pub fn new(
        config: &'a Config,
        viewer: &'a Viewer,
        submitter: &'a Submitter,
        attester: &'a Attester,
        publisher: &'a Publisher,
        pusher: &'a HttpPusher,
        queue: &'a mut RequestQueue,
    ) -> Self {
        Self {
            config,
            viewer,
            submitter,
            attester,
            publisher,
            pusher,
            queue,
            keys: SessionKeys::generate(),
            transaction_signer: None,
        }
    }

    /// Registers the signer, then signs requests until the contract withdraws the registration.
    /// Fails only if the NEAR node has stopped.
    pub async fn run(mut self) -> anyhow::Result<()> {
        self.wait_until_registered().await?;
        tracing::info!("the signer is registered");
        loop {
            let delay = match self.step().await? {
                Step::Unauthorized => {
                    tracing::warn!("the registration has ended");
                    return Ok(());
                }
                Step::Idle => POLL_INTERVAL,
                Step::Progress => continue,
            };
            time::sleep(delay).await;
        }
    }

    async fn wait_until_registered(&mut self) -> anyhow::Result<()> {
        let mut next_registration = Instant::now();
        loop {
            // Keeps the buffer of the NEAR node from filling up.
            self.queue.receive()?;
            match self.poll().await {
                Ok(ObservedState { observed_at, value }) => {
                    self.queue.remove_expired(observed_at);
                    if value != Poll::Unauthorized {
                        return Ok(());
                    }
                    if Instant::now() >= next_registration {
                        match self.publish_registration().await {
                            Ok(()) => {
                                tracing::info!(
                                    "waiting for the operator to submit the registration"
                                );
                                next_registration = Instant::now() + REGISTRATION_INTERVAL;
                            }
                            Err(err) => tracing::warn!("failed to register: {err:#}"),
                        }
                    }
                }
                Err(err) => tracing::warn!("{err:#}"),
            }
            time::sleep(REGISTRATION_POLL_INTERVAL).await;
        }
    }

    /// Serves at most one request. The contract is asked before every request, so that pausing it or
    /// revoking the signer takes effect quickly.
    async fn step(&mut self) -> anyhow::Result<Step> {
        // Before the poll, so that its answer is at least as recent as the requests.
        self.queue.receive()?;
        let ObservedState { observed_at, value } = match self.poll().await {
            Ok(observed) => observed,
            Err(err) => {
                tracing::warn!("{err:#}");
                return Ok(Step::Idle);
            }
        };
        self.queue.remove_expired(observed_at);
        match value {
            Poll::Unauthorized => Ok(Step::Unauthorized),
            Poll::Paused => {
                self.queue.clear();
                Ok(Step::Idle)
            }
            Poll::Active {
                root_secret,
                operator,
            } => {
                let Some(queued) = self.queue.take_next() else {
                    return Ok(Step::Idle);
                };
                let request = queued.request();
                match self.serve(&root_secret, operator, request).await {
                    Ok(Served::Done) => {
                        tracing::info!(request_id = request.id, "finished a request");
                    }
                    Ok(Served::Submitted) => {
                        tracing::info!(request_id = request.id, "sent a response to the contract");
                        self.queue.retry(queued);
                    }
                    Err(err) => {
                        tracing::warn!(request_id = request.id, "will retry a request: {err:#}");
                        self.queue.retry(queued);
                    }
                }
                Ok(Step::Progress)
            }
        }
    }

    async fn serve(
        &mut self,
        root_secret: &EncryptedRootSecret,
        operator: AccountId,
        request: &SignatureRequest,
    ) -> anyhow::Result<Served> {
        match request.delivery {
            Delivery::Http => {
                let signed = self.sign(root_secret, request)?;
                self.push(request, signed).await?;
                Ok(Served::Done)
            }
            Delivery::Contract => {
                // A submitted transaction can still get lost or fail, so only the contract can tell
                // whether the request is done.
                if !self.awaits_response(request.id).await? {
                    return Ok(Served::Done);
                }
                let signed = self.sign(root_secret, request)?;
                self.respond(operator, request.id, signed).await?;
                Ok(Served::Submitted)
            }
        }
    }

    fn sign(
        &self,
        root_secret: &EncryptedRootSecret,
        request: &SignatureRequest,
    ) -> anyhow::Result<SignedRequest> {
        Ok(self.keys.decrypt_root_secret(root_secret)?.sign(request)?)
    }

    async fn push(&self, request: &SignatureRequest, signed: SignedRequest) -> anyhow::Result<()> {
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
            .await
    }

    async fn respond(
        &mut self,
        operator: AccountId,
        request_id: RequestId,
        signed: SignedRequest,
    ) -> anyhow::Result<()> {
        let response = SignerResponse {
            slot: self.config.slot,
            public_key: signed.public_key,
            signatures: signed
                .signatures
                .into_iter()
                .map(|signed_digest| signed_digest.signature)
                .collect(),
        };
        let args =
            borsh::to_vec(&(request_id, response)).context("failed to serialize the response")?;
        let transaction_signer = self
            .transaction_signer
            .get_or_insert_with(|| self.keys.transaction_signer(operator));
        self.submitter
            .submit_function_call_tx(
                transaction_signer,
                self.config.contract_id.clone(),
                FunctionCallArgs::no_deposit(method_names::RESPOND, args, RESPOND_GAS),
            )
            .await
            .context("failed to send the response")?;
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
        let args = borsh::to_vec(&(self.config.slot, &keys, attestation))
            .context("failed to serialize the registration")?;
        self.publisher.publish_registration(&keys.identity, &args);
        Ok(())
    }

    async fn poll(&self) -> anyhow::Result<ObservedState<Poll>> {
        let args = serde_json::json!({
            "slot": self.config.slot,
            "identity": self.keys.public_keys().identity,
        });
        self.view(method_names::POLL, &args).await
    }

    async fn awaits_response(&self, request_id: RequestId) -> anyhow::Result<bool> {
        let args = serde_json::json!({ "request_id": request_id, "slot": self.config.slot });
        Ok(self.view(method_names::AWAITS_RESPONSE, &args).await?.value)
    }

    async fn view<T: DeserializeOwned + Send + 'static>(
        &self,
        method: &str,
        args: &serde_json::Value,
    ) -> anyhow::Result<ObservedState<T>> {
        ViewCall::new::<Json>(
            self.viewer.clone(),
            self.config.contract_id.clone(),
            ViewArgs::new(method, serde_json::to_vec(args)?),
        )
        .await
        .with_context(|| format!("failed to call `{method}` of the governance contract"))
    }
}

enum Step {
    Unauthorized,
    Idle,
    Progress,
}

enum Served {
    Done,
    /// The response still has to reach the contract.
    Submitted,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::{
        keys,
        requests::test_utils::{block, queue},
    };
    use chain_gateway::{
        event_subscriber::block_events::BlockUpdate, mock::MockChainState,
        types::LatestFinalBlockInfo,
    };
    use ed25519_dalek::{Signature, VerifyingKey};
    use httpmock::{Method::POST, MockServer};
    use near_contract_transport::mock::MockViewContract;
    use near_indexer::near_primitives::{hash::CryptoHash, transaction::Action};
    use pq_signer_interface::{
        IDENTITY_SIGNATURE_HEADER, SignatureDigest, SignatureScheme, SignerKeys,
        identity_signature_payload,
    };
    use rstest::rstest;
    use serde::Serialize;
    use std::sync::{Arc, Mutex};

    const OPERATOR: &str = "operator.near";

    struct FixtureAttester;

    impl GenerateAttestation for FixtureAttester {
        async fn generate_attestation(&self, _: ReportData) -> anyhow::Result<DstackAttestation> {
            Ok(test_utils::attestation::mock_dstack_attestation_inner())
        }
    }

    #[derive(Default)]
    struct RecordRegistrations(Mutex<Vec<(Ed25519PublicKey, Vec<u8>)>>);

    impl PublishRegistration for RecordRegistrations {
        fn publish_registration(&self, identity: &Ed25519PublicKey, args: &[u8]) {
            self.0
                .lock()
                .unwrap()
                .push((identity.clone(), args.to_vec()));
        }
    }

    /// Everything around a session, with a mocked chain.
    struct Fixture {
        config: Config,
        viewer: MockViewContract,
        submitter: MockChainState,
        publisher: RecordRegistrations,
        pusher: HttpPusher,
    }

    impl Fixture {
        fn new(server: &MockServer, poll: &Poll) -> Self {
            Self {
                config: Config {
                    contract_id: "governance.near".parse().unwrap(),
                    genesis_hash: GenesisHash::MAINNET,
                    slot: 1,
                    delivery_url: server.url("/signatures").parse().unwrap(),
                },
                viewer: MockViewContract::new(Ok(observed(poll))),
                submitter: MockChainState::builder()
                    .with_latest_block(Ok(LatestFinalBlockInfo {
                        observed_at: 1.into(),
                        value: CryptoHash::default(),
                    }))
                    .with_signed_transaction_submitter_response(Ok(()))
                    .build(),
                publisher: RecordRegistrations::default(),
                pusher: HttpPusher::new().unwrap(),
            }
        }

        fn session<'a>(&'a self, queue: &'a mut RequestQueue) -> TestSession<'a> {
            Session::new(
                &self.config,
                &self.viewer,
                &self.submitter,
                &FixtureAttester,
                &self.publisher,
                &self.pusher,
                queue,
            )
        }

        fn set_awaits_response(&self, awaits_response: bool) {
            self.viewer.set_view_response_for_method(
                method_names::AWAITS_RESPONSE,
                Ok(observed(&awaits_response)),
            );
        }
    }

    type TestSession<'a> =
        Session<'a, MockViewContract, MockChainState, FixtureAttester, RecordRegistrations>;

    fn observed(value: &impl Serialize) -> ObservedState<Vec<u8>> {
        ObservedState {
            observed_at: 1.into(),
            value: serde_json::to_vec(value).unwrap(),
        }
    }

    fn active(keys: &SignerKeys) -> Poll {
        Poll::Active {
            root_secret: keys::test_utils::encrypt_root_secret(keys, 5),
            operator: OPERATOR.parse().unwrap(),
        }
    }

    fn block_with_request(delivery: Delivery) -> BlockUpdate {
        block(1, vec![request(delivery).to_log()])
    }

    fn request(delivery: Delivery) -> SignatureRequest {
        SignatureRequest {
            id: 7,
            caller: "bridge.near".parse().unwrap(),
            path: "treasury".to_string(),
            scheme: SignatureScheme::BonsaiZcash,
            digests: vec![SignatureDigest::new([3; 32])],
            delivery,
        }
    }

    #[tokio::test]
    async fn publish_registration__should_hand_the_contract_arguments_to_the_operator() {
        // Given
        let server = MockServer::start_async().await;
        let fixture = Fixture::new(&server, &Poll::Unauthorized);
        let (_node, mut queue) = queue();
        let session = fixture.session(&mut queue);

        // When
        session.publish_registration().await.unwrap();

        // Then
        let expected = borsh::to_vec(&(
            1_u8,
            session.keys.public_keys(),
            test_utils::attestation::mock_dstack_attestation_inner(),
        ))
        .unwrap();
        assert_eq!(
            *fixture.publisher.0.lock().unwrap(),
            vec![(session.keys.public_keys().identity, expected)]
        );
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
        let fixture = Fixture::new(&server, &Poll::Unauthorized);
        let (node, mut queue) = queue();
        node.try_send(block_with_request(Delivery::Http)).unwrap();
        let mut session = fixture.session(&mut queue);
        let keys = session.keys.public_keys();
        fixture.viewer.set_response(Ok(observed(&active(&keys))));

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
        assert!(session.queue.take_next().is_none());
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
        let fixture = Fixture::new(&server, &Poll::Unauthorized);
        let (node, mut queue) = queue();
        node.try_send(block_with_request(Delivery::Http)).unwrap();
        let mut session = fixture.session(&mut queue);
        fixture
            .viewer
            .set_response(Ok(observed(&active(&session.keys.public_keys()))));

        // When
        session.step().await.unwrap();

        // Then
        time::pause();
        time::advance(Duration::from_mins(1)).await;
        assert_eq!(session.queue.take_next().unwrap().request().id, 7);
    }

    /// The keys of the root secret in [`active`], so tests can predict the signatures.
    fn expected_response(session: &TestSession<'_>, root_secret: &Poll) -> SignerResponse {
        let Poll::Active { root_secret, .. } = root_secret else {
            panic!("the signer should be active");
        };
        let signed = session
            .sign(root_secret, &request(Delivery::Contract))
            .unwrap();
        SignerResponse {
            slot: 1,
            public_key: signed.public_key,
            signatures: vec![signed.signatures[0].signature.clone()],
        }
    }

    #[tokio::test]
    async fn step__should_respond_to_the_contract_until_it_has_the_result() {
        // Given
        let server = MockServer::start_async().await;
        let fixture = Fixture::new(&server, &Poll::Unauthorized);
        fixture.set_awaits_response(true);
        let (node, mut queue) = queue();
        node.try_send(block_with_request(Delivery::Contract))
            .unwrap();
        let mut session = fixture.session(&mut queue);
        let poll = active(&session.keys.public_keys());
        fixture.viewer.set_response(Ok(observed(&poll)));

        // When
        session.step().await.unwrap();
        time::pause();
        time::advance(Duration::from_mins(1)).await;
        session.step().await.unwrap();
        fixture.set_awaits_response(false);
        time::advance(Duration::from_mins(1)).await;
        session.step().await.unwrap();

        // Then
        time::advance(Duration::from_mins(1)).await;
        assert!(session.queue.take_next().is_none());
        let expected_args = borsh::to_vec(&(7_u64, expected_response(&session, &poll))).unwrap();
        let identity = String::from(&session.keys.public_keys().identity);
        let transactions = fixture.submitter.signed_transactions();
        let nonces: Vec<_> = transactions
            .iter()
            .map(|transaction| transaction.transaction.nonce().nonce())
            .collect();
        assert_eq!(nonces, [1_000_000, 1_000_001]);
        for transaction in transactions {
            assert_eq!(
                (
                    transaction.transaction.public_key().to_string(),
                    transaction.transaction.signer_id().as_str(),
                    transaction.transaction.receiver_id().as_str()
                ),
                (identity.clone(), OPERATOR, "governance.near")
            );
            let [Action::FunctionCall(call)] = transaction.transaction.actions() else {
                panic!("the transaction should be one function call");
            };
            assert_eq!(
                (call.method_name.as_str(), &call.args),
                (method_names::RESPOND, &expected_args)
            );
        }
    }

    #[tokio::test]
    async fn step__should_drop_requests_from_before_a_pause() {
        // Given
        let server = MockServer::start_async().await;
        let fixture = Fixture::new(&server, &Poll::Paused);
        let (node, mut queue) = queue();
        node.try_send(block_with_request(Delivery::Http)).unwrap();
        let mut session = fixture.session(&mut queue);

        // When
        session.step().await.unwrap();

        // Then
        assert!(session.queue.take_next().is_none());
    }
}
