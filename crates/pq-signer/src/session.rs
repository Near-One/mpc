//! Follows the governance contract for the lifetime of one registration.

use std::{collections::HashMap, time::Duration};

use anyhow::Context as _;
use chain_gateway::transaction_sender::{SubmitFunctionCall, TransactionSigner};
use mpc_attestation::{
    attestation::{Attestation, DstackAttestation},
    report_data::{ReportData, ReportDataV1},
};
use mpc_primitives::hash::GenesisHash;
use near_account_id::AccountId;
use near_contract_transport::{FunctionCallArgs, Json, NearGas, ViewArgs, ViewCall, ViewContract};
use near_mpc_contract_interface::types::Ed25519PublicKey;
use pq_signer_interface::{
    EncryptedRootSecret, Poll, RequestId, SignatureRequest, SignerResponse, SlotId, method_names,
    signer_binding,
};
use tee_authority::tee_authority::TeeAuthority;
use tokio::time::{self, Instant};

use crate::keys::{SessionKeys, SignedRequest};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const REGISTRATION_POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Leaves the operator time to submit a registration before the next one replaces it.
const REGISTRATION_INTERVAL: Duration = Duration::from_mins(10);
/// Leaves a response time to show up in final state. Until then, the contract still asks for it.
const RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// About twice what the largest response needs.
const RESPOND_GAS: NearGas = NearGas::from_tgas(100);

pub struct Config {
    pub contract_id: AccountId,
    pub genesis_hash: GenesisHash,
    pub slot: SlotId,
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
    keys: SessionKeys,
    /// Kept between transactions, because it counts their nonces.
    transaction_signer: Option<TransactionSigner>,
    /// When the open requests were last served.
    attempts: HashMap<RequestId, Instant>,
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
    ) -> Self {
        Self {
            config,
            viewer,
            submitter,
            attester,
            publisher,
            keys: SessionKeys::generate(),
            transaction_signer: None,
            attempts: HashMap::new(),
        }
    }

    /// Registers the signer, then signs requests until the contract withdraws the registration.
    pub async fn run(mut self) {
        self.wait_until_registered().await;
        tracing::info!("the signer is registered");
        loop {
            match self.step().await {
                Step::Unauthorized => {
                    tracing::warn!("the registration has ended");
                    return;
                }
                Step::Idle => time::sleep(POLL_INTERVAL).await,
                Step::Progress => {}
            }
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
            time::sleep(REGISTRATION_POLL_INTERVAL).await;
        }
    }

    /// Serves at most one request. The contract is asked before every request, so that pausing it or
    /// revoking the signer takes effect quickly.
    async fn step(&mut self) -> Step {
        let (root_secret, operator, requests) = match self.poll().await {
            Ok(Poll::Active {
                root_secret,
                operator,
                requests,
            }) => (root_secret, operator, requests),
            Ok(Poll::Unauthorized) => return Step::Unauthorized,
            Ok(Poll::Paused) => return Step::Idle,
            Err(err) => {
                tracing::warn!("{err:#}");
                return Step::Idle;
            }
        };
        let Some(request) = self.next_request(requests) else {
            return Step::Idle;
        };
        match self.serve(&root_secret, operator, &request).await {
            Ok(()) => tracing::info!(request_id = request.id, "sent a response"),
            Err(err) => tracing::warn!(request_id = request.id, "will retry a request: {err:#}"),
        }
        self.attempts.insert(request.id, Instant::now());
        Step::Progress
    }

    fn next_request(&mut self, open_requests: Vec<SignatureRequest>) -> Option<SignatureRequest> {
        self.attempts
            .retain(|id, _| open_requests.iter().any(|request| request.id == *id));
        open_requests.into_iter().find(|request| {
            self.attempts
                .get(&request.id)
                .is_none_or(|attempt| attempt.elapsed() >= RETRY_INTERVAL)
        })
    }

    async fn serve(
        &mut self,
        root_secret: &EncryptedRootSecret,
        operator: AccountId,
        request: &SignatureRequest,
    ) -> anyhow::Result<()> {
        let signed = self.keys.decrypt_root_secret(root_secret)?.sign(request)?;
        self.respond(operator, request.id, signed).await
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
            signatures: signed.signatures,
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

    async fn poll(&self) -> anyhow::Result<Poll> {
        let args = serde_json::json!({
            "slot": self.config.slot,
            "identity": self.keys.public_keys().identity,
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
    use chain_gateway::{
        mock::{MockChainState, MockError},
        types::LatestFinalBlockInfo,
    };
    use near_contract_transport::{ObservedState, mock::MockViewContract};
    use near_indexer::near_primitives::{
        hash::CryptoHash,
        transaction::{Action, FunctionCallAction},
    };
    use pq_signer_interface::{SignatureDigest, SignatureScheme, SignerKeys};
    use rstest::rstest;
    use std::sync::Mutex;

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
    }

    impl Fixture {
        fn new(poll: &Poll) -> Self {
            Self::with_submissions(poll, Ok(()))
        }

        fn with_submissions(poll: &Poll, result: Result<(), MockError>) -> Self {
            Self {
                config: Config {
                    contract_id: "governance.near".parse().unwrap(),
                    genesis_hash: GenesisHash::MAINNET,
                    slot: 1,
                },
                viewer: MockViewContract::new(Ok(observed(poll))),
                submitter: MockChainState::builder()
                    .with_latest_block(Ok(LatestFinalBlockInfo {
                        observed_at: 1.into(),
                        value: CryptoHash::default(),
                    }))
                    .with_signed_transaction_submitter_response(result)
                    .build(),
                publisher: RecordRegistrations::default(),
            }
        }

        fn session(&self) -> TestSession<'_> {
            Session::new(
                &self.config,
                &self.viewer,
                &self.submitter,
                &FixtureAttester,
                &self.publisher,
            )
        }
    }

    type TestSession<'a> =
        Session<'a, MockViewContract, MockChainState, FixtureAttester, RecordRegistrations>;

    fn observed(poll: &Poll) -> ObservedState<Vec<u8>> {
        ObservedState {
            observed_at: 1.into(),
            value: serde_json::to_vec(poll).unwrap(),
        }
    }

    fn root_secret(keys: &SignerKeys) -> EncryptedRootSecret {
        keys::test_utils::encrypt_root_secret(keys, 5)
    }

    /// Lets the contract ask the session for responses to these requests.
    fn set_open_requests(fixture: &Fixture, session: &TestSession<'_>, ids: &[RequestId]) {
        fixture.viewer.set_response(Ok(observed(&Poll::Active {
            root_secret: root_secret(&session.keys.public_keys()),
            operator: OPERATOR.parse().unwrap(),
            requests: ids.iter().copied().map(request).collect(),
        })));
    }

    fn request(id: RequestId) -> SignatureRequest {
        SignatureRequest {
            id,
            caller: "bridge.near".parse().unwrap(),
            path: "treasury".to_string(),
            scheme: SignatureScheme::BonsaiZcash,
            digests: vec![SignatureDigest::new([3; 32])],
        }
    }

    /// The function calls that the session sent, and their nonces.
    fn sent_calls(fixture: &Fixture) -> Vec<(u64, FunctionCallAction)> {
        fixture
            .submitter
            .signed_transactions()
            .into_iter()
            .map(|signed| {
                let [Action::FunctionCall(call)] = signed.transaction.actions() else {
                    panic!("the transaction should be one function call");
                };
                (signed.transaction.nonce().nonce(), (**call).clone())
            })
            .collect()
    }

    fn responded_ids(fixture: &Fixture) -> Vec<RequestId> {
        sent_calls(fixture)
            .into_iter()
            .map(|(_, call)| {
                let (id, _): (RequestId, SignerResponse) = borsh::from_slice(&call.args).unwrap();
                id
            })
            .collect()
    }

    #[tokio::test]
    async fn publish_registration__should_hand_the_contract_arguments_to_the_operator() {
        // Given
        let fixture = Fixture::new(&Poll::Unauthorized);
        let session = fixture.session();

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
    async fn step__should_respond_from_the_account_of_the_operator() {
        // Given
        let fixture = Fixture::new(&Poll::Unauthorized);
        let mut session = fixture.session();
        set_open_requests(&fixture, &session, &[7]);

        // When
        session.step().await;

        // Then
        let signed = session
            .keys
            .decrypt_root_secret(&root_secret(&session.keys.public_keys()))
            .unwrap()
            .sign(&request(7))
            .unwrap();
        let response = SignerResponse {
            slot: 1,
            public_key: signed.public_key,
            signatures: signed.signatures,
        };
        let transactions = fixture.submitter.signed_transactions();
        let [transaction] = transactions.as_slice() else {
            panic!("the session should send one transaction");
        };
        let transaction = &transaction.transaction;
        assert_eq!(
            (
                transaction.public_key().to_string(),
                transaction.signer_id().as_str(),
                transaction.receiver_id().as_str()
            ),
            (
                String::from(&session.keys.public_keys().identity),
                OPERATOR,
                "governance.near"
            )
        );
        let [(_, call)] = sent_calls(&fixture).try_into().unwrap();
        assert_eq!(
            (call.method_name.as_str(), call.args),
            (
                method_names::RESPOND,
                borsh::to_vec(&(7_u64, response)).unwrap()
            )
        );
    }

    #[rstest]
    #[case::sent(Ok(()))]
    #[case::not_sent(Err(MockError::RpcError))]
    #[tokio::test(start_paused = true)]
    async fn step__should_respond_again_only_after_the_retry_interval(
        #[case] submission: Result<(), MockError>,
    ) {
        // Given
        let fixture = Fixture::with_submissions(&Poll::Unauthorized, submission);
        let mut session = fixture.session();
        set_open_requests(&fixture, &session, &[7, 8]);

        // When
        for _ in 0..3 {
            session.step().await;
        }
        let before_the_interval = responded_ids(&fixture);
        time::advance(RETRY_INTERVAL).await;
        session.step().await;

        // Then
        assert_eq!(
            (before_the_interval, responded_ids(&fixture)),
            (vec![7, 8], vec![7, 8, 7])
        );
        let nonces: Vec<_> = sent_calls(&fixture)
            .into_iter()
            .map(|(nonce, _)| nonce)
            .collect();
        assert_eq!(nonces, [1_000_000, 1_000_001, 1_000_002]);
    }

    #[tokio::test]
    async fn step__should_forget_requests_that_are_no_longer_open() {
        // Given
        let fixture = Fixture::new(&Poll::Unauthorized);
        let mut session = fixture.session();
        set_open_requests(&fixture, &session, &[7]);
        session.step().await;

        // When
        set_open_requests(&fixture, &session, &[]);
        session.step().await;

        // Then
        assert_eq!(session.attempts, HashMap::new());
    }
}
