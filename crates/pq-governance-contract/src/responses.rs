//! Returns signatures to the contract that requested them, with yield/resume.

use near_mpc_contract_interface::types::Ed25519PublicKey;
use near_sdk::{
    CurveType, Gas, GasWeight, Promise, PromiseError, PromiseOrValue, YieldId, env, near, require,
};
use pq_signer_interface::{
    RequestId, SignatureDigest, SignatureRequest, SignatureScheme, SignerResponse, SlotId,
};

use crate::{PqGovernance, PqGovernanceExt};

/// A receipt can carry 4 MiB.
const MAX_RESULT_BYTES: usize = 4_000_000;

const RETURN_SIGNATURES: &str = "return_signatures";
const RETURN_SIGNATURES_BASE_GAS: Gas = Gas::from_tgas(10);
/// Covers reading the signatures, deleting them and sending them to the caller.
const RETURN_SIGNATURES_GAS_PER_BYTE: Gas = Gas::from_gas(150_000_000);
const FAIL_ON_TIMEOUT_GAS: Gas = Gas::from_tgas(2);

/// A call to [`PqGovernance::sign`] that waits for its signers.
#[near(serializers = [borsh])]
#[derive(Debug)]
pub struct PendingRequest {
    yield_id: YieldId,
    pub(crate) request: SignatureRequest,
    min_slots: usize,
    /// The slots whose responses are stored.
    responded: Vec<SlotId>,
}

#[near]
impl PqGovernance {
    /// Signs the digests with the caller's key for `path` and `scheme`. With no digests, signers
    /// only return the public key.
    ///
    /// Returns a borsh-encoded `Vec<SignerResponse>` with the first `min_slots` slots that respond.
    /// A 2-of-3 multisig needs two of them.
    ///
    /// Fails if too few slots respond within 200 blocks. The caller can then repeat the call:
    /// signing is deterministic, so the signatures are the same. Every call uses up the signing
    /// budget, including a repeated one.
    ///
    /// The caller pays the gas for returning the signatures. For 40 Bonsai signatures of one slot,
    /// attach at least 100 Tgas.
    pub fn sign(
        &mut self,
        path: String,
        scheme: SignatureScheme,
        digests: Vec<SignatureDigest>,
        min_slots: SlotId,
    ) -> Promise {
        let digest_count = digests.len();
        let min_slots = usize::from(min_slots);
        require!(
            (1..=self.slot_operators.len()).contains(&min_slots),
            "min_slots must be between 1 and the number of slots"
        );
        let request = self.accept_request(path, scheme, digests);

        let result_bytes = scheme
            .signature_bytes()
            .checked_mul(digest_count)
            .and_then(|bytes| bytes.checked_mul(min_slots))
            .filter(|bytes| *bytes <= MAX_RESULT_BYTES)
            .unwrap_or_else(|| env::panic_str("the signatures do not fit in one result"));
        let result_bytes = u64::try_from(result_bytes).expect("usize should fit in a u64");
        let gas = RETURN_SIGNATURES_GAS_PER_BYTE
            .checked_mul(result_bytes)
            .and_then(|gas| gas.checked_add(RETURN_SIGNATURES_BASE_GAS))
            .expect("the gas for a result should fit in a u64");

        let args = borsh::to_vec(&request.id).expect("a request id should serialize");
        let (promise, yield_id) = Promise::new_yield(RETURN_SIGNATURES, args, gas, GasWeight(0));
        self.pending.insert(
            request.id,
            PendingRequest {
                yield_id,
                request,
                min_slots,
                responded: Vec::new(),
            },
        );
        promise
    }

    /// Only for active signers, which call this from the account of their slot's operator.
    pub fn respond(
        &mut self,
        #[serializer(borsh)] request_id: RequestId,
        #[serializer(borsh)] response: SignerResponse,
    ) {
        require!(!self.paused, "the signer is paused");
        let slot = response.slot;
        self.assert_signer(slot);
        require!(
            self.pending
                .get(&request_id)
                .is_some_and(|pending| self.awaits_response(pending, slot)),
            "the request does not need a response from the slot"
        );
        let pending = self
            .pending
            .get_mut(&request_id)
            .expect("the request should be pending");
        require!(
            response.signatures.len() == pending.request.digests.len()
                && response
                    .signatures
                    .iter()
                    .all(|signature| signature.len() == pending.request.scheme.signature_bytes()),
            "the response does not match the request"
        );

        pending.responded.push(slot);
        if pending.responded.len() == pending.min_slots {
            // The signatures are too large for the payload, so the callback reads them from storage.
            pending
                .yield_id
                .resume([])
                .unwrap_or_else(|_| env::panic_str("the request has expired"));
        }
        self.responses.insert((request_id, slot), response);
    }

    /// Runs once enough slots have responded, or when the request expires.
    #[private]
    #[result_serializer(borsh)]
    pub fn return_signatures(
        &mut self,
        #[serializer(borsh)] request_id: RequestId,
        #[callback_result] resumed: Result<(), PromiseError>,
    ) -> PromiseOrValue<Vec<SignerResponse>> {
        let pending = self
            .pending
            .remove(&request_id)
            .expect("the request should be pending");
        let responses = pending
            .responded
            .into_iter()
            .map(|slot| {
                self.responses
                    .remove(&(request_id, slot))
                    .expect("the response should be stored")
            })
            .collect();
        match resumed {
            Ok(()) => PromiseOrValue::Value(responses),
            // Failing here would restore the state that was just removed.
            Err(_) => Self::ext_self()
                .with_static_gas(FAIL_ON_TIMEOUT_GAS)
                .with_unused_gas_weight(0)
                .fail_on_timeout()
                .into(),
        }
    }

    #[private]
    pub fn fail_on_timeout() {
        env::panic_str("too few signers responded in time");
    }
}

impl PqGovernance {
    pub(crate) fn awaits_response(&self, pending: &PendingRequest, slot: SlotId) -> bool {
        pending.request.id >= self.first_valid_request_id
            && pending.responded.len() < pending.min_slots
            && !pending.responded.contains(&slot)
    }

    fn assert_signer(&self, slot: SlotId) {
        let key = env::signer_account_pk();
        let is_signer = key.curve_type() == CurveType::ED25519
            && <[u8; 32]>::try_from(&key.as_bytes()[1..])
                .ok()
                .and_then(|identity| self.active_signer(slot, &Ed25519PublicKey(identity)))
                .is_some_and(|signer| signer.operator == env::predecessor_account_id());
        require!(is_signer, "the caller is not an active signer of the slot");
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::{
        registration::Registration,
        test_utils::{
            BRIDGE, NOW_SECONDS, OPERATOR, OWNER, SLOT, call_as, call_with_key,
            contract_with_signer, registration, signer_identity, store_registration,
        },
    };
    use pq_signer_interface::Poll;
    use rstest::rstest;

    const OTHER_SLOT: SlotId = 1;
    const PATH: &str = "treasury";
    const SCHEME: SignatureScheme = SignatureScheme::BonsaiZcash;

    /// [`OPERATOR`] runs a signer in both slots and may also request signatures, because the mocked
    /// blockchain forgets yielded promises when the caller changes.
    fn contract_with_two_slots() -> PqGovernance {
        let mut contract = contract_with_signer();
        let operator = OPERATOR.parse().unwrap();
        contract.set_slot_operator(OTHER_SLOT, OPERATOR.parse().unwrap());
        contract.add_requester(operator);
        store_registration(
            &mut contract,
            Registration {
                slot: OTHER_SLOT,
                ..registration(1)
            },
            u64::MAX,
        );
        call_as_signer();
        contract
    }

    fn call_as_signer() {
        call_with_key(OPERATOR, signer_identity().0, NOW_SECONDS);
    }

    fn digests() -> Vec<SignatureDigest> {
        vec![SignatureDigest::new([7; 32]), SignatureDigest::new([8; 32])]
    }

    /// Returns the id of the request.
    fn sign(contract: &mut PqGovernance, min_slots: SlotId) -> RequestId {
        let request_id = contract.next_request_id;
        contract
            .sign(PATH.to_string(), SCHEME, digests(), min_slots)
            .detach();
        request_id
    }

    fn response(slot: SlotId) -> SignerResponse {
        SignerResponse {
            slot,
            public_key: vec![slot; 40],
            signatures: vec![vec![slot; SCHEME.signature_bytes()]; 2],
        }
    }

    fn polled_requests(contract: &PqGovernance, slot: SlotId) -> Vec<SignatureRequest> {
        let Poll::Active { requests, .. } = contract.poll(slot, signer_identity()) else {
            panic!("the signer should be active");
        };
        requests
    }

    fn polled_ids(contract: &PqGovernance) -> [Vec<RequestId>; 2] {
        [SLOT, OTHER_SLOT].map(|slot| {
            polled_requests(contract, slot)
                .into_iter()
                .map(|request| request.id)
                .collect()
        })
    }

    fn assert_nothing_stored(contract: &PqGovernance, request_id: RequestId) {
        assert!(contract.pending.get(&request_id).is_none());
        for slot in [SLOT, OTHER_SLOT] {
            assert_eq!(contract.responses.get(&(request_id, slot)), None);
        }
    }

    #[test]
    fn sign__should_hand_the_request_to_every_slot() {
        // Given
        let mut contract = contract_with_two_slots();

        // When
        let id = sign(&mut contract, 1);

        // Then
        let expected = vec![SignatureRequest {
            id,
            caller: OPERATOR.parse().unwrap(),
            path: PATH.to_string(),
            scheme: SCHEME,
            digests: digests(),
        }];
        assert_eq!(
            [SLOT, OTHER_SLOT].map(|slot| polled_requests(&contract, slot)),
            [expected.clone(), expected]
        );
        assert_eq!(
            contract.signatures_used(OPERATOR.parse().unwrap(), PATH.to_string(), SCHEME),
            2
        );
    }

    #[rstest]
    #[case::no_slot(0)]
    #[case::more_slots_than_exist(3)]
    #[should_panic(expected = "min_slots must be between 1 and the number of slots")]
    fn sign__should_reject_an_impossible_number_of_slots(#[case] min_slots: SlotId) {
        // Given
        let mut contract = contract_with_two_slots();

        // When
        sign(&mut contract, min_slots);
    }

    #[test]
    #[should_panic(expected = "the signatures do not fit in one result")]
    fn sign__should_reject_a_result_that_no_receipt_can_carry() {
        // Given
        let mut contract = contract_with_two_slots();
        contract.slot_operators = vec![OPERATOR.parse().unwrap(); 13];
        let digests = vec![SignatureDigest::new([7; 32]); 40];

        // When
        contract
            .sign(PATH.to_string(), SCHEME, digests, 13)
            .detach();
    }

    #[test]
    #[should_panic(expected = "the caller may not request signatures")]
    fn sign__should_reject_other_callers() {
        // Given
        let mut contract = contract_with_two_slots();
        call_as("stranger.near", NOW_SECONDS);

        // When
        sign(&mut contract, 1);
    }

    #[rstest]
    #[case::one_slot(1, &[SLOT])]
    #[case::two_slots(2, &[OTHER_SLOT, SLOT])]
    fn return_signatures__should_return_the_responses_once(
        #[case] min_slots: SlotId,
        #[case] responding: &[SlotId],
    ) {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, min_slots);
        for slot in responding {
            contract.respond(id, response(*slot));
        }

        // When
        let result = contract.return_signatures(id, Ok(()));

        // Then
        let PromiseOrValue::Value(responses) = result else {
            panic!("the signatures should be returned");
        };
        let expected: Vec<_> = responding.iter().copied().map(response).collect();
        assert_eq!(responses, expected);
        assert_nothing_stored(&contract, id);
    }

    #[test]
    fn return_signatures__should_clean_up_an_expired_request() {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, 2);
        contract.respond(id, response(SLOT));

        // When
        let result = contract.return_signatures(id, Err(PromiseError::Failed));

        // Then
        assert!(matches!(result, PromiseOrValue::Promise(_)));
        result.detach();
        assert_nothing_stored(&contract, id);
    }

    #[rstest]
    #[case::one_slot(1, [vec![], vec![]])]
    #[case::two_slots(2, [vec![], vec![0]])]
    fn poll__should_skip_requests_that_do_not_need_the_slot(
        #[case] min_slots: SlotId,
        #[case] expected: [Vec<RequestId>; 2],
    ) {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, min_slots);

        // When
        contract.respond(id, response(SLOT));

        // Then
        assert_eq!(polled_ids(&contract), expected);
    }

    #[test]
    fn poll__should_return_a_limited_number_of_requests() {
        // Given
        let mut contract = contract_with_two_slots();

        // When
        for _ in 0..17 {
            sign(&mut contract, 1);
        }

        // Then
        let first: Vec<_> = (0..16).collect();
        assert_eq!(polled_ids(&contract), [first.clone(), first]);
    }

    /// A contract with one request from before a pause and one from after it.
    fn contract_after_a_pause() -> (PqGovernance, [RequestId; 2]) {
        let mut contract = contract_with_two_slots();
        let before = sign(&mut contract, 1);
        call_as(OWNER, NOW_SECONDS);
        contract.pause();
        contract.unpause();
        call_as_signer();
        let after = sign(&mut contract, 1);
        (contract, [before, after])
    }

    #[test]
    fn poll__should_skip_requests_from_before_a_pause() {
        // When
        let (contract, [_, after]) = contract_after_a_pause();

        // Then
        assert_eq!(polled_ids(&contract), [vec![after], vec![after]]);
    }

    #[test]
    #[should_panic(expected = "the request does not need a response from the slot")]
    fn respond__should_reject_a_request_from_before_a_pause() {
        // Given
        let (mut contract, [before, _]) = contract_after_a_pause();

        // When
        contract.respond(before, response(SLOT));
    }

    #[rstest]
    #[case::same_slot_again(2, SLOT)]
    #[case::enough_slots(1, OTHER_SLOT)]
    #[should_panic(expected = "the request does not need a response from the slot")]
    fn respond__should_reject_a_response_that_is_not_needed(
        #[case] min_slots: SlotId,
        #[case] slot: SlotId,
    ) {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, min_slots);
        contract.respond(id, response(SLOT));

        // When
        contract.respond(id, response(slot));
    }

    #[test]
    #[should_panic(expected = "the request does not need a response from the slot")]
    fn respond__should_reject_an_unknown_request() {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, 1);

        // When
        contract.respond(id + 1, response(SLOT));
    }

    #[rstest]
    #[case::operator_with_another_key(OPERATOR, [9; 32])]
    #[case::another_account_with_the_key(BRIDGE, signer_identity().0)]
    #[should_panic(expected = "the caller is not an active signer of the slot")]
    fn respond__should_reject_other_callers(#[case] caller: &str, #[case] key: [u8; 32]) {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, 1);
        call_with_key(caller, key, NOW_SECONDS);

        // When
        contract.respond(id, response(SLOT));
    }

    #[test]
    #[should_panic(expected = "the signer is paused")]
    fn respond__should_reject_responses_while_paused() {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, 1);
        call_as(OWNER, NOW_SECONDS);
        contract.pause();
        call_as_signer();

        // When
        contract.respond(id, response(SLOT));
    }

    #[rstest]
    #[case::missing_signature(vec![vec![0; SCHEME.signature_bytes()]])]
    #[case::wrong_size(vec![vec![0; SCHEME.signature_bytes()], vec![0; 1]])]
    #[should_panic(expected = "the response does not match the request")]
    fn respond__should_reject_malformed_signatures(#[case] signatures: Vec<Vec<u8>>) {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, 1);

        // When
        contract.respond(
            id,
            SignerResponse {
                signatures,
                ..response(SLOT)
            },
        );
    }

    #[test]
    #[should_panic(expected = "the request has expired")]
    fn respond__should_fail_if_the_request_can_no_longer_be_resumed() {
        // Given
        let mut contract = contract_with_two_slots();
        let id = sign(&mut contract, 1);
        // The mocked blockchain forgets the yielded promise.
        call_as_signer();

        // When
        contract.respond(id, response(SLOT));
    }
}
