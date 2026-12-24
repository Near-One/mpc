//! Accepts signature requests, and counts the signing budget of each key.

use near_mpc_contract_interface::types::Ed25519PublicKey;
use near_sdk::{AccountId, env, near, require};
use pq_signer_interface::{
    MAX_DIGESTS_PER_REQUEST, MAX_PATH_BYTES, Poll, SignatureDigest, SignatureRequest,
    SignatureScheme, SlotId,
};

use crate::{PqGovernance, PqGovernanceExt};

/// Bounds the gas of [`PqGovernance::poll`].
const MAX_POLLED_REQUESTS: usize = 16;

#[near(serializers = [borsh])]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyId {
    caller: AccountId,
    path: String,
    scheme: SignatureScheme,
}

#[near]
impl PqGovernance {
    /// Everything a signer needs to know: whether it may sign, its root secret, and the requests
    /// that wait for its slot.
    pub fn poll(&self, slot: SlotId, identity: Ed25519PublicKey) -> Poll {
        let Some(signer) = self.active_signer(slot, &identity) else {
            return Poll::Unauthorized;
        };
        if !self.can_sign(slot) {
            return Poll::Paused;
        }
        Poll::Active {
            root_secret: signer.root_secret.clone(),
            operator: signer.operator.clone(),
            requests: self
                .pending
                .values()
                .filter(|pending| self.awaits_response(pending, slot))
                .take(MAX_POLLED_REQUESTS)
                .map(|pending| pending.request.clone())
                .collect(),
        }
    }

    pub fn signatures_used(&self, caller: AccountId, path: String, scheme: SignatureScheme) -> u64 {
        self.signatures_used
            .get(&KeyId {
                caller,
                path,
                scheme,
            })
            .copied()
            .unwrap_or(0)
    }
}

impl PqGovernance {
    /// Checks the caller, and counts the signatures against the budget of its key.
    pub(crate) fn accept_request(
        &mut self,
        path: String,
        scheme: SignatureScheme,
        digests: Vec<SignatureDigest>,
    ) -> SignatureRequest {
        let caller = env::predecessor_account_id();
        require!(
            self.requesters.contains(&caller),
            "the caller may not request signatures"
        );
        require!(!self.paused, "the signer is paused");
        require!(path.len() <= MAX_PATH_BYTES, "the path is too long");
        require!(
            digests.len() <= MAX_DIGESTS_PER_REQUEST,
            "too many digests in one request"
        );

        self.use_budget(
            KeyId {
                caller: caller.clone(),
                path: path.clone(),
                scheme,
            },
            digests.len(),
        );

        let request_id = self.next_request_id;
        self.next_request_id = request_id
            .checked_add(1)
            .expect("the number of requests should fit in a u64");
        SignatureRequest {
            id: request_id,
            caller,
            path,
            scheme,
            digests,
        }
    }

    fn use_budget(&mut self, key: KeyId, signatures: usize) {
        if signatures == 0 {
            return;
        }
        let signatures = u64::try_from(signatures).expect("usize should fit in a u64");
        let max = key.scheme.max_signatures();
        let used = self
            .signatures_used
            .get(&key)
            .copied()
            .unwrap_or(0)
            .checked_add(signatures)
            .filter(|used| *used <= max)
            .unwrap_or_else(|| env::panic_str("the signing budget of the key is used up"));
        self.signatures_used.insert(key, used);
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::test_utils::{
        BRIDGE, NOW_SECONDS, OPERATOR, OTHER_REQUESTER, OWNER, SLOT, call_as, contract,
        contract_with_signer, signer_identity,
    };
    use rstest::rstest;

    const PATH: &str = "treasury";

    fn digests(count: usize) -> Vec<SignatureDigest> {
        vec![SignatureDigest::new([7; 32]); count]
    }

    fn request(contract: &mut PqGovernance, digest_count: usize) -> SignatureRequest {
        call_as(BRIDGE, NOW_SECONDS);
        contract.accept_request(
            PATH.to_string(),
            SignatureScheme::BonsaiZcash,
            digests(digest_count),
        )
    }

    fn signatures_used(contract: &PqGovernance, caller: &str) -> u64 {
        contract.signatures_used(
            caller.parse().unwrap(),
            PATH.to_string(),
            SignatureScheme::BonsaiZcash,
        )
    }

    #[rstest]
    #[case::only_the_public_key(0)]
    #[case::largest_request(MAX_DIGESTS_PER_REQUEST)]
    #[should_panic(expected = "too many digests in one request")]
    #[case::too_large(MAX_DIGESTS_PER_REQUEST + 1)]
    fn accept_request__should_return_the_request_of_the_caller(#[case] digest_count: usize) {
        // Given
        let mut contract = contract();

        // When
        let accepted = request(&mut contract, digest_count);

        // Then
        let expected = SignatureRequest {
            id: 0,
            caller: BRIDGE.parse().unwrap(),
            path: PATH.to_string(),
            scheme: SignatureScheme::BonsaiZcash,
            digests: digests(digest_count),
        };
        assert_eq!(accepted, expected);
        assert_eq!(
            signatures_used(&contract, BRIDGE),
            u64::try_from(digest_count).unwrap()
        );
    }

    #[test]
    #[should_panic(expected = "the caller may not request signatures")]
    fn accept_request__should_reject_other_callers() {
        // Given
        let mut contract = contract();
        call_as(OPERATOR, NOW_SECONDS);

        // When
        contract.accept_request(PATH.to_string(), SignatureScheme::BonsaiZcash, digests(1));
    }

    #[test]
    #[should_panic(expected = "the caller may not request signatures")]
    fn accept_request__should_reject_a_removed_requester() {
        // Given
        let mut contract = contract();
        call_as(OWNER, NOW_SECONDS);
        contract.remove_requester(BRIDGE.parse().unwrap());

        // When
        request(&mut contract, 1);
    }

    #[test]
    #[should_panic(expected = "the signer is paused")]
    fn accept_request__should_reject_requests_while_paused() {
        // Given
        let mut contract = contract();
        contract.pause();

        // When
        request(&mut contract, 1);
    }

    fn contract_with_used_signatures(used: u64) -> PqGovernance {
        let mut contract = contract();
        contract.signatures_used.insert(
            KeyId {
                caller: BRIDGE.parse().unwrap(),
                path: PATH.to_string(),
                scheme: SignatureScheme::BonsaiZcash,
            },
            used,
        );
        contract
    }

    #[rstest]
    #[case::fills_the_budget(2)]
    #[should_panic(expected = "the signing budget of the key is used up")]
    #[case::exceeds_the_budget(3)]
    fn accept_request__should_enforce_the_budget(#[case] digest_count: usize) {
        // Given
        let max = SignatureScheme::BonsaiZcash.max_signatures();
        let mut contract = contract_with_used_signatures(max - 2);

        // When
        request(&mut contract, digest_count);

        // Then
        assert_eq!(signatures_used(&contract, BRIDGE), max);
    }

    #[test]
    fn accept_request__should_count_the_budget_of_each_caller_separately() {
        // Given
        let max = SignatureScheme::BonsaiZcash.max_signatures();
        let mut contract = contract_with_used_signatures(max);
        call_as(OWNER, NOW_SECONDS);
        contract.add_requester(OTHER_REQUESTER.parse().unwrap());
        call_as(OTHER_REQUESTER, NOW_SECONDS);

        // When
        contract.accept_request(PATH.to_string(), SignatureScheme::BonsaiZcash, digests(1));

        // Then
        assert_eq!(
            (
                signatures_used(&contract, BRIDGE),
                signatures_used(&contract, OTHER_REQUESTER)
            ),
            (max, 1)
        );
    }

    #[test]
    fn accept_request__should_give_every_request_its_own_id() {
        // Given
        let mut contract = contract();

        // When
        let ids = [request(&mut contract, 1).id, request(&mut contract, 1).id];

        // Then
        assert_eq!(ids, [0, 1]);
    }

    #[test]
    fn poll__should_withhold_the_root_secret_while_paused() {
        // Given
        let mut contract = contract_with_signer();
        call_as(OWNER, NOW_SECONDS);

        // When
        contract.pause();

        // Then
        assert_eq!(contract.poll(SLOT, signer_identity()), Poll::Paused);
    }
}
