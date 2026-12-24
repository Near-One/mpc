//! Queue of signature requests, and the signing budget of each key.

use bonsai_signer_interface::{
    KeyMode, MAX_DIGESTS_PER_REQUEST, MAX_PATH_BYTES, Poll, RequestId, SignatureDigest,
    SignatureRequest, SlotId,
};
use near_mpc_contract_interface::types::Ed25519PublicKey;
use near_sdk::{env, near, require};

use crate::{BonsaiGovernance, BonsaiGovernanceExt, now_seconds};

/// More than one, so that the queue shrinks after a burst.
const MAX_EXPIRED_REQUESTS_REMOVED_PER_CALL: usize = 4;

#[near(serializers = [borsh])]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyId {
    path: String,
    mode: KeyMode,
}

#[near(serializers = [borsh])]
#[derive(Debug)]
pub struct StoredRequest {
    request: SignatureRequest,
    created_at_seconds: u64,
}

#[near]
impl BonsaiGovernance {
    /// Asks every slot to sign the digests with the caller's key for `path` and `mode`. With no
    /// digests, signers only push the public key.
    ///
    /// Signers push the result to the delivery endpoint, not back to the caller. If the result is
    /// lost, repeat the request: signing is deterministic, so the signatures are the same. Every
    /// request uses up the signing budget, including a repeated one.
    pub fn request_signature(
        &mut self,
        path: String,
        mode: KeyMode,
        digests: Vec<SignatureDigest>,
    ) -> RequestId {
        let caller = env::predecessor_account_id();
        require!(
            caller == self.requester,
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
                path: path.clone(),
                mode,
            },
            digests.len(),
        );
        self.remove_expired_requests();

        let id = self.next_request_id;
        self.next_request_id = id
            .checked_add(1)
            .expect("the number of requests should fit in a u64");
        self.requests.insert(
            id,
            StoredRequest {
                request: SignatureRequest {
                    id,
                    caller,
                    path,
                    mode,
                    digests,
                },
                created_at_seconds: now_seconds(),
            },
        );
        id
    }

    /// Everything a signer needs to know: whether it may sign, its root secret, and the first open
    /// request with at least the id `from_request_id`.
    pub fn poll(
        &self,
        slot: SlotId,
        identity: Ed25519PublicKey,
        from_request_id: RequestId,
    ) -> Poll {
        let Some(signer) = self.active_signer(slot, &identity) else {
            return Poll::Unauthorized;
        };
        if self.paused {
            return Poll::Paused;
        }
        let next_request = self
            .requests
            .get(&from_request_id.max(self.oldest_request_id))
            .map(|stored| stored.request.clone());
        Poll::Active {
            root_secret: signer.root_secret.clone(),
            next_request,
        }
    }

    pub fn signatures_used(&self, path: String, mode: KeyMode) -> u64 {
        self.signatures_used
            .get(&KeyId { path, mode })
            .copied()
            .unwrap_or(0)
    }
}

impl BonsaiGovernance {
    fn use_budget(&mut self, key: KeyId, signatures: usize) {
        if signatures == 0 {
            return;
        }
        let signatures = u64::try_from(signatures).expect("usize should fit in a u64");
        let max = key.mode.max_signatures();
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

    fn remove_expired_requests(&mut self) {
        let now = now_seconds();
        for _ in 0..MAX_EXPIRED_REQUESTS_REMOVED_PER_CALL {
            let id = self.oldest_request_id;
            let is_expired = self.requests.get(&id).is_some_and(|stored| {
                now.saturating_sub(stored.created_at_seconds) > self.request_ttl_seconds
            });
            if !is_expired {
                return;
            }
            self.requests.remove(&id);
            self.oldest_request_id = id
                .checked_add(1)
                .expect("the number of requests should fit in a u64");
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::test_utils::{
        BRIDGE, NOW_SECONDS, OPERATOR, OWNER, REQUEST_TTL_SECONDS, SLOT, call_as, contract,
        contract_with_signer, signer_identity,
    };
    use rstest::rstest;

    const PATH: &str = "treasury";

    fn digests(count: usize) -> Vec<SignatureDigest> {
        vec![SignatureDigest::new([7; 32]); count]
    }

    fn request(
        contract: &mut BonsaiGovernance,
        now_seconds: u64,
        digest_count: usize,
    ) -> RequestId {
        call_as(BRIDGE, now_seconds);
        contract.request_signature(PATH.to_string(), KeyMode::Regular, digests(digest_count))
    }

    #[test]
    fn request_signature__should_queue_the_request_and_use_the_budget() {
        // Given
        let mut contract = contract();

        // When
        let id = request(&mut contract, NOW_SECONDS, 2);

        // Then
        assert_eq!(
            contract.requests.get(&id).unwrap().request,
            SignatureRequest {
                id: 0,
                caller: BRIDGE.parse().unwrap(),
                path: PATH.to_string(),
                mode: KeyMode::Regular,
                digests: digests(2),
            }
        );
        assert_eq!(
            contract.signatures_used(PATH.to_string(), KeyMode::Regular),
            2
        );
    }

    #[test]
    #[should_panic(expected = "the caller may not request signatures")]
    fn request_signature__should_reject_other_callers() {
        // Given
        let mut contract = contract();
        call_as(OPERATOR, NOW_SECONDS);

        // When
        contract.request_signature(PATH.to_string(), KeyMode::Regular, digests(1));
    }

    #[test]
    #[should_panic(expected = "the signer is paused")]
    fn request_signature__should_reject_requests_while_paused() {
        // Given
        let mut contract = contract();
        contract.pause();

        // When
        request(&mut contract, NOW_SECONDS, 1);
    }

    #[test]
    #[should_panic(expected = "too many digests in one request")]
    fn request_signature__should_limit_the_number_of_digests() {
        // Given
        let mut contract = contract();

        // When
        request(&mut contract, NOW_SECONDS, MAX_DIGESTS_PER_REQUEST + 1);
    }

    #[rstest]
    #[case::fills_the_budget(1)]
    #[should_panic(expected = "the signing budget of the key is used up")]
    #[case::exceeds_the_budget(2)]
    fn request_signature__should_enforce_the_budget(#[case] digest_count: usize) {
        // Given
        let mut contract = contract();
        let key = KeyId {
            path: PATH.to_string(),
            mode: KeyMode::Regular,
        };
        let max = KeyMode::Regular.max_signatures();
        contract.signatures_used.insert(key, max - 1);

        // When
        request(&mut contract, NOW_SECONDS, digest_count);

        // Then
        assert_eq!(
            contract.signatures_used(PATH.to_string(), KeyMode::Regular),
            max
        );
    }

    #[rstest]
    #[case::from_the_start(0, Some(1))]
    #[case::from_an_open_request(2, Some(2))]
    #[case::after_the_last_request(3, None)]
    fn poll__should_return_the_next_open_request(
        #[case] from_request_id: RequestId,
        #[case] expected: Option<RequestId>,
    ) {
        // Given
        let mut contract = contract_with_signer();
        request(&mut contract, NOW_SECONDS, 1);
        request(&mut contract, NOW_SECONDS + 1, 1);
        request(&mut contract, NOW_SECONDS + REQUEST_TTL_SECONDS + 1, 1);

        // When
        let poll = contract.poll(SLOT, signer_identity(), from_request_id);

        // Then
        let Poll::Active { next_request, .. } = poll else {
            panic!("the signer should be active");
        };
        assert_eq!(next_request.map(|request| request.id), expected);
    }

    #[test]
    fn poll__should_hold_back_requests_while_paused() {
        // Given
        let mut contract = contract_with_signer();
        request(&mut contract, NOW_SECONDS, 1);
        call_as(OWNER, NOW_SECONDS);

        // When
        contract.pause();

        // Then
        assert_eq!(contract.poll(SLOT, signer_identity(), 0), Poll::Paused);
    }

    #[test]
    fn request_signature__should_remove_expired_requests() {
        // Given
        let mut contract = contract();
        request(&mut contract, NOW_SECONDS, 1);
        request(&mut contract, NOW_SECONDS + 1, 1);

        // When
        request(&mut contract, NOW_SECONDS + REQUEST_TTL_SECONDS + 1, 1);

        // Then
        let open: Vec<_> = (0..3)
            .filter(|id| contract.requests.contains_key(id))
            .collect();
        assert_eq!((open, contract.oldest_request_id), (vec![1, 2], 1));
    }
}
