//! Queue of signature requests, and the signing budget of each key.

use near_mpc_contract_interface::types::Ed25519PublicKey;
use near_sdk::{AccountId, env, near, require};
use pq_signer_interface::{
    MAX_DIGESTS_PER_REQUEST, MAX_PATH_BYTES, Poll, RequestId, SignatureDigest, SignatureRequest,
    SignatureScheme, SlotId,
};

use crate::{PqGovernance, PqGovernanceExt, now_seconds};

/// More than one, so that the queue shrinks after a burst.
const MAX_EXPIRED_REQUESTS_REMOVED_PER_CALL: usize = 4;

#[near(serializers = [borsh])]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyId {
    caller: AccountId,
    path: String,
    scheme: SignatureScheme,
}

#[near(serializers = [borsh])]
#[derive(Debug)]
pub struct StoredRequest {
    request: SignatureRequest,
    created_at_seconds: u64,
}

#[near]
impl PqGovernance {
    /// Asks every slot to sign the digests with the caller's key for `path` and `scheme`. With no
    /// digests, signers only push the public key.
    ///
    /// Signers push the result to the delivery endpoint, not back to the caller. If the result is
    /// lost, repeat the request: signing is deterministic, so the signatures are the same. Every
    /// request uses up the signing budget, including a repeated one.
    pub fn request_signature(
        &mut self,
        path: String,
        scheme: SignatureScheme,
        digests: Vec<SignatureDigest>,
    ) -> RequestId {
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
        self.remove_expired_requests();

        let request_id = self.next_request_id;
        self.next_request_id = request_id
            .checked_add(1)
            .expect("the number of requests should fit in a u64");
        self.requests.insert(
            request_id,
            StoredRequest {
                request: SignatureRequest {
                    id: request_id,
                    caller,
                    path,
                    scheme,
                    digests,
                },
                created_at_seconds: now_seconds(),
            },
        );
        request_id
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
        BRIDGE, NOW_SECONDS, OPERATOR, OTHER_REQUESTER, OWNER, REQUEST_TTL_SECONDS, SLOT, call_as,
        contract, contract_with_signer, signer_identity,
    };
    use rstest::rstest;

    const PATH: &str = "treasury";

    fn digests(count: usize) -> Vec<SignatureDigest> {
        vec![SignatureDigest::new([7; 32]); count]
    }

    fn request(contract: &mut PqGovernance, now_seconds: u64, digest_count: usize) -> RequestId {
        call_as(BRIDGE, now_seconds);
        contract.request_signature(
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
    fn request_signature__should_queue_all_digests_as_one_request(#[case] digest_count: usize) {
        // Given
        let mut contract = contract();

        // When
        let id = request(&mut contract, NOW_SECONDS, digest_count);

        // Then
        assert_eq!(
            contract.requests.get(&id).unwrap().request,
            SignatureRequest {
                id: 0,
                caller: BRIDGE.parse().unwrap(),
                path: PATH.to_string(),
                scheme: SignatureScheme::BonsaiZcash,
                digests: digests(digest_count),
            }
        );
        assert_eq!(
            signatures_used(&contract, BRIDGE),
            u64::try_from(digest_count).unwrap()
        );
    }

    #[test]
    #[should_panic(expected = "the caller may not request signatures")]
    fn request_signature__should_reject_other_callers() {
        // Given
        let mut contract = contract();
        call_as(OPERATOR, NOW_SECONDS);

        // When
        contract.request_signature(PATH.to_string(), SignatureScheme::BonsaiZcash, digests(1));
    }

    #[test]
    #[should_panic(expected = "the caller may not request signatures")]
    fn request_signature__should_reject_a_removed_requester() {
        // Given
        let mut contract = contract();
        call_as(OWNER, NOW_SECONDS);
        contract.remove_requester(BRIDGE.parse().unwrap());

        // When
        request(&mut contract, NOW_SECONDS, 1);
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
    fn request_signature__should_enforce_the_budget(#[case] digest_count: usize) {
        // Given
        let max = SignatureScheme::BonsaiZcash.max_signatures();
        let mut contract = contract_with_used_signatures(max - 2);

        // When
        request(&mut contract, NOW_SECONDS, digest_count);

        // Then
        assert_eq!(signatures_used(&contract, BRIDGE), max);
    }

    #[test]
    fn request_signature__should_count_the_budget_of_each_caller_separately() {
        // Given
        let max = SignatureScheme::BonsaiZcash.max_signatures();
        let mut contract = contract_with_used_signatures(max);
        call_as(OWNER, NOW_SECONDS);
        contract.add_requester(OTHER_REQUESTER.parse().unwrap());
        call_as(OTHER_REQUESTER, NOW_SECONDS);

        // When
        contract.request_signature(PATH.to_string(), SignatureScheme::BonsaiZcash, digests(1));

        // Then
        assert_eq!(
            (
                signatures_used(&contract, BRIDGE),
                signatures_used(&contract, OTHER_REQUESTER)
            ),
            (max, 1)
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
