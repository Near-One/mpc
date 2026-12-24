//! Decides which signers receive the root secret of the signing keys, hands signature requests to
//! them, and returns the signatures to the callers.
//!
//! The account id of this contract is part of every signing key: if the account is lost, so are the
//! keys.
//!
//! See `docs/design/pq-signer.md` for the design.

mod registration;
mod requests;
mod responses;

use mpc_primitives::hash::{GenesisHash, NodeImageHash};
use near_mpc_contract_interface::types::DomainId;
use near_sdk::{
    AccountId, BorshStorageKey, PanicOnDefault, env, near, require,
    store::{IterableMap, LookupMap},
};
use pq_signer_interface::{ImageApproval, InitArgs, RequestId, SignerResponse, SlotId};

use crate::{registration::RegisteredSigner, requests::KeyId, responses::PendingRequest};

/// The most cosigners that a Zcash input can check.
const MAX_SLOTS: usize = 20;

#[near(contract_state)]
#[derive(Debug, PanicOnDefault)]
pub struct PqGovernance {
    owner: AccountId,
    proposed_owner: Option<AccountId>,
    requesters: Vec<AccountId>,
    slot_operators: Vec<AccountId>,
    mpc_contract: AccountId,
    ckd_domain_id: DomainId,
    tee_verifier: AccountId,
    genesis_hash: GenesisHash,
    image_approval_delay_seconds: u64,
    paused: bool,
    images: Vec<ApprovedImage>,
    /// Oldest first.
    signers: LookupMap<SlotId, Vec<RegisteredSigner>>,
    /// Never decreases, so a key stays within its budget even if every signer loses its state.
    signatures_used: LookupMap<KeyId, u64>,
    next_request_id: RequestId,
    /// Earlier requests are from before a pause, and must not be signed any more.
    first_valid_request_id: RequestId,
    pending: IterableMap<RequestId, PendingRequest>,
    /// Only responses to pending requests.
    responses: LookupMap<(RequestId, SlotId), SignerResponse>,
}

#[near(serializers = [borsh])]
#[derive(Debug)]
struct ApprovedImage {
    approval: ImageApproval,
    usable_from_seconds: u64,
}

#[near(serializers = [borsh])]
#[derive(BorshStorageKey)]
enum StorageKey {
    Signers,
    SignaturesUsed,
    Pending,
    Responses,
}

#[near]
impl PqGovernance {
    #[init]
    pub fn init(args: InitArgs) -> Self {
        require!(
            (1..=MAX_SLOTS).contains(&args.slot_operators.len()),
            "the number of slots must be between 1 and 20"
        );
        Self {
            owner: args.owner,
            proposed_owner: None,
            requesters: args.requesters,
            slot_operators: args.slot_operators,
            mpc_contract: args.mpc_contract,
            ckd_domain_id: args.ckd_domain_id,
            tee_verifier: args.tee_verifier,
            genesis_hash: args.genesis_hash,
            image_approval_delay_seconds: args.image_approval_delay_seconds,
            paused: false,
            images: Vec::new(),
            signers: LookupMap::new(StorageKey::Signers),
            signatures_used: LookupMap::new(StorageKey::SignaturesUsed),
            next_request_id: 0,
            first_valid_request_id: 0,
            pending: IterableMap::new(StorageKey::Pending),
            responses: LookupMap::new(StorageKey::Responses),
        }
    }

    /// Signers can use the image once the approval delay has passed.
    pub fn approve_image(&mut self, approval: ImageApproval) {
        self.assert_owner();
        require!(
            !self.images.iter().any(|image| image.approval == approval),
            "the image is already approved"
        );
        let usable_from_seconds = now_seconds()
            .checked_add(self.image_approval_delay_seconds)
            .expect("the approval delay should not overflow a timestamp");
        self.images.push(ApprovedImage {
            approval,
            usable_from_seconds,
        });
    }

    /// Takes effect immediately, also for signers that already run the image.
    pub fn revoke_image(&mut self, image_hash: NodeImageHash) {
        self.assert_owner();
        self.images
            .retain(|image| image.approval.image_hash != image_hash);
    }

    /// Replaces the only account that may start signers for the slot. Signers that the previous
    /// operator started stop immediately.
    pub fn set_slot_operator(&mut self, slot: SlotId, operator: AccountId) {
        self.assert_owner();
        let current = self
            .slot_operators
            .get_mut(usize::from(slot))
            .expect("the slot should exist");
        *current = operator;
    }

    pub fn add_requester(&mut self, requester: AccountId) {
        self.assert_owner();
        require!(
            !self.requesters.contains(&requester),
            "the account may already request signatures"
        );
        self.requesters.push(requester);
    }

    /// Signers still serve the requests that the account has already made.
    pub fn remove_requester(&mut self, requester: AccountId) {
        self.assert_owner();
        self.requesters.retain(|account| *account != requester);
    }

    /// Also cancels all open requests.
    pub fn pause(&mut self) {
        self.assert_owner();
        self.paused = true;
        self.first_valid_request_id = self.next_request_id;
    }

    pub fn unpause(&mut self) {
        self.assert_owner();
        self.paused = false;
    }

    /// The new owner takes over with [`Self::accept_ownership`].
    pub fn propose_owner(&mut self, new_owner: AccountId) {
        self.assert_owner();
        self.proposed_owner = Some(new_owner);
    }

    pub fn accept_ownership(&mut self) {
        let caller = env::predecessor_account_id();
        require!(
            self.proposed_owner.as_ref() == Some(&caller),
            "the caller is not the proposed owner"
        );
        self.owner = caller;
        self.proposed_owner = None;
    }

    pub fn owner(&self) -> &AccountId {
        &self.owner
    }

    pub fn requesters(&self) -> &[AccountId] {
        &self.requesters
    }

    /// Includes images whose approval delay has not passed yet.
    pub fn approved_images(&self) -> Vec<&ImageApproval> {
        self.images.iter().map(|image| &image.approval).collect()
    }
}

impl PqGovernance {
    fn assert_owner(&self) {
        require!(
            env::predecessor_account_id() == self.owner,
            "the caller is not the owner"
        );
    }

    fn usable_images(&self) -> impl Iterator<Item = &ImageApproval> {
        let now = now_seconds();
        self.images
            .iter()
            .filter(move |image| image.usable_from_seconds <= now)
            .map(|image| &image.approval)
    }
}

fn now_seconds() -> u64 {
    env::block_timestamp_ms() / 1000
}

#[cfg(test)]
mod test_utils;

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::test_utils::{
        APPROVAL_DELAY_SECONDS, NOW_SECONDS, OPERATOR, OWNER, call_as, contract,
        contract_with_image, image_approval,
    };
    use rstest::rstest;

    #[rstest]
    #[case::approve_image(|c: &mut PqGovernance| c.approve_image(image_approval()))]
    #[case::revoke_image(|c: &mut PqGovernance| c.revoke_image(image_approval().image_hash))]
    #[case::set_slot_operator(|c: &mut PqGovernance| c.set_slot_operator(0, OPERATOR.parse().unwrap()))]
    #[case::add_requester(|c: &mut PqGovernance| c.add_requester(OPERATOR.parse().unwrap()))]
    #[case::remove_requester(|c: &mut PqGovernance| c.remove_requester(OPERATOR.parse().unwrap()))]
    #[case::pause(PqGovernance::pause)]
    #[case::unpause(PqGovernance::unpause)]
    #[case::propose_owner(|c: &mut PqGovernance| c.propose_owner(OPERATOR.parse().unwrap()))]
    #[should_panic(expected = "the caller is not the owner")]
    fn governance_methods__should_reject_other_callers(#[case] call: fn(&mut PqGovernance)) {
        // Given
        let mut contract = contract();
        call_as(OPERATOR, NOW_SECONDS);

        // When
        call(&mut contract);
    }

    #[test]
    fn usable_images__should_wait_for_the_approval_delay() {
        // Given
        let mut contract = contract();
        call_as(OWNER, NOW_SECONDS);
        contract.approve_image(image_approval());

        // When
        call_as(OWNER, NOW_SECONDS + APPROVAL_DELAY_SECONDS - 1);
        let before: Vec<_> = contract.usable_images().cloned().collect();
        call_as(OWNER, NOW_SECONDS + APPROVAL_DELAY_SECONDS);
        let after: Vec<_> = contract.usable_images().cloned().collect();

        // Then
        assert_eq!((before, after), (vec![], vec![image_approval()]));
    }

    #[test]
    fn revoke_image__should_remove_the_image() {
        // Given
        let mut contract = contract_with_image();
        call_as(OWNER, NOW_SECONDS);

        // When
        contract.revoke_image(image_approval().image_hash);

        // Then
        assert_eq!(contract.approved_images(), Vec::<&ImageApproval>::new());
    }

    #[test]
    fn accept_ownership__should_transfer_to_the_proposed_owner() {
        // Given
        let mut contract = contract();
        call_as(OWNER, NOW_SECONDS);
        contract.propose_owner("new-dao.near".parse().unwrap());

        // When
        call_as("new-dao.near", NOW_SECONDS);
        contract.accept_ownership();

        // Then
        assert_eq!(contract.owner().as_str(), "new-dao.near");
    }

    #[test]
    #[should_panic(expected = "the caller is not the proposed owner")]
    fn accept_ownership__should_reject_other_callers() {
        // Given
        let mut contract = contract();
        call_as(OWNER, NOW_SECONDS);
        contract.propose_owner("new-dao.near".parse().unwrap());

        // When
        contract.accept_ownership();
    }
}
