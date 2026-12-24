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

use std::collections::BTreeSet;

use mpc_primitives::hash::{GenesisHash, NodeImageHash};
use near_mpc_contract_interface::types::DomainId;
use near_sdk::{
    AccountId, BorshStorageKey, PanicOnDefault, env, near, require,
    store::{IterableMap, LookupMap},
};
use pq_signer_interface::{
    ImageApproval, InitArgs, NewSlot, RequestId, SignatureScheme, SignerResponse, SlotId,
};

use crate::{registration::RegisteredSigner, requests::KeyId, responses::PendingRequest};

#[near(contract_state)]
#[derive(Debug, PanicOnDefault)]
pub struct PqGovernance {
    owner: AccountId,
    proposed_owner: Option<AccountId>,
    requesters: Vec<AccountId>,
    /// Indexed by [`SlotId`]. Slots are never removed, because their keys may hold funds.
    slots: Vec<Slot>,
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

#[near(serializers = [borsh, json])]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub(crate) operator: AccountId,
    /// Never removed, because the keys of a scheme may hold funds.
    pub(crate) schemes: BTreeSet<SignatureScheme>,
    pub(crate) paused: bool,
}

#[near(serializers = [borsh, json])]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedImage {
    approval: ImageApproval,
    schemes: BTreeSet<SignatureScheme>,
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
        let mut contract = Self {
            owner: args.owner,
            proposed_owner: None,
            requesters: args.requesters,
            slots: Vec::new(),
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
        };
        for slot in args.slots {
            contract.push_slot(slot);
        }
        contract
    }

    /// Signers can use the image once the approval delay has passed, but only in slots that have no
    /// other schemes than `schemes`. To allow more schemes later, approve the image again.
    pub fn approve_image(&mut self, approval: ImageApproval, schemes: BTreeSet<SignatureScheme>) {
        self.assert_owner();
        require!(
            !self
                .images
                .iter()
                .any(|image| image.approval == approval && image.schemes == schemes),
            "the image is already approved"
        );
        let usable_from_seconds = now_seconds()
            .checked_add(self.image_approval_delay_seconds)
            .expect("the approval delay should not overflow a timestamp");
        self.images.push(ApprovedImage {
            approval,
            schemes,
            usable_from_seconds,
        });
    }

    /// Takes effect immediately, also for signers that already run the image.
    pub fn revoke_image(&mut self, image_hash: NodeImageHash) {
        self.assert_owner();
        self.images
            .retain(|image| image.approval.image_hash != image_hash);
    }

    /// Existing slots and their keys stay the same.
    pub fn add_slot(&mut self, operator: AccountId, schemes: BTreeSet<SignatureScheme>) -> SlotId {
        self.assert_owner();
        self.push_slot(NewSlot { operator, schemes })
    }

    /// Signers of the slot stop if their image is not approved for the new schemes. To avoid that,
    /// first replace them with signers whose image is.
    pub fn add_slot_schemes(&mut self, slot: SlotId, schemes: BTreeSet<SignatureScheme>) {
        self.assert_owner();
        self.slot_mut(slot).schemes.extend(schemes);
    }

    /// Stops requests to the slot and responses from it. Its key does not change, so it can sign
    /// again after [`Self::unpause_slot`].
    pub fn pause_slot(&mut self, slot: SlotId) {
        self.assert_owner();
        self.slot_mut(slot).paused = true;
    }

    pub fn unpause_slot(&mut self, slot: SlotId) {
        self.assert_owner();
        self.slot_mut(slot).paused = false;
    }

    /// Replaces the only account that may start signers for the slot. Signers that the previous
    /// operator started stop immediately.
    pub fn set_slot_operator(&mut self, slot: SlotId, operator: AccountId) {
        self.assert_owner();
        self.slot_mut(slot).operator = operator;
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

    /// Indexed by [`SlotId`].
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    pub fn requesters(&self) -> &[AccountId] {
        &self.requesters
    }

    /// Includes images whose approval delay has not passed yet.
    pub fn approved_images(&self) -> &[ApprovedImage] {
        &self.images
    }
}

impl PqGovernance {
    fn assert_owner(&self) {
        require!(
            env::predecessor_account_id() == self.owner,
            "the caller is not the owner"
        );
    }

    fn push_slot(&mut self, NewSlot { operator, schemes }: NewSlot) -> SlotId {
        require!(!schemes.is_empty(), "a slot needs at least one scheme");
        let slot = SlotId::try_from(self.slots.len()).expect("there should be at most 256 slots");
        self.slots.push(Slot {
            operator,
            schemes,
            paused: false,
        });
        slot
    }

    fn slot_mut(&mut self, slot: SlotId) -> &mut Slot {
        self.slots
            .get_mut(usize::from(slot))
            .expect("the slot should exist")
    }

    /// Whether the slot exists, and neither it nor the whole contract is paused.
    fn can_sign(&self, slot: SlotId) -> bool {
        !self.paused
            && self
                .slots
                .get(usize::from(slot))
                .is_some_and(|slot| !slot.paused)
    }

    fn is_operator(&self, slot: SlotId, account: &AccountId) -> bool {
        self.slots
            .get(usize::from(slot))
            .is_some_and(|slot| slot.operator == *account)
    }

    /// The images that may run in the slot.
    fn usable_images(&self, slot: SlotId) -> impl Iterator<Item = &ImageApproval> {
        let now = now_seconds();
        let slot = self.slots.get(usize::from(slot));
        self.images
            .iter()
            .filter(move |image| {
                image.usable_from_seconds <= now
                    && slot.is_some_and(|slot| slot.schemes.is_subset(&image.schemes))
            })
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
        APPROVAL_DELAY_SECONDS, NOW_SECONDS, OPERATOR, OWNER, SLOT, call_as, contract,
        contract_with_image, image_approval, schemes,
    };
    use rstest::rstest;

    #[rstest]
    #[case::approve_image(|c: &mut PqGovernance| c.approve_image(image_approval(), schemes()))]
    #[case::revoke_image(|c: &mut PqGovernance| c.revoke_image(image_approval().image_hash))]
    #[case::set_slot_operator(|c: &mut PqGovernance| c.set_slot_operator(0, OPERATOR.parse().unwrap()))]
    #[case::add_slot(|c: &mut PqGovernance| { c.add_slot(OPERATOR.parse().unwrap(), schemes()); })]
    #[case::add_slot_schemes(|c: &mut PqGovernance| c.add_slot_schemes(0, schemes()))]
    #[case::pause_slot(|c: &mut PqGovernance| c.pause_slot(0))]
    #[case::unpause_slot(|c: &mut PqGovernance| c.unpause_slot(0))]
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
        contract.approve_image(image_approval(), schemes());

        // When
        call_as(OWNER, NOW_SECONDS + APPROVAL_DELAY_SECONDS - 1);
        let before: Vec<_> = contract.usable_images(SLOT).cloned().collect();
        call_as(OWNER, NOW_SECONDS + APPROVAL_DELAY_SECONDS);
        let after: Vec<_> = contract.usable_images(SLOT).cloned().collect();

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
        assert_eq!(contract.approved_images(), &[]);
    }

    #[test]
    fn add_slot__should_keep_the_existing_slots() {
        // Given
        let mut contract = contract();
        let mut expected = contract.slots().to_vec();
        call_as(OWNER, NOW_SECONDS);

        // When
        let slot = contract.add_slot("third-operator.near".parse().unwrap(), schemes());

        // Then
        expected.push(Slot {
            operator: "third-operator.near".parse().unwrap(),
            schemes: schemes(),
            paused: false,
        });
        assert_eq!((slot, contract.slots()), (2, expected.as_slice()));
    }

    #[test]
    #[should_panic(expected = "a slot needs at least one scheme")]
    fn add_slot__should_reject_a_slot_without_schemes() {
        // Given
        let mut contract = contract();
        call_as(OWNER, NOW_SECONDS);

        // When
        contract.add_slot(OPERATOR.parse().unwrap(), BTreeSet::new());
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
