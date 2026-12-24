use std::collections::BTreeSet;

use mpc_primitives::hash::GenesisHash;
use near_mpc_contract_interface::types::{
    Bls12381G1PublicKey, Bls12381G2PublicKey, CKDAppPublicKeyPV, CKDResponse, DomainId,
    Ed25519PublicKey,
};
use near_sdk::{CurveType, Gas, PublicKey, test_utils::VMContextBuilder, testing_env};
use pq_signer_interface::{
    EncryptedRootSecret, ImageApproval, InitArgs, NewSlot, SignatureScheme, SignerKeys, SlotId,
};
use test_utils::attestation;

use crate::{PqGovernance, registration::Registration};

pub const CONTRACT: &str = "governance.near";
pub const OWNER: &str = "dao.near";
pub const BRIDGE: &str = "bridge.near";
pub const OTHER_REQUESTER: &str = "wallet.near";
pub const OPERATOR: &str = "operator.near";
pub const SLOT: SlotId = 0;
pub const APPROVAL_DELAY_SECONDS: u64 = 1_000;
pub const NOW_SECONDS: u64 = attestation::VALID_ATTESTATION_TIMESTAMP;

pub fn call_as(caller: &str, now_seconds: u64) {
    call_with_key(caller, [0; 32], now_seconds);
}

pub fn call_with_key(caller: &str, key: [u8; 32], now_seconds: u64) {
    let key = PublicKey::from_parts(CurveType::ED25519, key.to_vec()).unwrap();
    testing_env!(
        VMContextBuilder::new()
            .current_account_id(CONTRACT.parse().unwrap())
            .predecessor_account_id(caller.parse().unwrap())
            .signer_account_pk(key)
            .block_timestamp(now_seconds * 1_000_000_000)
            .prepaid_gas(Gas::from_tgas(1_000))
            .build()
    );
}

pub fn contract() -> PqGovernance {
    call_as(OWNER, NOW_SECONDS);
    PqGovernance::init(InitArgs {
        owner: OWNER.parse().unwrap(),
        requesters: vec![BRIDGE.parse().unwrap()],
        slots: [OPERATOR, "second-operator.near"]
            .map(|operator| NewSlot {
                operator: operator.parse().unwrap(),
                schemes: schemes(),
            })
            .to_vec(),
        mpc_contract: "v1.signer".parse().unwrap(),
        ckd_domain_id: DomainId(2),
        tee_verifier: "tee-verifier.near".parse().unwrap(),
        genesis_hash: GenesisHash::MAINNET,
        image_approval_delay_seconds: APPROVAL_DELAY_SECONDS,
    })
}

/// The schemes of all slots and images. Lacks [`SignatureScheme::BonsaiZcashHighVolume`].
pub fn schemes() -> BTreeSet<SignatureScheme> {
    BTreeSet::from([SignatureScheme::BonsaiZcash])
}

/// The image is usable from [`NOW_SECONDS`].
pub fn contract_with_image() -> PqGovernance {
    let mut contract = contract();
    call_as(OWNER, NOW_SECONDS - APPROVAL_DELAY_SECONDS);
    contract.approve_image(image_approval(), schemes());
    call_as(OWNER, NOW_SECONDS);
    contract
}

/// Matches the attestation fixture of the `test-utils` crate.
pub fn image_approval() -> ImageApproval {
    let measurements = attestation::measurements();
    ImageApproval {
        image_hash: attestation::image_digest(),
        launcher_compose_hash: attestation::launcher_compose_digest(),
        mrtd: measurements.rtmrs.mrtd.into(),
        rtmr0: measurements.rtmrs.rtmr0.into(),
        rtmr1: measurements.rtmrs.rtmr1.into(),
        rtmr2: measurements.rtmrs.rtmr2.into(),
        key_provider_event_digest: measurements.key_provider_event_digest.into(),
    }
}

pub fn contract_with_signer() -> PqGovernance {
    let mut contract = contract_with_image();
    store_signer(&mut contract, 1, u64::MAX);
    contract
}

/// Identity of the signer in [`contract_with_signer`].
pub fn signer_identity() -> Ed25519PublicKey {
    Ed25519PublicKey([1; 32])
}

pub fn store_signer(contract: &mut PqGovernance, identity: u8, expires_at_seconds: u64) {
    store_registration(contract, registration(identity), expires_at_seconds);
}

pub fn store_registration(
    contract: &mut PqGovernance,
    registration: Registration,
    expires_at_seconds: u64,
) {
    let EncryptedRootSecret { big_y, big_c } = encrypted_root_secret();
    contract.on_root_secret(
        registration,
        image_approval(),
        expires_at_seconds,
        Ok(CKDResponse { big_y, big_c }),
    );
}

pub fn registration(identity: u8) -> Registration {
    Registration {
        slot: SLOT,
        operator: OPERATOR.parse().unwrap(),
        keys: SignerKeys {
            ckd: CKDAppPublicKeyPV {
                pk1: Bls12381G1PublicKey([1; 48]),
                pk2: Bls12381G2PublicKey([2; 96]),
            },
            identity: Ed25519PublicKey([identity; 32]),
        },
    }
}

pub fn encrypted_root_secret() -> EncryptedRootSecret {
    EncryptedRootSecret {
        big_y: Bls12381G1PublicKey([3; 48]),
        big_c: Bls12381G1PublicKey([4; 48]),
    }
}
