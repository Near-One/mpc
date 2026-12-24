use std::collections::BTreeSet;

use borsh::{BorshDeserialize, BorshSerialize};
use mpc_primitives::{
    define_hash,
    domain::DomainId,
    hash::{
        GenesisHash, KeyProviderEventDigest, LauncherDockerComposeHash, MrtdHash, NodeImageHash,
        Rtmr0Hash, Rtmr1Hash, Rtmr2Hash,
    },
};
use near_account_id::AccountId;
use near_mpc_contract_interface::types::{
    Bls12381G1PublicKey, CKDAppPublicKeyPV, Ed25519PublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Identifies one cosigner key set. Never reused. Replicas of a cosigner share its slot, and so its keys.
pub type SlotId = u8;

/// Increases by one with every request.
pub type RequestId = u64;

/// Enough for the largest standard Zcash transaction.
pub const MAX_DIGESTS_PER_REQUEST: usize = 40;
pub const MAX_PATH_BYTES: usize = 256;

const SIGNER_BINDING_TAG: &[u8] = b"near-pq-signer/binding/v1";

pub mod method_names {
    pub const POLL: &str = "poll";
    pub const REQUEST_ROOT_SECRET: &str = "request_root_secret";
    pub const RESPOND: &str = "respond";
}

define_hash!(
    /// What a signature commits to, for example the signature digest of a transaction input.
    SignatureDigest,
    32
);

/// Arguments of the governance contract's `init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema)
)]
pub struct InitArgs {
    /// The DAO.
    pub owner: AccountId,
    /// The contracts that may request signatures. Each one has its own keys.
    pub requesters: Vec<AccountId>,
    /// Indexed by [`SlotId`].
    pub slots: Vec<NewSlot>,
    pub mpc_contract: AccountId,
    pub ckd_domain_id: DomainId,
    pub tee_verifier: AccountId,
    /// Genesis hash of the chain the contract runs on.
    pub genesis_hash: GenesisHash,
    /// Time between approving an image and its first use.
    pub image_approval_delay_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema)
)]
pub struct NewSlot {
    /// The account that may start signers for the slot.
    pub operator: AccountId,
    /// The schemes that the slot can sign with.
    pub schemes: BTreeSet<SignatureScheme>,
}

/// A signer image, together with the launcher and platform it must run on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct ImageApproval {
    pub image_hash: NodeImageHash,
    pub launcher_compose_hash: LauncherDockerComposeHash,
    pub mrtd: MrtdHash,
    pub rtmr0: Rtmr0Hash,
    pub rtmr1: Rtmr1Hash,
    pub rtmr2: Rtmr2Hash,
    pub key_provider_event_digest: KeyProviderEventDigest,
}

/// A signature algorithm with one complete set of parameters, including the signing context. It is
/// part of the key derivation, so a key never signs with two schemes.
///
/// The governance contract stores the position of a scheme, so add new ones at the end.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub enum SignatureScheme {
    /// Bonsai, for Zcash transparent inputs.
    BonsaiZcash,
    /// Like [`Self::BonsaiZcash`], but with slower key generation and a larger signing budget.
    BonsaiZcashHighVolume,
}

impl SignatureScheme {
    /// How many signatures a key may make. Signing more often weakens keys of some schemes.
    pub const fn max_signatures(self) -> u64 {
        match self {
            // The budgets of ZIP 274
            Self::BonsaiZcash => 1 << 21,
            Self::BonsaiZcashHighVolume => 1 << 28,
        }
    }

    /// The exact size of one signature.
    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::BonsaiZcash | Self::BonsaiZcashHighVolume => 7812,
        }
    }
}

/// Public keys generated inside the TEE at every start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct SignerKeys {
    /// The MPC network encrypts the root secret to this key.
    pub ckd: CKDAppPublicKeyPV,
    /// Signs the signer's calls of `respond`, so it must be an access key of the slot's operator.
    pub identity: Ed25519PublicKey,
}

/// Response of the governance contract's `poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema)
)]
pub enum Poll {
    /// The signer is not registered, its attestation expired, or its image or operator was
    /// removed. It must drop its keys.
    Unauthorized,
    Paused,
    Active {
        root_secret: EncryptedRootSecret,
        /// The account that the signer sends its transactions from.
        operator: AccountId,
        /// Requests that still need a response from the slot, though not always all of them.
        requests: Vec<SignatureRequest>,
    },
}

/// A root secret `C - a * Y`, encrypted to the signer's CKD key `a * G1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct EncryptedRootSecret {
    pub big_y: Bls12381G1PublicKey,
    pub big_c: Bls12381G1PublicKey,
}

/// A request that the governance contract has accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct SignatureRequest {
    pub id: RequestId,
    pub caller: AccountId,
    pub path: String,
    pub scheme: SignatureScheme,
    /// If empty, the signer only returns the public key.
    pub digests: Vec<SignatureDigest>,
}

/// The result of one slot. The governance contract returns a borsh-encoded list of these to the
/// callers of `sign`.
///
/// The contract checks who sent it, but not the signatures.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(borsh::BorshSchema)
)]
pub struct SignerResponse {
    pub slot: SlotId,
    /// In the encoding of the scheme, like the signatures.
    pub public_key: Vec<u8>,
    /// One per requested digest, in the same order.
    pub signatures: Vec<Vec<u8>>,
}

/// Commits a signer's attestation to the contract, chain and slot it registers for.
///
/// Without the genesis hash, a malicious host could register a signer on the real chain, replay
/// the encrypted root secret on a chain it controls, and forge signature requests there. This is
/// only safe if the chain data of the signer's NEAR node cannot come from the host.
pub fn signer_binding(
    contract_id: &AccountId,
    genesis_hash: GenesisHash,
    slot: SlotId,
    ckd_public_key: &CKDAppPublicKeyPV,
) -> [u8; 32] {
    let encoded = borsh::to_vec(&(contract_id, genesis_hash, slot, ckd_public_key))
        .expect("borsh serialization to a Vec should be infallible");
    Sha256::new()
        .chain_update(SIGNER_BINDING_TAG)
        .chain_update(encoded)
        .finalize()
        .into()
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use near_mpc_contract_interface::types::Bls12381G2PublicKey;
    use rstest::rstest;

    fn ckd_key(byte: u8) -> CKDAppPublicKeyPV {
        CKDAppPublicKeyPV {
            pk1: Bls12381G1PublicKey([byte; 48]),
            pk2: Bls12381G2PublicKey([byte; 96]),
        }
    }

    #[rstest]
    #[case::other_contract("b.near", GenesisHash::MAINNET, 0, 1)]
    #[case::other_chain("a.near", GenesisHash::TESTNET, 0, 1)]
    #[case::other_slot("a.near", GenesisHash::MAINNET, 1, 1)]
    #[case::other_ckd_key("a.near", GenesisHash::MAINNET, 0, 2)]
    fn signer_binding__should_commit_to_every_input(
        #[case] contract_id: &str,
        #[case] genesis_hash: GenesisHash,
        #[case] slot: SlotId,
        #[case] key_byte: u8,
    ) {
        // Given
        let reference = signer_binding(
            &"a.near".parse().unwrap(),
            GenesisHash::MAINNET,
            0,
            &ckd_key(1),
        );

        // When
        let binding = signer_binding(
            &contract_id.parse().unwrap(),
            genesis_hash,
            slot,
            &ckd_key(key_byte),
        );

        // Then
        assert_ne!(binding, reference);
    }

    /// The contract stores the first encoding, and callers use the second.
    #[rstest]
    #[case(SignatureScheme::BonsaiZcash, 0, "bonsai_zcash")]
    #[case(SignatureScheme::BonsaiZcashHighVolume, 1, "bonsai_zcash_high_volume")]
    fn signature_scheme__should_keep_its_encodings(
        #[case] scheme: SignatureScheme,
        #[case] position: u8,
        #[case] name: &str,
    ) {
        assert_eq!(
            (
                borsh::to_vec(&scheme).unwrap(),
                serde_json::to_value(scheme).unwrap()
            ),
            (vec![position], serde_json::json!(name))
        );
    }
}
