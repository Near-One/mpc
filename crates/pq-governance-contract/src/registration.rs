//! Hands the encrypted root secret to signers with a valid attestation.

use mpc_attestation::{
    TcbInfo,
    attestation::{
        DstackAttestation, DstackVerify as _, ExpectedMeasurements, Measurements,
        VerifiedAttestation,
    },
    report_data::ReportDataV1,
};
use near_mpc_contract_interface::types::{
    CKDAppPublicKey, CKDRequestArgs, CKDResponse, Ed25519PublicKey,
};
use near_sdk::{
    AccountId, Gas, NearToken, Promise, PromiseError, env, ext_contract, near, require,
};
use pq_signer_interface::{EncryptedRootSecret, ImageApproval, SignerKeys, SlotId, signer_binding};
use tee_verifier_interface::{
    Collateral, CollateralDates, QuoteBytes, VerificationResultWithCollateralDates, VerifiedReport,
};

use crate::{PqGovernance, PqGovernanceExt, now_seconds};

/// Bounds the storage of a slot. A new registration replaces the oldest one.
const MAX_SIGNERS_PER_SLOT: usize = 4;

/// Changing the version changes every key.
const ROOT_VERSION: u32 = 1;

const VERIFY_QUOTE_GAS: Gas = Gas::from_tgas(200);
const REQUEST_CKD_GAS: Gas = Gas::from_tgas(100);
const STORE_ROOT_SECRET_GAS: Gas = Gas::from_tgas(10);
/// Covers the post-DCAP checks and the two calls that follow them.
const CHECK_REPORT_GAS: Gas = Gas::from_tgas(170);

const CKD_DEPOSIT: NearToken = NearToken::from_yoctonear(1);

#[ext_contract(ext_tee_verifier)]
#[expect(
    dead_code,
    reason = "only the generated `ext_tee_verifier` module is used"
)]
trait TeeVerifier {
    #[result_serializer(borsh)]
    fn verify_quote_with_collateral_dates(
        &self,
        #[serializer(borsh)] quote: QuoteBytes,
        #[serializer(borsh)] collateral: Collateral,
    ) -> VerificationResultWithCollateralDates;
}

#[ext_contract(ext_mpc)]
#[expect(dead_code, reason = "only the generated `ext_mpc` module is used")]
trait MpcSigner {
    fn request_app_private_key(&mut self, request: CKDRequestArgs) -> CKDResponse;
}

#[near(serializers = [borsh])]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub(crate) slot: SlotId,
    pub(crate) operator: AccountId,
    pub(crate) keys: SignerKeys,
}

#[near(serializers = [borsh])]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredSigner {
    identity: Ed25519PublicKey,
    pub(crate) operator: AccountId,
    image: ImageApproval,
    expires_at_seconds: u64,
    pub(crate) root_secret: EncryptedRootSecret,
}

#[near]
impl PqGovernance {
    /// Registers a signer and requests its root secret from the MPC network. On success, the
    /// signer gets the secret from [`poll`](Self::poll).
    ///
    /// Only the slot's operator can call this. Otherwise one machine could run every slot, and a
    /// leak from that machine would defeat the multisig.
    pub fn request_root_secret(
        &mut self,
        #[serializer(borsh)] slot: SlotId,
        #[serializer(borsh)] keys: SignerKeys,
        #[serializer(borsh)] attestation: DstackAttestation,
    ) -> Promise {
        let operator = env::predecessor_account_id();
        require!(
            self.is_operator(slot, &operator),
            "the caller is not the operator of the slot"
        );
        let registration = Registration {
            slot,
            operator,
            keys,
        };
        ext_tee_verifier::ext(self.tee_verifier.clone())
            .with_static_gas(VERIFY_QUOTE_GAS)
            .with_unused_gas_weight(0)
            .verify_quote_with_collateral_dates(attestation.quote, attestation.collateral)
            .then(
                Self::ext_self()
                    .with_static_gas(CHECK_REPORT_GAS)
                    .with_unused_gas_weight(0)
                    .on_quote_verified(registration, attestation.tcb_info),
            )
    }

    #[private]
    pub fn on_quote_verified(
        &mut self,
        #[serializer(borsh)] registration: Registration,
        #[serializer(borsh)] tcb_info: TcbInfo,
        #[serializer(borsh)]
        #[callback_result]
        result: Result<VerificationResultWithCollateralDates, PromiseError>,
    ) -> Promise {
        let (report, collateral_dates) = match result {
            Ok(VerificationResultWithCollateralDates::Verified {
                report,
                collateral_dates,
            }) => (report, collateral_dates),
            Ok(VerificationResultWithCollateralDates::Rejected(reason)) => {
                env::panic_str(&format!("the quote was rejected: {reason}"))
            }
            Err(_) => env::panic_str("the TEE verifier did not answer"),
        };
        let (image, expires_at_seconds) =
            self.check_report(&registration, &tcb_info, &report, &collateral_dates);

        let request = CKDRequestArgs {
            derivation_path: ckd_path(registration.slot),
            app_public_key: CKDAppPublicKey::AppPublicKeyPV(registration.keys.ckd.clone()),
            domain_id: self.ckd_domain_id,
        };
        ext_mpc::ext(self.mpc_contract.clone())
            .with_static_gas(REQUEST_CKD_GAS)
            .with_unused_gas_weight(0)
            .with_attached_deposit(CKD_DEPOSIT)
            .request_app_private_key(request)
            .then(
                Self::ext_self()
                    .with_static_gas(STORE_ROOT_SECRET_GAS)
                    .with_unused_gas_weight(0)
                    .on_root_secret(registration, image, expires_at_seconds),
            )
    }

    /// The MPC contract has already checked the secret against its public key, because the request
    /// used the publicly verifiable variant.
    #[private]
    pub fn on_root_secret(
        &mut self,
        #[serializer(borsh)] registration: Registration,
        #[serializer(borsh)] image: ImageApproval,
        #[serializer(borsh)] expires_at_seconds: u64,
        #[callback_result] result: Result<CKDResponse, PromiseError>,
    ) {
        let Ok(CKDResponse { big_y, big_c }) = result else {
            env::panic_str("the MPC network did not return the root secret");
        };
        let mut signers = self
            .signers
            .get(&registration.slot)
            .cloned()
            .unwrap_or_default();
        signers.retain(|signer| signer.identity != registration.keys.identity);
        if signers.len() >= MAX_SIGNERS_PER_SLOT {
            signers.remove(0);
        }
        signers.push(RegisteredSigner {
            identity: registration.keys.identity,
            operator: registration.operator,
            image,
            expires_at_seconds,
            root_secret: EncryptedRootSecret { big_y, big_c },
        });
        self.signers.insert(registration.slot, signers);
    }

    /// Identity keys of the signers that can currently respond for the slot.
    pub fn active_signers(&self, slot: SlotId) -> Vec<Ed25519PublicKey> {
        self.signers
            .get(&slot)
            .into_iter()
            .flatten()
            .filter(|signer| self.is_active(slot, signer))
            .map(|signer| signer.identity.clone())
            .collect()
    }
}

impl PqGovernance {
    pub(crate) fn active_signer(
        &self,
        slot: SlotId,
        identity: &Ed25519PublicKey,
    ) -> Option<&RegisteredSigner> {
        self.signers
            .get(&slot)?
            .iter()
            .find(|signer| signer.identity == *identity && self.is_active(slot, signer))
    }

    /// Checked on every use, so that revoking an image or replacing an operator takes effect
    /// without touching the stored signers.
    fn is_active(&self, slot: SlotId, signer: &RegisteredSigner) -> bool {
        now_seconds() < signer.expires_at_seconds
            && self.is_operator(slot, &signer.operator)
            && self.usable_images(slot).any(|image| *image == signer.image)
    }

    /// Returns the approved image that the signer runs, and when its attestation expires.
    fn check_report(
        &self,
        registration: &Registration,
        tcb_info: &TcbInfo,
        report: &VerifiedReport,
        collateral_dates: &CollateralDates,
    ) -> (ImageApproval, u64) {
        let binding = signer_binding(
            &env::current_account_id(),
            self.genesis_hash,
            registration.slot,
            &registration.keys.ckd,
        );
        let report_data = ReportDataV1::new(*registration.keys.identity.as_bytes(), binding);

        let images: Vec<_> = self.usable_images(registration.slot).collect();
        let image_hashes: Vec<_> = images.iter().map(|image| image.image_hash).collect();
        let compose_hashes: Vec<_> = images
            .iter()
            .map(|image| image.launcher_compose_hash)
            .collect();
        let accepted_measurements: Vec<_> =
            images.iter().map(|image| measurements(image)).collect();

        let accepted = tcb_info
            .verify(
                report,
                collateral_dates,
                report_data.to_bytes().into(),
                &image_hashes,
                &compose_hashes,
                &accepted_measurements,
            )
            .unwrap_or_else(|err| env::panic_str(&format!("invalid attestation: {err}")));
        let VerifiedAttestation::Dstack(attestation) = accepted.attestation else {
            env::panic_str("expected a dstack attestation");
        };

        // The lists above are checked independently of each other, so make sure that all values
        // belong to the same approval.
        let image = images
            .into_iter()
            .find(|image| {
                image.image_hash == attestation.mpc_image_hash
                    && image.launcher_compose_hash == attestation.launcher_compose_hash
                    && measurements(image) == attestation.measurements
            })
            .unwrap_or_else(|| env::panic_str("the attestation mixes values of several images"));
        (image.clone(), attestation.expiry_timestamp_seconds)
    }
}

fn ckd_path(slot: SlotId) -> String {
    format!("pq-signer/v{ROOT_VERSION}/slot-{slot}")
}

fn measurements(image: &ImageApproval) -> ExpectedMeasurements {
    ExpectedMeasurements {
        rtmrs: Measurements {
            mrtd: *image.mrtd,
            rtmr0: *image.rtmr0,
            rtmr1: *image.rtmr1,
            rtmr2: *image.rtmr2,
        },
        key_provider_event_digest: *image.key_provider_event_digest,
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::test_utils::{
        APPROVAL_DELAY_SECONDS, CONTRACT, NOW_SECONDS, OPERATOR, OWNER, SLOT, call_as, contract,
        contract_with_image, encrypted_root_secret, image_approval, registration, schemes,
        signer_identity, store_signer,
    };
    use mpc_primitives::hash::GenesisHash;
    use pq_signer_interface::{Poll, SignatureScheme};
    use rstest::rstest;
    use std::collections::BTreeSet;
    use tee_verifier_interface::Report;
    use test_utils::attestation;

    /// The fixture's report, as if its CVM had attested to the given registration.
    fn report_for(
        registration: &Registration,
        contract_id: &str,
        genesis_hash: GenesisHash,
    ) -> VerifiedReport {
        let binding = signer_binding(
            &contract_id.parse().unwrap(),
            genesis_hash,
            registration.slot,
            &registration.keys.ckd,
        );
        let mut report = attestation::verified_report();
        let Report::TD10(td_report) = &mut report.report else {
            panic!("the fixture should be a TD10 report");
        };
        td_report.report_data =
            ReportDataV1::new(*registration.keys.identity.as_bytes(), binding).to_bytes();
        report
    }

    fn check(
        contract: &PqGovernance,
        registration: &Registration,
        report: &VerifiedReport,
    ) -> (ImageApproval, u64) {
        contract.check_report(
            registration,
            &attestation::mock_tcb_info(),
            report,
            &attestation::collateral_dates(),
        )
    }

    fn poll(contract: &PqGovernance) -> Poll {
        contract.poll(SLOT, signer_identity())
    }

    #[test]
    fn check_report__should_accept_a_signer_that_runs_an_approved_image() {
        // Given
        let contract = contract_with_image();
        let registration = registration(1);
        let report = report_for(&registration, CONTRACT, GenesisHash::MAINNET);

        // When
        let (image, expires_at_seconds) = check(&contract, &registration, &report);

        // Then
        assert_eq!(image, image_approval());
        assert!(expires_at_seconds > NOW_SECONDS);
    }

    #[rstest]
    #[case::other_contract("evil.near", GenesisHash::MAINNET)]
    #[case::other_chain(CONTRACT, GenesisHash::TESTNET)]
    #[should_panic(expected = "invalid attestation")]
    fn check_report__should_reject_a_signer_bound_to_something_else(
        #[case] contract_id: &str,
        #[case] genesis_hash: GenesisHash,
    ) {
        // Given
        let contract = contract_with_image();
        let registration = registration(1);
        let report = report_for(&registration, contract_id, genesis_hash);

        // When
        check(&contract, &registration, &report);
    }

    #[test]
    #[should_panic(expected = "invalid attestation")]
    fn check_report__should_reject_an_attestation_for_another_slot() {
        // Given
        let contract = contract_with_image();
        let attested = registration(1);
        let report = report_for(&attested, CONTRACT, GenesisHash::MAINNET);
        let claimed = Registration {
            slot: 1,
            ..attested
        };

        // When
        check(&contract, &claimed, &report);
    }

    #[test]
    #[should_panic(expected = "invalid attestation")]
    fn check_report__should_reject_an_image_that_is_not_approved() {
        // Given
        let contract = contract();
        let registration = registration(1);
        let report = report_for(&registration, CONTRACT, GenesisHash::MAINNET);

        // When
        check(&contract, &registration, &report);
    }

    #[test]
    #[should_panic(expected = "invalid attestation")]
    fn check_report__should_reject_an_image_that_lacks_a_scheme_of_the_slot() {
        // Given
        let mut contract = contract_with_image();
        contract.add_slot_schemes(SLOT, [SignatureScheme::BonsaiZcashHighVolume].into());
        let registration = registration(1);
        let report = report_for(&registration, CONTRACT, GenesisHash::MAINNET);

        // When
        check(&contract, &registration, &report);
    }

    #[test]
    #[should_panic(expected = "the attestation mixes values of several images")]
    fn check_report__should_reject_a_mix_of_two_approvals() {
        // Given
        let mut contract = contract();
        call_as(OWNER, 0);
        contract.approve_image(
            ImageApproval {
                launcher_compose_hash: [9; 32].into(),
                ..image_approval()
            },
            schemes(),
        );
        contract.approve_image(
            ImageApproval {
                image_hash: [9; 32].into(),
                ..image_approval()
            },
            schemes(),
        );
        call_as(OWNER, NOW_SECONDS);
        let registration = registration(1);
        let report = report_for(&registration, CONTRACT, GenesisHash::MAINNET);

        // When
        check(&contract, &registration, &report);
    }

    #[rstest]
    #[case::stranger("stranger.near")]
    #[case::operator_of_another_slot("second-operator.near")]
    #[should_panic(expected = "the caller is not the operator of the slot")]
    fn request_root_secret__should_reject_other_callers(#[case] caller: &str) {
        // Given
        let mut contract = contract_with_image();
        call_as(caller, NOW_SECONDS);

        // When
        let _ = contract.request_root_secret(
            SLOT,
            registration(1).keys,
            attestation::mock_dstack_attestation_inner(),
        );
    }

    #[test]
    fn on_root_secret__should_make_the_secret_available_to_the_signer() {
        // Given
        let mut contract = contract_with_image();

        // When
        store_signer(&mut contract, 1, NOW_SECONDS + 1);

        // Then
        assert_eq!(
            poll(&contract),
            Poll::Active {
                root_secret: encrypted_root_secret(),
                operator: OPERATOR.parse().unwrap(),
                requests: vec![],
            }
        );
    }

    #[test]
    fn on_root_secret__should_replace_the_oldest_signer_of_a_full_slot() {
        // Given
        let mut contract = contract_with_image();

        // When
        for identity in 1..=5 {
            store_signer(&mut contract, identity, NOW_SECONDS + 1);
        }

        // Then
        let expected: Vec<_> = (2..=5).map(|id| Ed25519PublicKey([id; 32])).collect();
        assert_eq!(contract.active_signers(SLOT), expected);
    }

    #[test]
    fn poll__should_keep_a_signer_whose_image_is_approved_for_a_new_scheme() {
        // Given
        let mut contract = contract_with_image();
        store_signer(&mut contract, 1, NOW_SECONDS + 1);
        let more_schemes = BTreeSet::from([
            SignatureScheme::BonsaiZcash,
            SignatureScheme::BonsaiZcashHighVolume,
        ]);
        call_as(OWNER, NOW_SECONDS - APPROVAL_DELAY_SECONDS);
        contract.approve_image(image_approval(), more_schemes.clone());
        call_as(OWNER, NOW_SECONDS);

        // When
        contract.add_slot_schemes(SLOT, more_schemes);

        // Then
        assert_eq!(contract.active_signers(SLOT), vec![signer_identity()]);
    }

    #[rstest]
    #[case::image_revoked(|c: &mut PqGovernance| c.revoke_image(image_approval().image_hash))]
    #[case::operator_replaced(|c: &mut PqGovernance| c.set_slot_operator(SLOT, "new.near".parse().unwrap()))]
    #[case::scheme_that_the_image_lacks(|c: &mut PqGovernance| c.add_slot_schemes(SLOT, [SignatureScheme::BonsaiZcashHighVolume].into()))]
    #[case::attestation_expired(|_: &mut PqGovernance| call_as(OWNER, NOW_SECONDS + 1))]
    fn poll__should_cut_off_a_signer(#[case] change: fn(&mut PqGovernance)) {
        // Given
        let mut contract = contract_with_image();
        store_signer(&mut contract, 1, NOW_SECONDS + 1);

        // When
        change(&mut contract);

        // Then
        assert_eq!(
            (poll(&contract), contract.active_signers(SLOT)),
            (Poll::Unauthorized, vec![])
        );
    }
}
