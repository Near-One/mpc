//! The bridge's side of a withdrawal: a mainnet Zcash transaction that spends Bonsai coins.
//!
//! The transaction is built, encoded and verified with the Zcash libraries. Only the coins it
//! spends are made up, since no block with Bonsai outputs exists before NU8 activates.

use std::{cell::RefCell, convert::Infallible};

use bonsai_signer_interface::InputSignature;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling_crypto::prover::mock::{MockOutputProver, MockSpendProver};
use zcash_primitives::transaction::{
    Transaction, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding, Error},
    fees::zip317,
    sighash::{V7SighashData, V7SignatureContext},
};
use zcash_protocol::{
    consensus::{BlockHeight, MainNetwork, NetworkUpgrade, Parameters as _},
    value::Zatoshis,
};
use zcash_script::script;
use zcash_transparent::{
    address::TransparentAddress,
    builder::{PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest, TransparentSigningSet},
    bundle::{
        OutPoint,
        pq::{self, bonsai, verification::BonsaiSignatureChecker},
    },
    sighash::TransparentSigningContext,
};

const COIN_VALUES: [Zatoshis; 2] = [
    Zatoshis::const_from_u64(100_000_000),
    Zatoshis::const_from_u64(50_000_000),
];
const WITHDRAWAL_VALUE: Zatoshis = Zatoshis::const_from_u64(120_000_000);
const WITHDRAWAL_RECIPIENT: TransparentAddress = TransparentAddress::PublicKeyHash([0x42; 20]);

/// Pays [`WITHDRAWAL_VALUE`] to a user from two coins of the bridge, and the change back to the
/// bridge.
pub struct Withdrawal {
    treasury_key: bonsai::PublicKey,
}

impl Withdrawal {
    pub fn new(treasury_public_key: &[u8]) -> Self {
        Self {
            treasury_key: bonsai::PublicKey::from_bytes(treasury_public_key)
                .expect("the signer should return a Bonsai public key"),
        }
    }

    /// The digest that each input must sign, in input order.
    pub fn signature_digests(&self) -> Vec<[u8; 32]> {
        let recorder = RecordDigests::default();
        match self.build(&recorder) {
            Err(Error::TransparentBuild(_)) => {}
            Err(err) => panic!("the transaction should only lack signatures: {err:?}"),
            Ok(_) => panic!("the transaction should not build without signatures"),
        }
        recorder.0.into_inner()
    }

    /// Returns the encoded transaction, ready to broadcast.
    pub fn sign(&self, signatures: &[InputSignature]) -> Vec<u8> {
        let transaction = self
            .build(&ExternalSignatures(signatures))
            .expect("the transaction should build with valid signatures");
        let mut encoded = Vec::new();
        transaction
            .write(&mut encoded)
            .expect("the transaction should encode");
        encoded
    }

    /// Checks an encoded transaction the way a Zcash node does: decode it, apply the consensus
    /// rules at the NU8 activation height, and run the script of every input.
    pub fn assert_valid_spend(&self, encoded: &[u8]) {
        let transaction = Transaction::read_and_validate_v7_at(encoded, &MainNetwork, nu8_height())
            .expect("the transaction should follow the consensus rules");
        let bundle = transaction
            .transparent_bundle()
            .expect("the transaction should have transparent inputs");
        let spent_coins: Vec<_> = self.coins().collect();
        assert_eq!(bundle.pq_inputs().len(), spent_coins.len());

        let sighashes = V7SighashData::from_transaction(
            &transaction,
            &(),
            &TransparentSigningContext::new(vec![], spent_coins.clone()),
        )
        .expect("the signature digests should be computable");
        for (index, (input, (outpoint, coin))) in
            bundle.pq_inputs().iter().zip(&spent_coins).enumerate()
        {
            assert_eq!(input.prevout(), outpoint);
            let digest = *sighashes
                .signature_hash(&V7SignatureContext::Pq { index })
                .expect("every input should have a digest")
                .as_ref();
            coin.verify_spend(
                input.script_sig(),
                &BonsaiSignatureChecker::new(digest, transaction.lock_time(), input.sequence()),
            )
            .expect("the input script should satisfy the spent coin");
        }
    }

    fn build<S: PqSigner>(
        &self,
        signer: &S,
    ) -> Result<Transaction, Error<zip317::FeeError, S::Error>> {
        let fee_rule = zip317::FeeRule::standard();
        let fee = self
            .builder(Zatoshis::ZERO)
            .get_fee(&fee_rule)
            .expect("the fee should be computable");
        let change = COIN_VALUES
            .into_iter()
            .sum::<Option<Zatoshis>>()
            .and_then(|total| total - WITHDRAWAL_VALUE)
            .and_then(|rest| rest - fee)
            .expect("the coins should cover the withdrawal and the fee");
        let result = self.builder(change).build(
            &TransparentSigningSet::new(),
            signer,
            &[],
            &[],
            UnwrapErr(SysRng),
            &MockSpendProver,
            &MockOutputProver,
            &fee_rule,
        )?;
        Ok(result.transaction().clone())
    }

    fn builder(&self, change: Zatoshis) -> Builder<MainNetwork, ()> {
        let mut builder = Builder::new(
            MainNetwork,
            nu8_height(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .expect("NU8 should support v7 transactions");
        let body = script::Code(self.treasury_key.single_key_body().to_vec());
        for (outpoint, coin) in self.coins() {
            builder.add_transparent_pq_input(
                PqInputInfo::from_parts(outpoint, coin, body.clone())
                    .expect("the body should match the coin"),
            );
        }
        builder
            .add_transparent_output(&WITHDRAWAL_RECIPIENT, WITHDRAWAL_VALUE)
            .expect("the recipient should be payable");
        builder.add_transparent_pq_output(self.treasury_coin(change));
        builder
    }

    fn coins(&self) -> impl Iterator<Item = (OutPoint, pq::Output<Zatoshis>)> {
        (0..)
            .zip(COIN_VALUES)
            .map(|(index, value)| (OutPoint::new([0x5a; 32], index), self.treasury_coin(value)))
    }

    fn treasury_coin(&self, value: Zatoshis) -> pq::Output<Zatoshis> {
        pq::Output::new(
            value,
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&self.treasury_key.single_key_body()),
        )
    }
}

#[derive(Default)]
struct RecordDigests(RefCell<Vec<[u8; 32]>>);

impl PqSigner for RecordDigests {
    type Error = Infallible;

    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        *self.0.borrow_mut() = requests
            .iter()
            .map(|request| *request.signature_digest())
            .collect();
        Ok(PqSigningOutcome::MissingKey(0))
    }
}

struct ExternalSignatures<'a>(&'a [InputSignature]);

impl PqSigner for ExternalSignatures<'_> {
    type Error = bonsai::LengthError;

    fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        self.0
            .iter()
            .map(|input| bonsai::Signature::from_bytes(&input.signature))
            .collect::<Result<_, _>>()
            .map(PqSigningOutcome::Signed)
    }
}

fn nu8_height() -> BlockHeight {
    MainNetwork
        .activation_height(NetworkUpgrade::Nu8)
        .expect("NU8 should have a mainnet activation height")
}
