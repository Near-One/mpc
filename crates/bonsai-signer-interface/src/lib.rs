//! Types shared by the Bonsai governance contract, the Bonsai signer, the bridge contract that
//! requests signatures and the endpoint that receives them.
//!
//! See `docs/design/bonsai-signer.md` for the design.

mod contract;
mod push;

pub use contract::{
    EncryptedRootSecret, ImageApproval, InitArgs, KeyMode, MAX_DIGESTS_PER_REQUEST, MAX_PATH_BYTES,
    Poll, RequestId, SignatureDigest, SignatureRequest, SignerKeys, SlotId, method_names,
    signer_binding,
};
pub use push::{
    IDENTITY_SIGNATURE_HEADER, InputSignature, PUSH_VERSION, SignerPush, identity_signature_payload,
};
