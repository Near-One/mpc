//! Signs Zcash transactions with Bonsai keys inside a TEE.
//!
//! The signer only follows the governance contract, through its own NEAR node. It accepts no
//! incoming connections, holds no NEAR key and stores nothing on disk: its keys are derived from a
//! root secret that the contract gives to attested signers.
//!
//! See `docs/design/bonsai-signer.md` for the design.

pub mod keys;
pub mod push;
pub mod session;
