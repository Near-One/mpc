//! Signs Zcash transactions with Bonsai keys inside a TEE.
//!
//! The signer only follows the governance contract, through its own NEAR node. It has no API: only
//! the peer-to-peer port of the NEAR node accepts connections. It holds no NEAR account key and
//! stores only chain data on disk. Its signing keys are derived from a root secret that the
//! contract gives to attested signers.
//!
//! See `docs/design/bonsai-signer.md` for the design.

pub mod config;
pub mod keys;
pub mod near_home;
pub mod push;
pub mod session;
