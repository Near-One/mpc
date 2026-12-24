//! Signs with post-quantum keys inside a TEE. See [`schemes`] for the supported schemes.
//!
//! The signer only follows the governance contract, through its own NEAR node. It has no API: only
//! the peer-to-peer port of the NEAR node accepts connections. Its only NEAR account key is a new one
//! for every registration, and it stores only chain data on disk. Its signing keys are derived from a
//! root secret that the contract gives to attested signers.
//!
//! It runs as a service of its own, or inside an MPC node that starts [`service::run`].
//!
//! See `docs/design/pq-signer.md` for the design.

pub mod config;
pub mod keys;
pub mod near_home;
pub mod schemes;
pub mod service;
pub mod session;
