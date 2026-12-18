# MPC Contract

This crate defines the **MPC Contract**, which governs the MPC network and allows any NEAR account to request signatures.

```text
     ┌───────┐  ┌─────────────┐   ┌───────────┐
     │ User  │  │ Participant │   │ MPC Node  │
     └───────┘  └─────────────┘   └───────────┘
         │            │                │
Request signature.    │                │
         │    Vote on changes.         │
         │            │                │
         └────────┐   │   ┌──Respond to signature requests.
                  │   │   │
                  ▼   ▼   ▼
               ┌──────────────┐
               │ MPC Contract │
               └──────────────┘

```

## Live deployments

The MPC contract is deployed on the [NEAR blockchain](https://nearblocks.io/address/v1.signer)
and on the [NEAR testnet](https://testnet.nearblocks.io/address/v1.signer-prod.testnet).

## Role of the contract in Chain Signatures

This contract serves as an interface to the MPC network.
Users and contracts can submit signature requests via this contract,
and MPC Participants can vote on changes to the MPC network, such as:

- Changing the set of MPC participants.
- Adjusting the cryptographic threshold.
- Generating new distributed keys.
- Updating the contract code.

## Contract State

The contract tracks the following information:

- Pending signature requests.
- Current participant set of the MPC network.
- Node migrations.
- Current set of keys managed by the MPC network (each key is associated to a unique `domain_id`).
- Metadata related to trusted execution environments.
- Current protocol state of the MPC network (see [Protocol State and Lifecycle](#protocol-state)).

## Contract Updates

Participants vote on contract updates (code or configuration changes). They do so by voting on the hash of the contract code or config they want to include (via `vote_contract_update`). Once a hash has received sufficient votes, any participant can submit the matching code or config (via `submit_contract_update`).

## Usage

### Deposit requirement

`sign`, `request_app_private_key` and `verify_foreign_transaction` require a **deposit of at least 1 yoctonear**. Any excess deposit is automatically refunded.

The deposit exists to prevent abuse by malicious frontends. On NEAR, a dApp frontend can hold a function-call access key that lets it submit transactions on behalf of a user without prompting for approval each time. By default, however, function-call access keys **cannot attach a deposit**. Requiring a deposit therefore guarantees that the call was authorised by the user's full-access key (or a function-call key with an explicit deposit allowance), preventing a compromised or malicious frontend from silently submitting signature requests without the user's knowledge.

### Submitting a signature request

Users can submit a signature request to the MPC network via the `sign` endpoint of this contract. A **deposit of 1 yoctonear is required** (see [Deposit requirement](#deposit-requirement)).

The sign request takes the following arguments:

- `path` (String): the derivation path (used for key-derivation).
- `payload_v2`: either
  - `{"Ecdsa": "<hex encoded 32 bytes>"}` or
  - `{"Eddsa": "<hex encoded between 32 and 1232 bytes>"}`
- `domain_id` (integer): identifies the key to use for generating the signature. Note that the payload type must match the associated signature scheme.

Submitting a signature request costs approximately 7 Tgas, but the contract requires that at least 10 Tgas are attached to the transaction.

#### Example

_ECDSA Signature Request_

```Json
{
  "request": {
    "payload_v2": {
      "Ecdsa": "521da91dc9bddb625bd0679d9e735def558761a34653624f5954f44bce6443a9"
    },
    "path": "sepolia-1",
    "domain_id": 0
  }
}
```

_EDDSA Signature Request_

```Json
{
  "request": {
    "payload_v2": {
      "Eddsa": "521da91dc9bddb625bd0679d9e735def558761a34653624f5954f44bce6443a9"
    },
    "path": "solana-1",
    "domain_id": 1
  }
}
```

#### Ecdsa payload restrictions

Note that an Ecdsa payload is subsequently represented as a Scalar on curve Secp256k1. This means that the payload must be strictly less than the field size `p = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFC2F` (see also [curve parameters](https://www.secg.org/sec2-v2.pdf#subsubsection.2.4.1) and [k256 implementation details](https://docs.rs/k256/latest/k256/struct.Scalar.html#method.from_repr)).

### ECDSA signature response

A `Secp256k1` response carries `big_r`, `s` and `recovery_id`:

- `r` is the x-coordinate of `big_r`, i.e. bytes `1..33` of its compressed encoding. `s` is low-s normalized.
- `recovery_id` is the [ECDSA recovery ID](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm#Public_key_recovery).
- The signed message is the 32-byte `Ecdsa` payload (for `verify_foreign_transaction`, the response's `payload_hash`), without further hashing.

Recovery returns some key even for forged signatures, so a signature is only valid if the recovered key equals the expected one: `derived_public_key(path, predecessor, domain_id)` for `sign`, or `public_key(domain_id)` for `verify_foreign_transaction`. See [`near-mpc-signature-verifier`](../near-mpc-signature-verifier/src/lib.rs) for a reference implementation.

### Submitting a confidential key derivation (ckd) request

Users can submit a ckd request to the MPC network via the
`request_app_private_key` endpoint of this contract. A **deposit of 1
yoctonear is required** (see [Deposit requirement](#deposit-requirement)).

The ckd request takes the following arguments:

- `derivation_path` (String): the derivation path (used to derive different keys from the same account).
- `app_public_key`: the ephemeral public key for the CKD request. Two formats are supported:
  - **Privately verifiable** (legacy): a single G1 point, e.g. `"bls12381g1:<base58>"` or `{"AppPublicKey": "bls12381g1:<base58>"}`.
  - **Publicly verifiable**: a pair of points `(pk1, pk2) = (a·G1, a·G2)`, passed as `{"AppPublicKeyPV": {"pk1": "bls12381g1:<base58>", "pk2": "bls12381g2:<base58>"}}`. This allows anyone to verify the encrypted result on-chain without the app's secret key.
- `domain_id` (integer): identifies the master key to use for deriving the ckd, and must correspond to bls12381.

Submitting a ckd request costs approximately 7 Tgas, but the contract requires
that at least 10 Tgas are attached to the transaction.

#### Examples

_Privately verifiable ckd request (legacy)_

```Json
{
  "request": {
    "derivation_path": "mykey",
    "app_public_key": "bls12381g1:6KtVVcAAGacrjNGePN8bp3KV6fYGrw1rFsyc7cVJCqR16Zc2ZFg3HX3hSZxSfv1oH6",
    "domain_id": 2
  }
}
```

_Publicly verifiable ckd request_

```Json
{
  "request": {
    "derivation_path": "mykey",
    "app_public_key": {
      "AppPublicKeyPV": {
        "pk1": "bls12381g1:6KtVVcAAGacrjNGePN8bp3KV6fYGrw1rFsyc7cVJCqR16Zc2ZFg3HX3hSZxSfv1oH6",
        "pk2": "bls12381g2:22AgdyBXAQor5kiToW4frjEksuAhyic1S7CWWX7LFBTXFt1MxjcXwuB73yFCQVQfwMjKQoFFtmxPSUg2fCjhNUNVCFPVdtotAFMkPpoDg9s3QWQSZ2gUfvS3Uw1gaESFCfrw"
      }
    },
    "domain_id": 2
  }
}
```

### Changing the participant set

The set of MPC participants can be changed, subject to following restrictions:

- There must at least be `threshold` (the current threshold) number of current participants in the prospective participant set.
- The prospective threshold must be at least 60% of the number of participants (rounded upwards).
- The set of participants must have at least two participants.

A change is accepted by the contract once at least `threshold` (the current threshold) current participants voted for it using the `vote_new_parameters` endpoint. Only current participants can vote, including those the change removes; participants the change adds cannot.

#### Example

```Json
{
  "prospective_epoch_id":1,
  "proposal":{
    "parameters":{
      "participants":{
        "next_id":2,
        "participants":[
          [
            "mpc-participant0.near",
            0,
            {
              "tls_public_key":"ed25519:2XPuwqhg71RXRiTUMKGapd8FYWgXnxVvydYBK9tS1ex2",
              "url":"http://mpc-service0.com"
            }
          ],
          [
            "mpc-participant1.near",
            1,
            {
              "tls_public_key":"ed25519:2GyNS9xuHTcypMvSP3TVArmarrp72YrE4tqeekfoQjsv",
              "url":"http://mpc-service1.com"
            }
          ]
        ]
      },
      "threshold":2
    },
    "per_domain_thresholds":{}
  }
}
```

### Adding a Key

To generate a new threshold signature key, all participants must vote for it to be added via `vote_add_domains`. Only votes from existing participants will be accepted.

```Json
{
  "domains":[
    {
      "id":2,
      "curve":"Secp256k1",
      "protocol":"CaitSith",
      "reconstruction_threshold":2,
      "purpose":"Sign"
    },
    {
      "id":3,
      "curve":"Edwards25519",
      "protocol":"Frost",
      "reconstruction_threshold":2,
      "purpose":"Sign"
    },
    {
      "id":4,
      "curve":"Bls12381",
      "protocol":"ConfidentialKeyDerivation",
      "reconstruction_threshold":2,
      "purpose":"CKD"
    }
  ]
}
```

`reconstruction_threshold` is the per-domain `t` in t-of-n key reconstruction; it must satisfy `2 <= t <= n` against the current participant count. `RobustEcdsa` domains additionally require the honest-majority bound `2t - 1 <= n`.

### Deployment

After deploying the contract, it will first be in an uninitialized state. The owner will need to initialize it via `init`, providing the set of participants and threshold parameters.

The contract will then switch to running state, where further operations (like initializing keys, or changing the participant set), can be taken.

### Protocol State

The following protocol state transitions are allowed.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> NotInitialized : deploy
    NotInitialized --> Running : init
    Running --> Initializing : vote_add_domains
    Running --> Resharing : vote_new_parameters
    Initializing --> Running : vote_pk
    Initializing --> Running : vote_cancel_keygen
    Resharing --> Running : vote_reshared
    Resharing --> Resharing : vote_new_parameters
```

## Contract API

### User API

| Function                                                                                     | Behavior                                                                                                 | Return Value               | Gas requirement | Effective Gas Cost |
| -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- | -------------------------- | --------------- | ------------------ |
| `sign(request: SignRequestArgs)`                                                             | Submits a signature request to the contract. Requires a deposit of 1 yoctonear. Duplicate submissions of the same request (same caller, domain, path, and payload) while an earlier one is still pending are queued and all receive the same response when the MPC nodes reply; the queue is bounded — concurrent duplicates beyond that bound are rejected with `PendingRequestQueueFull`.             | deferred to promise        | `10 Tgas`       | `~7 Tgas`          |
| `request_app_private_key(request: CKDRequestArgs)`                                           | Submits a confidential key derivation (ckd) request to the contract. Requires a deposit of 1 yoctonear. Duplicate submissions of the same request (same caller, domain, derivation path, and app public key) while an earlier one is still pending are queued and all receive the same response when the MPC nodes reply; the queue is bounded — concurrent duplicates beyond that bound are rejected with `PendingRequestQueueFull`. | deferred to promise        | `10 Tgas`       | `~7 Tgas`          |
| `verify_foreign_transaction(request: VerifyForeignTransactionRequestArgs)`                   | Submits a foreign-chain transaction verification request to the contract. Requires a deposit of 1 yoctonear and that the requested foreign chain is in the contract's supported set. A request may carry at most 32 extractors. Duplicate submissions of the same request (same caller, domain, chain, and payload) while an earlier one is still pending are queued and all receive the same response when the MPC nodes reply; the queue is bounded — concurrent duplicates beyond that bound are rejected with `PendingRequestQueueFull`. | deferred to promise        | `10 Tgas`       | `~7 Tgas`          |
| `public_key(domain_id: Option<DomainId>)`                                                    | Read-only function; returns the public key used for the given domain (defaulting to first).              | `Result<PublicKey, Error>` |                 |                    |
| `derived_public_key(path: String, predecessor: Option<AccountId>, domain_id: Option<DomainId>)`| Generates a derived public key for a given path and account, for the given domain (defaulting to first). | `Result<PublicKey, Error>` |                 |                    |
| `prepay_attestation_storage(account_id: AccountId, grants: u32)` | Prepays attestation-entry storage for `account_id`. One grant permits one stored attestation. Payable and permissionless — anyone may prepay for any account, which is how an operator funds a node whose function-call access key cannot attach a deposit. Requires an attached deposit of exactly `attestation_storage_fee_millinear × grants` (see `config`) and rejects anything else. Nothing is refunded and there is no withdrawal. | `Result<(), Error>` | 30Tgas | ~4Tgas |
| `available_attestation_grants(account_id: AccountId)` | Read-only function; returns the grants `account_id` has available — bought, minus those currently backing a stored attestation. `0` therefore means either "never prepaid" or "prepaid, and the grant is backing an entry"; cross-reference `get_tee_accounts` to distinguish them. | `u32` | | |

#### SignRequestArgs (Latest version)

The `sign` request takes the following arguments:

- `path` (String): the derivation path.
- `payload_v2`: either `{"Ecdsa": "<hex encoded 32 bytes>"}` or `{"Eddsa": "<hex encoded between 32 and 1232 bytes>"}`
- `domain_id` (integer): the domain ID that identifies the key and signature scheme to use for signing.

#### CKDRequestArgs (Latest version)

The `request_app_private_key` request takes the following arguments:

- `derivation_path` (String): the derivation path.
- `app_public_key`: the ephemeral public key to encrypt the generated confidential key. Accepts either a plain G1 point string (privately verifiable, legacy) or a tagged enum with `AppPublicKey` (single G1 point) or `AppPublicKeyPV` (a `{pk1, pk2}` pair for public verifiability).
- `domain_id` (integer): the domain ID that identifies the key and signature scheme to use to generate the confidential key

#### SignRequestArgs (Legacy version for backwards compatibility with V1)

- The legacy argument `payload` can be used in place of `payload_v2`; the format for that is an array of 32 integer bytes. This argument can only be used
  to pass in an ECDSA payload.
- The legacy argument `key_version` can be used in place of `domain_id` and means the same thing.

### Participants API

These functions require the caller to be a participant or candidate.

| Function                                                                            | Behavior                                                                                                                                                                                                                                | Return Value              | Gas Requirement | Effective Gas Cost |
| ----------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- | --------------- | ------------------ |
| `respond(request: SignatureRequest, response: SignatureResponse)`                   | Processes a response to a signature request, verifying its validity and ensuring proper state cleanup.                                                                                                                                  | `Result<(), Error>`       | 10Tgas          | ~6Tgas             |
| `respond_ckd(request: CKDRequest, response: CKDResponse)`                           | Processes a response to a ckd request, ensuring proper state cleanup.                                                                                                                                                                   | `Result<(), Error>`       | 10Tgas          | ~6Tgas             |
| `respond_verify_foreign_tx(request: VerifyForeignTransactionRequest, response: VerifyForeignTransactionResponse)` | Processes a response to a foreign-chain transaction verification request, ensuring proper state cleanup.                                                                                              | `Result<(), Error>`       | 10Tgas          | ~6Tgas             |
| `vote_add_domains(domains: Vec<DomainConfig>)`                                      | Votes to add new domains (new keys) to the MPC network; newly proposed domain IDs must start from next_domain_id and be contiguous, and each domain must specify a `reconstruction_threshold` with `2 <= t <= n`.                       | `Result<(), Error>`       | TBD             | TBD                |
| `vote_new_parameters(prospective_epoch_id: EpochId, proposal: ThresholdParameters)` | Votes to change the set of participants as well as the new threshold for the network. (Prospective epoch ID must be 1 plus current.) Requires threshold votes from current participants.                                                | `Result<(), Error>`       | TBD             | TBD                |
| `vote_mpc_node_manifest_digest(mpc_node_manifest_digest: NodeImageHash)`            | Votes to add new whitelisted TEE Docker image code hashes.                                                                                                                                                                              | `Result<(), Error>`       | TBD             | TBD                |
| `vote_add_launcher_hash(launcher_hash: LauncherImageHash)`                          | Votes to add a launcher image hash to the allowed set. Requires threshold votes.                                                                                                                                                        | `Result<(), Error>`       | TBD             | TBD                |
| `vote_remove_launcher_hash(launcher_hash: LauncherImageHash)`                       | Votes to remove a launcher image hash. Requires ALL participants to vote.                                                                                                                                                               | `Result<(), Error>`       | TBD             | TBD                |
| `vote_add_os_measurement(measurement: ExpectedMeasurements)`                | Votes to add an OS measurement set (MRTD, RTMR0-2, key-provider event digest). Requires threshold votes.                                                                                                                               | `Result<(), Error>`       | TBD             | TBD                |
| `vote_remove_os_measurement(measurement: ExpectedMeasurements)`             | Votes to remove an OS measurement set. Requires ALL participants to vote.                                                                                                                                                               | `Result<(), Error>`       | TBD             | TBD                |
| `start_keygen_instance(key_event_id: KeyEventId)`                                   | For Initializing state only. Starts a new attempt to generate a key (key_event_id must be the expected one)                                                                                                                             | `Result<(), Error>`       | TBD             | TBD                |
| `start_reshare_instance(key_event_id: KeyEventId)`                                | For Resharing state only. Starts a new attempt to reshare a key (key_event_id must be the expected one)                                                                                                                                 | `Result<(), Error>`       | TBD             | TBD                |
| `vote_pk(key_event_id: KeyEventId, public_key: PublicKey, transcript_hash: Option<DkgTranscriptHash>)` | For Initializing state only. Votes for the public key and, optionally, the DKG transcript hash of the given generation attempt. A vote that disagrees with an earlier vote on either one aborts the attempt. If enough votes are collected, transitions to the next domain to generate a key for, or if all domains are completed, transitions into Running. | `Result<(), Error>`       | TBD             | TBD                |
| `vote_reshared(key_event_id: KeyEventId, transcript_hash: Option<DkgTranscriptHash>)` | For Resharing state only. Votes for the success of the given resharing attempt, optionally with its DKG transcript hash. A vote whose transcript hash disagrees with an earlier vote aborts the attempt. If enough votes are collected, transitions to the next domain to reshare for, or if all domains are completed, transitions into Running. | `Result<(), Error>`       | TBD             | TBD                |
| `vote_cancel_keygen(next_domain_id: DomainId)`                                      | For Initializing state only. Votes to cancel the key generation (identified by the next_domain_id) and revert to the Running state.                                                                                                     | `Result<(), Error>`       | TBD             | TBD                |
| `vote_contract_update(update_hash: UpdateHash)`                                              | Votes for the hash of the next update. Returns whether the hash is now backed by a governance threshold of current participants. | `Result<bool, Error>`     | TBD             | TBD                |
| `submit_contract_update(update: Update)`                                                     | Applies the update whose hash currently holds threshold votes (deploys the code and runs `migrate`, or calls `update_config`), clearing every update vote. Payable: requires at least 1 yoctoNEAR (full-access-key check); any surplus is refunded. The contract account must already hold the storage stake for the new code. | `Result<(), Error>`       | TBD             | TBD                |
| `remove_contract_update_vote()`                                                              | Withdraws the caller's update vote. | `Result<(), Error>`       | TBD             | TBD                |
| `remove_non_participant_contract_update_votes()`                                             | Drops update votes cast by accounts that are no longer participants. Callable by participants; the contract also calls it on itself when a resharing completes. | `Result<(), Error>`       | TBD             | TBD                |
| `submit_participant_info(proposed_participant_attestation: Attestation, tls_public_key: Ed25519PublicKey)` | Submits the tee participant info for a potential candidate. c.f. TEE section. Storing a new attestation entry consumes one attestation-storage grant, so the account must have one prepaid via `prepay_attestation_storage`; re-submitting for a TLS key the account already owns does not. | `Result<(), Error>` | TBD | TBD |

### Developer API

| Function                                                                   | Behavior                                                                                                                                                                                                                                 | Return Value             | Gas Requirement | Effective Gas Cost |
| -------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | --------------- | ------------------ |
| `init(parameters: ThresholdParameters, tee_verifier_account_id: AccountId, genesis_hash: GenesisHash, init_config: Option<InitConfig>)` | Initializes the contract with a threshold, candidate participants, the trusted TEE verifier account, the genesis hash of the chain it runs on, and config values. Can only be called once. This sets the contract state to `Running` with zero domains. vote_add_domains can be called to initialize key generation. | `Result<Self, Error>`    | TBD             | TBD                |
| `state()`                                                                  | Returns the current state of the contract.                                                                                                                                                                                               | `&ProtocolContractState` | TBD             | TBD                |
| `current_keyset()`                                                         | Returns the keyset of the running state, or of the previous running state while resharing; `None` otherwise. Unlike `state()`, its JSON format stays stable across contract versions, as the backup-cli depends on it.                  | `Option<Keyset>`         | TBD             | TBD                |
| `get_pending_request(request: &SignatureRequest)`                          | Retrieves pending signature requests.                                                                                                                                                                                                    | `Option<YieldIndex>`     | TBD             | TBD                |
| `get_pending_ckd_request(request: &CKDRequest)`                            | Retrieves pending confidential key derivation requests.                                                                                                                                                                                  | `Option<YieldIndex>`     | TBD             | TBD                |
| `config()`                                                                 | Returns the contract configuration.                                                                                                                                                                                                      | `&ConfigV1`              | TBD             | TBD                |
| `genesis_hash()`                                                           | Returns the genesis hash of the chain the contract runs on, or `null` if it has none set.                                                                                                                                                | `Option<GenesisHash>`    | TBD             | TBD                |
| `version()`                                                                | Returns the contract version.                                                                                                                                                                                                            | `String`                 | TBD             | TBD                |
| `update_config(config: ConfigV1)`                                          | Updates the contract configuration for `V1`.                                                                                                                                                                                             | `()`                     | TBD             | TBD                |
| `allowed_docker_image_hashes()`                                            | Returns all currently allowed MPC Docker image hashes with their eviction expiry, newest first.                                                                                                   | `Vec<AllowedMpcDockerImageHash>` | TBD            | TBD                |
| `allowed_launcher_image_hashes()`                                          | Returns the allowed launcher image hashes.                                                                                                                                                        | `Vec<LauncherImageHash>` | TBD             | TBD                |
| `allowed_launcher_compose_hashes()`                                        | Returns the allowed launcher compose hashes (derived from launcher + MPC image pairs, the contract's own account id and its chain's genesis hash).                                                 | `Vec<LauncherDockerComposeHash>` | TBD     | TBD                |
| `launcher_hash_votes()`                                                    | Returns pending launcher hash votes, keyed by the proposal hash of the `LauncherVoteAction` voted for; may include former participants' votes. | `LauncherHashVotes`      | TBD             | TBD                |
| `mpc_node_manifest_digest_votes()`                                         | Returns pending MPC node manifest digest votes, keyed by the image hash voted for.                                                                                                                       | `CodeHashesVotes`        | TBD             | TBD                |
| `allowed_os_measurements()`                                                | Returns all currently allowed OS measurement sets.                                                                                                                                                | `Vec<ExpectedMeasurements>` | TBD  | TBD                |
| `os_measurement_votes()`                                                   | Returns pending OS measurement votes, keyed by the proposal hash of the action voted for, with the accounts backing each; may include former participants' votes.                                                                         | `MeasurementVotes`       | TBD             | TBD                |
| `contract_update_votes()`                                                  | Returns current update votes, keyed by the hash voted for, with the accounts backing each.                                                                                                        | `BTreeMap<ProposalHash, BTreeSet<AccountId>>` | TBD | TBD |
| `parameters_votes()`                                                   | Returns pending `vote_new_parameters` votes, keyed by the proposal hash of the `ProposedGovernanceThresholdParameters` voted for, with the accounts backing each.                                   | `GovernanceThresholdParametersVotes` | TBD | TBD |
| `add_domains_votes()`                                                      | Returns pending `vote_add_domains` votes, keyed by the proposal hash of the `DomainConfig` list voted for, with the participants backing each.                                                     | `AddDomainsVotes` | TBD | TBD |
| `clean_tee_status()`                                                       | Drops TEE votes cast by non-participants. Callable by anyone in `Running`; the contract also calls it on itself when a resharing completes.                                                        | `Result<(), Error>`      | TBD             | TBD                |
| `remove_non_participant_tee_verifier_votes()`                              | Drops TEE verifier-change votes cast by non-participants. Callable by anyone in `Running`; the contract also calls it on itself when a resharing completes.                                        | `Result<(), Error>`      | TBD             | TBD                |
| `clean_foreign_chain_data()`                                               | Drops non-participants' foreign-chain configs and RPC provider votes; keeps participants' migration destination configs. Callable by anyone in `Running`; the contract also calls it on itself when a resharing completes. | `Result<(), Error>`      | TBD             | TBD                |
| `cleanup_orphaned_node_migrations()`                                       | Drops backup-service and migration data of accounts that are neither participants nor prospective participants. Callable by anyone; the contract also calls it on itself when a resharing completes. | `Result<(), Error>`      | TBD             | TBD                |

## Building the contract

During development, it's recommended to build non-deterministically using [cargo-near](https://github.com/near/cargo-near).

```bash
cargo near build non-reproducible-wasm --features abi --manifest-path crates/contract/Cargo.toml --locked
```

The contract can also be built deterministically. The released artifact is the
cargo-near reproducible build, which embeds NEP-330 metadata for third-party
verifiers (requires `docker`):

```bash
cargo near build reproducible-wasm --manifest-path crates/contract/Cargo.toml
sha256sum target/near/mpc_contract/mpc_contract.wasm
```

A Nix-based reproducible build is also available. See
[reproducible-builds.md](../../docs/guide/reproducible-builds.md#mpc-contract) for the
full workflow and the difference between the two.

## TEE Specific information

MPC nodes run inside a Trusted Execution Environment (TEE) and attest what they run to the contract; see the [TEE design doc](../../docs/design/securing-mpc-with-tee/securing-mpc-with-tee.md).

Participants submit the following TEE-related data to the contract:

```rust,ignore
pub struct DstackAttestation {
    /// TEE Remote Attestation Quote that proves the participant's identity.
    pub quote: Quote,
    /// Supplemental data for the TEE quote, including Intel certificates to verify it came from
    /// genuine Intel hardware, along with details about the Trusted Computing Base (TCB)
    /// versioning, status, and other relevant info.
    pub collateral: Collateral,
    /// Dstack event log.
    pub tcb_info: TcbInfo,
    /// Expected measurements for the TEE quote.
    pub expected_measurements: ExpectedMeasurements,
}
```

The prospective node operator can retrieve that data from the web endpoint (`:8080/get_public_data`).

The process of doing so is as follows:

1. The prospective participants set up their MPC inside their TEE environment (see [running an MPC node in TDX](../../docs/guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md)).
2. The prospective participants fetch their TEE related information from their logs.
3. The prospective participants add the `near_signer_public_key` from the web endpoint (`:8080/get_public_data`) as an access key to their node operator account, eligible for calling the MPC contract (`v1.signer` on mainnet or `v1.signer-prod.testnet` on testnet). Participants should provide sufficient funding to this key.
4. The participants submit their data to the contract via `submit_participant_info`.
