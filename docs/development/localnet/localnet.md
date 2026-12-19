# Localnet - instructions for how to run a local MPC network

## Automated setting

The current guide explains the manual steps to run a `localnet`. These steps
have been automated in `scripts/launch-localnet.sh` for faster deployment.

## Prerequisites

neard, near CLI (>= 0.25.0), cargo, grep, envsubst, python3-keyring
MPC repositoy is cloned, and you are in the MPC root folder.

Older versions of near CLI return from `send` before the transaction is final, which races with the immediately-following view queries used throughout this guide and `scripts/launch-localnet.sh`.

To get all the pinned tooling (matching `near-cli`, `cargo-near`, and wasm toolchain versions) without installing it on your host, run the commands in this guide inside the repo's nix devshell: start it with `nix develop`, or prefix a single command with `nix develop --command`.

## Install neard and MPC node binary

### Note about `neard`

If you skip the installation below, make sure that your `neard` version is compatible with the `near` version with the `near-indexer` version
that is used by the MPC binary defined in the workspace cargo file, `/Cargo.toml`.

```shell
neard --version
```

You should install `neard` from the same nearcore tag this workspace pins (see the `tag = "..."` value on the `near-*` git dependencies in [`Cargo.toml`](../../../Cargo.toml)):

```shell
cargo install --git https://github.com/near/nearcore --tag <NEARCORE_TAG> neard --locked
```

```shell
cargo install --path crates/node --locked
```

## Compile the signer contract

Build the contract from the repository root with:

```shell
cargo near build non-reproducible-wasm --features abi --profile=release-contract --manifest-path crates/contract/Cargo.toml --locked
```

Now you should have a `mpc_contract.wasm` artifact ready in the target directory.
Let's add an env variable for it. From the workspace root, run the following:

```shell
export MPC_CONTRACT_PATH="$(pwd)/target/near/mpc_contract/mpc_contract.wasm"
```

## 1. Run a local NEAR network

To run a local NEAR network, first create the configuration with the following command.

```shell
neard --home ~/.near/mpc-localnet init --chain-id mpc-localnet
```

Now, copy the embedded node configuration from `deployment/localnet`.
This ensures two things:

1. We have a consistent genesis configuration with the MPC nodes when running in docker.
2. The neard port is 24566 instead of 24567.

```shell
cp -rf deployment/localnet/. ~/.near/mpc-localnet
```

This will set up the configuration in the `~/.near/mpc-localnet` directory.

Next, start a single validator node for this network with this command.

```shell
NEAR_ENV=mpc-localnet neard --home ~/.near/mpc-localnet run
```

Congratulations, you are now running a local NEAR network.
To see the network status, call

```shell
curl -s localhost:3030/status | jq
```

Before proceeding, save the validator key from the network configuration
as a `VALIDATOR_KEY` environment variable.
We will need it in the next step.

```shell
export VALIDATOR_KEY=$(cat ~/.near/mpc-localnet/validator_key.json | jq ".secret_key" | grep -Eo "ed25519:\w+")
```

## 2. Deploy the MPC contract to the network

Now we can deploy the MPC contract with NEAR CLI (that you can install from <https://docs.near.org/tools/near-cli>).
First, add the mpc-localnet as a network connection in the CLI.

To view existing connections and the location of your CLI config file use;

```shell
near config show-connections
```

In the CLI config file, add the following.

```toml
[network_connection.mpc-localnet]
network_name = "mpc-localnet"
rpc_url = "http://localhost:3030/"
wallet_url = "http://localhost:3030/"
explorer_transaction_url = "http://localhost:3030/"
linkdrop_account_id = "test.near"
```

Now, create an account for the contract with the following command.

```shell
near account create-account fund-myself mpc-contract.test.near '1000 NEAR' autogenerate-new-keypair save-to-keychain sign-as test.near network-config mpc-localnet sign-with-plaintext-private-key "$VALIDATOR_KEY" send
```

We can verify that the account exists and has 1000 NEAR with this command.

```shell
near account view-account-summary mpc-contract.test.near network-config mpc-localnet now
```

Now it's time to deploy the contract.

Now we can deploy the contract with this command.

```shell
near contract deploy mpc-contract.test.near use-file "$MPC_CONTRACT_PATH" without-init-call network-config mpc-localnet sign-with-keychain send
```

When the contract has been deployed you should be able to see its functions through the CLI.

```shell
near contract inspect mpc-contract.test.near network-config mpc-localnet now
```

Now when the contract has been deployed, the next step is to initialize it.

## 3. Start MPC nodes

In this guide we'll run two MPC nodes. We'll call the nodes `Frodo` and `Sam`, and name their accounts accordingly.
Before we're ready to initialize the nodes, we should create the accounts.

```shell
near account create-account fund-myself frodo.test.near '100 NEAR' autogenerate-new-keypair save-to-keychain sign-as test.near network-config mpc-localnet sign-with-plaintext-private-key "$VALIDATOR_KEY" send
```

```shell
near account create-account fund-myself sam.test.near '100 NEAR' autogenerate-new-keypair save-to-keychain sign-as test.near network-config mpc-localnet sign-with-plaintext-private-key "$VALIDATOR_KEY" send
```

Next, we need to know the public key of our NEAR validator.

```shell
export NODE_PUBKEY=$(cat ~/.near/mpc-localnet/node_key.json | jq ".public_key" | grep -oE "ed25519:\w+")
```

Now we're ready to initialize the nodes.

### Configure Frodo's node

Create a TOML configuration file for Frodo's MPC node using the shared template
at `docs/development/localnet/mpc-config.template.toml`. This single file contains all
settings (secrets, TEE config, NEAR init, and node parameters). Each node needs
unique ports for RPC, indexer, web UI, migration, and pprof.

```shell
mkdir -p ~/.near/mpc-frodo
env MPC_NODE_ID=mpc-frodo NEAR_ACCOUNT_ID=frodo.test.near NEAR_BOOT_NODES="$NODE_PUBKEY@0.0.0.0:24566" RPC_PORT=3031 INDEXER_PORT=24568 WEB_UI_PORT=8081 MIGRATION_WEB_UI_PORT=8079 PPROF_PORT=34001 \
  envsubst < docs/development/localnet/mpc-config.template.toml > ~/.near/mpc-frodo/mpc-config.toml
```

### Configure Sam's node

Now we can do the same for Sam.

```shell
mkdir -p ~/.near/mpc-sam
env MPC_NODE_ID=mpc-sam NEAR_ACCOUNT_ID=sam.test.near NEAR_BOOT_NODES="$NODE_PUBKEY@0.0.0.0:24566" RPC_PORT=3032 INDEXER_PORT=24569 WEB_UI_PORT=8082 MIGRATION_WEB_UI_PORT=8078 PPROF_PORT=34002 \
  envsubst < docs/development/localnet/mpc-config.template.toml > ~/.near/mpc-sam/mpc-config.toml
```

### Run the MPC binary

On first start, each node will automatically initialize and configure its NEAR
data directory using the `[near_init]` settings in the TOML config.

In two separate shells run the MPC binary for Frodo and Sam:

```shell
RUST_LOG=info mpc-node start-with-config-file ~/.near/mpc-frodo/mpc-config.toml
```

```shell
RUST_LOG=info mpc-node start-with-config-file ~/.near/mpc-sam/mpc-config.toml
```

Notes:

- If you get the following error:

  ```console
  HostError(GuestPanic { panic_msg: "Calling default not allowed." })
  ```

  you can safely ignore it — it disappears once the contract is initialized ([tracking issue](https://github.com/near/mpc/issues/1280)).

In the shell where you ran the local near node, you should see the peer count change from 0 to 2 as the frodo and sam MPC indexers connect to it.

```log
2025-08-03T14:19:42.179075Z  INFO stats: #  100530 Fe9M4GuFpnTgMJvwZR1uzsxMAp7gKqWp1GAVdm5RY5Rc Validator | 1 validator 0 peers ⬇ 0 B/s ⬆ 0 B/s 1.70 bps 0 gas/s CPU: 3%, Mem: 2.17 GB
2025-08-03T14:19:52.181980Z  INFO stats: #  100546 G9tp5Jwh5pfreNqREKJT75dgq6Zx6w4hXtyecN4r4rWC Validator | 1 validator 0 peers ⬇ 0 B/s ⬆ 0 B/s 1.60 bps 0 gas/s CPU: 3%, Mem: 2.17 GB
2025-08-03T14:20:02.182157Z  INFO stats: #  100563 DqWZMLg9e7Z55u3JxjUBBvjUCJf1T3K4K4XWWbhQfG6a Validator | 1 validator 2 peers ⬇ 69 B/s ⬆ 238 B/s 1.70 bps 0 gas/s CPU: 1%, Mem: 2.17 GB
2025-08-03T14:20:12.183398Z  INFO stats: #  100579 98DQh3yG987rY1pNWKbM4jYjJ5xuFixP4g3MJuVvpiWY Validator | 1 validator 2 peers ⬇ 1.10 kB/s ⬆ 37.4 kB/s 1.60 bps 0 gas/s CPU: 3%, Mem: 2.17 GB
```

### Assign the signer keys as subkeys

We must delegate the generate signing keys Sam and Frodo generated as access keys to their near accounts such that they
can sign transaction that require authorization on the contract.

First we can get the keys from the `public_data` endpoint:

```shell
export FRODO_PUBKEY=$(curl -s localhost:8081/public_data | jq -r ".near_signer_public_key")
export SAM_PUBKEY=$(curl -s localhost:8082/public_data | jq -r ".near_signer_public_key")
```

Now we can add these keys to the appropriate NEAR accounts with the NEAR CLI.
The empty `--function-names ''` grants each key access to all methods on the MPC
contract (still scoped to it via `--contract-account-id`), so the keys do not
break when a release adds a method the node must call.

```shell
near account add-key frodo.test.near grant-function-call-access --allowance unlimited --contract-account-id mpc-contract.test.near --function-names '' use-manually-provided-public-key "$FRODO_PUBKEY" network-config mpc-localnet sign-with-keychain send

near account add-key sam.test.near grant-function-call-access --allowance unlimited --contract-account-id mpc-contract.test.near --function-names '' use-manually-provided-public-key "$SAM_PUBKEY" network-config mpc-localnet sign-with-keychain send
```

## 4. Initialize the MPC contract

We'll initialize the MPC contract with our two participants.
The first step to achieve this is to get their public keys.

```shell
export FRODO_P2P_KEY=$(curl -s localhost:8081/public_data | jq -r '.near_p2p_public_key')
export SAM_P2P_KEY=$(curl -s localhost:8082/public_data | jq -r '.near_p2p_public_key')
export MPC_HOST=localhost
export NEAR_GENESIS_HASH=$(curl -s localhost:3030/status | jq -r .genesis_hash)
```

With these set, we can prepare the arguments for the init call. Besides the
participants and the localnet's genesis hash, they name `tee-verifier.test.near`
as the trusted TEE verifier.
The nodes here submit mock attestations, which the contract verifies itself, so
that account only has to exist once real Dstack attestations are in play. Step 6
deploys it.

```shell
envsubst < docs/development/localnet/args/init.json > /tmp/init_args.json
```

Now, we should be ready to call the `init` function on the contract.

```shell
near contract call-function as-transaction mpc-contract.test.near init file-args /tmp/init_args.json prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as mpc-contract.test.near network-config mpc-localnet sign-with-keychain send
```

If this succeeded, you should now be able to query the contract state.

```shell
near contract call-function as-read-only mpc-contract.test.near state json-args {} network-config mpc-localnet now
```

The contract does not accept requests until every participant has an accepted
attestation. Storing a node's first attestation consumes an attestation-storage
grant, so prepay one for each node (0.02 NEAR each at the default fee). The
nodes keep retrying, and their attestations land within about a minute.

```shell
near contract call-function as-transaction mpc-contract.test.near prepay_attestation_storage json-args '{"account_id":"frodo.test.near","grants":1}' prepaid-gas '30.0 Tgas' attached-deposit '0.02 NEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send

near contract call-function as-transaction mpc-contract.test.near prepay_attestation_storage json-args '{"account_id":"sam.test.near","grants":1}' prepaid-gas '30.0 Tgas' attached-deposit '0.02 NEAR' sign-as sam.test.near network-config mpc-localnet sign-with-keychain send
```

## 5. Add domains

Now the contract should be initialized and both nodes are running.
To verify that the network is working let's request a signature from it.
To do this, we first need to add domains.

Each domain has a **purpose** that controls which contract methods can target it:
- `Sign` — used by `sign()` (ECDSA / EdDSA signatures)
- `CKD` — used by `request_app_private_key()` (Confidential Key Derivation, BLS12-381 only)
- `ForeignTx` — used by `verify_foreign_transaction()` (foreign chain transaction validation)

Let's have Frodo and Sam both vote to add four domains: Secp256k1 (Sign), Ed25519 (Sign), Bls12381 (CKD), and Secp256k1 (ForeignTx).

```shell
near contract call-function as-transaction mpc-contract.test.near vote_add_domains file-args docs/development/localnet/args/add_domain.json prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send

near contract call-function as-transaction mpc-contract.test.near vote_add_domains file-args docs/development/localnet/args/add_domain.json prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as sam.test.near network-config mpc-localnet sign-with-keychain send
```

## 6. (Optional) Deploy the TEE verifier

The stateless `tee-verifier` contract exposes `verify_quote_with_collateral_dates`,
which the MPC contract calls to attest node quotes, and the older `verify_quote`. Build it with `--no-abi` (its types don't
derive `BorshSchema`, so the default ABI-embedding build fails; the plain WASM is
all we need):

```shell
cargo make build-tee-verifier-optimized
export TEE_VERIFIER_PATH="$(pwd)/target/near/tee_verifier/tee_verifier.wasm"
```

Create and deploy the verifier account. Like the MPC contract, it has no
initializer, so we deploy without an init call:

```shell
near account create-account fund-myself tee-verifier.test.near '5 NEAR' autogenerate-new-keypair save-to-keychain sign-as test.near network-config mpc-localnet sign-with-plaintext-private-key "$VALIDATOR_KEY" send

near contract deploy tee-verifier.test.near use-file "$TEE_VERIFIER_PATH" without-init-call network-config mpc-localnet sign-with-keychain send
```

The MPC contract already trusts this account since the init call named it; a
different verifier can later be voted in via `vote_tee_verifier_change`. Read the
trusted verifier; it returns `tee-verifier.test.near`:

```shell
near contract call-function as-read-only mpc-contract.test.near tee_verifier_account_id json-args {} network-config mpc-localnet now
```

You can call `verify_quote` directly to see it run its DCAP logic. Its arguments
are binary (borsh), so they are read from a committed fixture file at
`crates/tee-verifier/tests/fixtures/verify_quote_args.borsh`:

```shell
near contract call-function as-read-only tee-verifier.test.near verify_quote file-args crates/tee-verifier/tests/fixtures/verify_quote_args.borsh network-config mpc-localnet now
```

Either outcome proves the DCAP path runs: a verified report while the fixture's
collateral is still inside its validity window (it ends at the `nextUpdate` in
`collateral.json` of the latest fixture in `crates/test-utils/assets/`), and `TCBInfo expired` once the live
block clock passes it. Tests set the VM block timestamp instead
(`crates/tee-verifier/tests/verify_quote.rs`). Regenerate the
fixture (after changing the quote/collateral fixtures) with:

```shell
UPDATE_FIXTURES=1 cargo test -p tee-verifier --test verify_quote verify_quote_args_fixture
```

## 7. Send a sign request to the network

Now we should be able to request a signature from the network.

### ECDSA request

```shell
near contract call-function as-transaction mpc-contract.test.near sign file-args docs/development/localnet/args/sign_ecdsa.json prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

If this worked, you should see a response like:

```log
INFO Function execution return value (printed to stdout):
{
  "big_r": {
    "affine_point": "036080C3D1CC86EB785F8FBB3E216786D9A9ABAB30CB6D85FC7D5157BB3E8873C5"
  },
  "recovery_id": 1,
  "s": {
    "scalar": "28DC2AB7BC81EB919797FA932632B35B6C3E8B8C037B11EC5F4071F184B3165D"
  },
  "scheme": "Secp256k1"
}
```

### edDSA request

```shell
near contract call-function as-transaction mpc-contract.test.near sign file-args docs/development/localnet/args/sign_eddsa.json prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

```log
INFO Function execution return value (printed to stdout): {
  "scheme": "Ed25519",
  "signature": [ 37, 63, 224, 202, 221, 22, 31, 208, 134, 42, 206, 69, 44, 196,
110, 57, 11, 185, 238, 164, 197, 97, 53, 86, 1, 173, 88, 162, 0, 200, 176, 135,
139, 71, 210, 109, 157, 5, 20, 79, 213, 187, 180, 95, 225, 75, 62, 164, 176,
229, 254, 11, 32, 111, 51, 109, 230, 202, 146, 132, 41, 51, 134, 10 ]
}
```

### CKD request

```shell
near contract call-function as-transaction mpc-contract.test.near request_app_private_key file-args docs/development/localnet/args/ckd.json prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

```log
INFO Function execution return value (printed to stdout):
{
  "big_c": "bls12381g1:7f5iBmCQ5ZLM21rXEpNYf2ntzM1uAsNSMEKjuPGtGeoYvRpyAyBCrRLXmGZ5DoKMaX",
  "big_y": "bls12381g1:6MseQBW32YFqpP8RQr1XVAUkKqj5n1n89xwjMzZbnvEVQZro6hz4Uun1KrfzuZxYWE",
}
```

Tadaaa! Now you should have a fully functioning MPC network running on your
machine ready to produce signatures.

### Foreign transaction validation requests

These use domain 3 (Secp256k1 with purpose `ForeignTx`). The `verify_foreign_transaction()` method
only accepts domains with purpose `ForeignTx`.

#### Aptos

```shell
near contract call-function as-transaction mpc-contract.test.near verify_foreign_transaction file-args docs/development/localnet/args/verify_foreign_tx_aptos.json prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

#### Starknet

```shell
near contract call-function as-transaction mpc-contract.test.near verify_foreign_transaction file-args docs/development/localnet/args/verify_foreign_tx_starknet.json prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

#### Sui

```shell
near contract call-function as-transaction mpc-contract.test.near verify_foreign_transaction file-args docs/development/localnet/args/verify_foreign_tx_sui.json prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

#### Solana

Solana providers prune historical transactions, so `verify_foreign_tx_solana.json` carries a
placeholder `tx_id` instead of a pinned one (this is also why the launch script's smoke loop skips
Solana). Patch in a fresh finalized signature first — the extractor reads an account, not the
transaction's contents, so any recent successful transaction works as the anchor.

The account it reads is the rent sysvar, chosen because its data never changes. `AccountState`
observes an account at query time, so every node must see the same bytes: point it at an account
that mutates and the nodes derive different payload hashes and the request simply times out.

```shell
# The mint sees a steady stream of *failing* transactions, so filter on `err` rather than
# taking the most recent signature: a failed anchor makes the node answer TransactionFailed.
SIG=$(curl -s https://api.mainnet-beta.solana.com -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getSignaturesForAddress","params":["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",{"limit":50,"commitment":"finalized"}]}' \
  | jq -r 'first(.result[] | select(.err == null) | .signature)')
TX_HEX=$(python3 -c 'import sys
alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
n = 0
for c in sys.argv[1]:
    n = n * 58 + alphabet.index(c)
print(n.to_bytes(64, "big").hex())' "$SIG")
jq --arg tx "$TX_HEX" '.request.request.Solana.tx_id = $tx' docs/development/localnet/args/verify_foreign_tx_solana.json > /tmp/verify_foreign_tx_solana.json
```

```shell
near contract call-function as-transaction mpc-contract.test.near verify_foreign_transaction file-args /tmp/verify_foreign_tx_solana.json prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

## 8. Clean Up
Once you're done testing your local MPC network, you may want to clean up the environment to avoid stale data or conflicts during the next run.


Stop it the nearD proccess:
```shell
pkill -f neard
```

Localnet stores its state under ~/.near.

```shell
rm -rf ~/.near
```

## Appendix: Further useful commands

### Cancel a key generation

```shell
near contract call-function as-transaction mpc-contract.test.near vote_cancel_keygen json-args '{"next_domain_id": 0}' prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

### Check allowed image hashes

```shell
near contract call-function as-transaction mpc-contract.test.near allowed_docker_image_hashes json-args {} prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as sam.test.near network-config mpc-localnet sign-with-keychain send
```

### Add more funds to the mpc-contract account

The following command sends 10 NEAR to the mpc-contract.test.near account.

```shell
near transaction construct-transaction test.near mpc-contract.test.near add-action transfer '10 NEAR' skip network-config mpc-localnet sign-with-plaintext-private-key "$VALIDATOR_KEY" send
```
