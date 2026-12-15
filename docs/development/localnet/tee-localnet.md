# Setting Up a Local MPC Network Using CVMs

This guide explains how to create and test a **Multi-Party Computation (MPC)** network on a local blockchain (localnet), where each MPC node runs inside a **Confidential Virtual Machine (CVM)**.

It builds upon the [Localnet Setup Guide](https://github.com/near/mpc/blob/main/docs/development/localnet/localnet.md), which describes how to launch a local blockchain network.
However, instead of running MPC nodes as local binaries, this setup runs each MPC node inside a CVM, where the MPC node itself runs as a Docker container.

For details on how to set up a TDX-based Confidential VM and prepare the DStack environment, refer to the [Running an MPC Node in TDX External Guide](https://github.com/near/mpc/blob/main/docs/guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md).

---

## High-Level Steps

1. Prepare a TDX-enabled setup as described in the [TDX Guide](https://github.com/near/mpc/blob/main/docs/guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md).
2. Prepare the localnet setup as described in the [Localnet Setup Guide](https://github.com/near/mpc/blob/main/docs/development/localnet/localnet.md), excluding the startup of the MPC nodes.
3. Start two MPC nodes that will run inside CVMs.
4. Extract the public keys from the nodes and add them to the contract and user accounts, then prepay attestation storage for each node.
5. Vote for a new MPC Docker image hash, a launcher image hash and the OS measurements on the contract.
6. Vote to add a domain to the contract.
7. Send a `sign` command to the network.

---
## Step 1: Prepare a TDX-enabled setup
Follow the [TDX Guide](https://github.com/near/mpc/blob/main/docs/guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md). Up until (but not including **MPC Node Setup and Deployment**
)

Note - You can use the instructions in **MPC Node Setup and Deployment** section - as guidelines on how to configure and manage an MPC node in a CVMs (but the actual configuration values will differ)

## Step 2: Spin Up the Localnet

Follow the [Localnet Setup Guide](https://github.com/near/mpc/blob/main/docs/development/localnet/localnet.md) up until (but not including) the **“Start MPC nodes”** section.

---

## Step 3: Deploy MPC Nodes

Before proceeding, save the validator key from the network configuration
as a `VALIDATOR_KEY` environment variable.
We will need it in the next step.

```shell
export VALIDATOR_KEY=$(cat ~/.near/mpc-localnet/validator_key.json | jq ".secret_key" | grep -Eo "ed25519:\w+")
```


Create two accounts for the MPC nodes (we’ll call them **Frodo** and **Sam**):


```bash
near account create-account fund-myself frodo.test.near '100 NEAR' autogenerate-new-keypair save-to-keychain sign-as test.near network-config mpc-localnet sign-with-plaintext-private-key "$VALIDATOR_KEY" send
```

```bash
near account create-account fund-myself sam.test.near '100 NEAR' autogenerate-new-keypair save-to-keychain sign-as test.near network-config mpc-localnet sign-with-plaintext-private-key "$VALIDATOR_KEY" send
```

### Configuration Parameters

Note: The files below define several port numbers.
If any of these ports are already in use on your system, you will need to update them.

The most important ports are the Frodo/Sam TLS ports: 13001 / 13002.
These appear in the following files:
- frodo/sam.toml
- frodo/sam.env
- init_tee.json

If you change these ports, make sure to update them in all of the above files.

There are additional ports defined in frodo/sam.env, but you may change those to any values you prefer.

Those are the recommended configuration settings:
you will need the following files:

* [launcher_docker_compose.yaml.template](../../../crates/contract/assets/launcher_docker_compose.yaml.template): rendered with the launcher and MPC node manifest digests, the contract account id and the localnet's genesis hash before deployment (see below)
* [frodo.toml](../../../deployment/localnet/tee/frodo.toml) / [sam.toml](../../../deployment/localnet/tee/sam.toml)
* [frodo.env](../../../deployment/localnet/tee/frodo.env)/ [sam.env](../../../deployment/localnet/tee/sam.env)    - if you use the deployment script



create a temp folder for the config files:
```bash
mkdir -p "/tmp/$USER"
```


Set the launcher and MPC node manifest digests in the env file
(`LAUNCHER_MANIFEST_DIGEST` and `MPC_MANIFEST_DIGEST`). `deploy-launcher.sh`
renders the contract template at deploy time, substituting these digests
into the `image:` and `DEFAULT_IMAGE_DIGEST` fields, and the env file's
`MPC_CONTRACT_ID` and `NEAR_GENESIS_HASH` (read from the localnet) into the
fields of the same name.

Example values:

```bash
LAUNCHER_MANIFEST_DIGEST=sha256:bab4577e61bebcbcbed9fff22dd5fa741ded51465671638873af8a43e8f7373b
MPC_MANIFEST_DIGEST=sha256:abc...
```


Define the machine's external IP once

```bash
export MACHINE_IP=$(curl -4 -s ifconfig.me)  # or use known IP for the machine
```

#### Environment File (`frodo/sam.toml`, `frodo/sam.env`)

The `image_reference` field in `frodo.toml` / `sam.toml` must point to the same repository whose manifest digest is set as `MPC_MANIFEST_DIGEST` in the env file.

For example, if the env has:
```bash
MPC_MANIFEST_DIGEST=sha256:eb4e3b75d439b77689534df6a69b542e779989f10b681ac43787a58e7c4aefdb
```

Then the TOML files should have:
```toml
[launcher_config]
image_reference = "nearone/mpc-node"
```

The launcher combines these at runtime: `docker pull nearone/mpc-node@sha256:eb4e3b75d...`

Get the manifest digest for an image tag with:
```bash
docker pull nearone/mpc-node:<tag> 2>&1 | grep Digest
```

---
### Node Startup

You can start the nodes **manually** as described in the Operator Guide, or you can start them using the `deploy-launcher.sh` script as shown below.

Once all paths and configuration files (`*.env` and `*.toml`) are prepared, you can launch each MPC node (Frodo and Sam) using the `deploy-launcher.sh` helper script.

All commands below are run from the **repo root** unless noted otherwise.

#### 1. Copy the TOML config files into place

The `.env` files reference `/tmp/$USER/frodo.toml` and `/tmp/$USER/sam.toml` via `USER_CONFIG_FILE_PATH`, so the checked-in templates need to land there before deployment:

```bash
cp deployment/localnet/tee/frodo.toml "/tmp/$USER/frodo.toml"
cp deployment/localnet/tee/sam.toml   "/tmp/$USER/sam.toml"
```

The TOML files already contain a working `boot_nodes` entry pointing at `10.0.2.2:24566` — the QEMU slirp gateway inside the CVM, which routes to the host's loopback and works regardless of whether `neard` binds to `0.0.0.0` or `127.0.0.1` on the host (see #2949). `MACHINE_IP` is still needed for externally-reachable endpoints (public-data, telemetry) and should remain set.

#### 2. Move into the `deployment/cvm-deployment` Directory

```bash
cd deployment/cvm-deployment
```

#### 3. Ensure the Script Is Executable

```bash
chmod +x deploy-launcher.sh
```

#### 4. Set your env variables

Set your `BASE_PATH` to the DStack directory that contains the `vmm` folder.

Example:
`$BASE_PATH/vmm/src/vmm-cli.py` should exist.

```bash
export BASE_PATH="dstask base path"
```

#### 5. Start the Frodo MPC Node

```bash
./deploy-launcher.sh \
  --env-file ../localnet/tee/frodo.env \
  --base-path $BASE_PATH \
  --python-exec python
```

#### 6. Start the Sam MPC Node

```bash
./deploy-launcher.sh \
  --env-file ../localnet/tee/sam.env \
  --base-path $BASE_PATH \
  --python-exec python
```

If successful, each command will output an **App ID** and confirm creation of a **CVM instance** (e.g., `Created VM with ID: …`).
Your MPC nodes are now running inside TDX-backed CVMs and ready to participate in the network.

## Extracting Keys from MPC Nodes

We must delegate the generated account keys from Sam and Frodo as access keys to their NEAR accounts, allowing them to sign transactions requiring authorization on the contract.

```bash
export FRODO_PUBKEY=$(curl -s localhost:18081/public_data | jq -r ".near_signer_public_key")
export SAM_PUBKEY=$(curl -s localhost:18082/public_data | jq -r ".near_signer_public_key")
```

```bash
export FRODO_P2P_KEY=$(curl -s localhost:18081/public_data | jq -r '.near_p2p_public_key')
export SAM_P2P_KEY=$(curl -s localhost:18082/public_data | jq -r '.near_p2p_public_key')

export MPC_HOST=$MACHINE_IP
export NEAR_GENESIS_HASH=$(curl -s localhost:3030/status | jq -r .genesis_hash)
```

### Add the Keys to User Accounts

Now, add these keys to the appropriate NEAR accounts using the NEAR CLI. The
empty `--function-names ''` grants each key access to all methods on the MPC
contract (still scoped to it via `--contract-account-id`), so the keys do not
break when a release adds a method the node must call.

```bash
near account add-key frodo.test.near grant-function-call-access --allowance unlimited --contract-account-id mpc-contract.test.near --function-names '' use-manually-provided-public-key "$FRODO_PUBKEY" network-config mpc-localnet sign-with-keychain send

near account add-key sam.test.near grant-function-call-access --allowance unlimited --contract-account-id mpc-contract.test.near --function-names '' use-manually-provided-public-key "$SAM_PUBKEY" network-config mpc-localnet sign-with-keychain send
```

### Initialize the MPC Contract

Move back to the MPC repo root (we are currently in `deployment/cvm-deployment/`):

```bash
cd ../..
```

Initialize the MPC contract with the two participants (using the `P2P_KEY` values retrieved earlier).

Prepare the arguments for the init call:

```bash
envsubst < docs/development/localnet/args/init_tee.json > "/tmp/$USER/init_args.json"
```

The args name `tee-verifier.test.near` as the trusted TEE verifier, and the Dstack attestations
submitted here are forwarded to it, so unlike on the plain localnet that account has to exist.
Run the build, account-creation and deploy commands of
[step 6 of the localnet guide](localnet.md#6-optional-deploy-the-tee-verifier) now, skipping its
closing read-back, which only answers once the contract is initialized.

Now call the `init` function on the contract:

```bash
near contract call-function as-transaction mpc-contract.test.near init file-args /tmp/$USER/init_args.json prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as mpc-contract.test.near network-config mpc-localnet sign-with-keychain send
```

Verify that initialization succeeded:

```bash
near contract call-function as-read-only mpc-contract.test.near state json-args {} network-config mpc-localnet now
```

The contract does not accept requests until every participant has an accepted attestation. Storing a node's first attestation consumes an attestation-storage grant, so prepay one for each node (0.02 NEAR each at the default fee):

```bash
near contract call-function as-transaction mpc-contract.test.near prepay_attestation_storage json-args '{"account_id":"frodo.test.near","grants":1}' prepaid-gas '30.0 Tgas' attached-deposit '0.02 NEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send

near contract call-function as-transaction mpc-contract.test.near prepay_attestation_storage json-args '{"account_id":"sam.test.near","grants":1}' prepaid-gas '30.0 Tgas' attached-deposit '0.02 NEAR' sign-as sam.test.near network-config mpc-localnet sign-with-keychain send
```

---

## Voting for a New MPC Docker Image Hash

Before voting, the contract’s list of valid MPC image hashes is empty.
Therefore, node attestation submissions will fail.

**Sample Error Log (Expected Before Voting):**

```
chain_gateway::transaction_sender::traits: sending transaction tx_hash=381yxJCV5ByYo27oD8fX3BsGwnFpfGSzNCgDpfQtwWoy
..
..
ERROR mpc_node::tee::remote_attestation: failed to submit attestation cause=attestation submission was not executed
```

You can view the transaction details by calling:

```bash
near transaction view-status <transaction_Id> network-config mpc-localnet
```

```
(ExecutionError("Smart contract panicked: the submitted attestation failed verification, reason: custom error: `the allowed mpc image hashes list is empty`"
```

### Vote Commands


Set **MPC_NODE_MANIFEST_DIGEST** to value you want to vote for.
for example:
```bash
export MPC_NODE_MANIFEST_DIGEST=7c0ee6d08f253f7f890883ce4d64c387aab0d1a192a8a827f7db8cdf55a6a3b8
```

Note: this hash should be the same as the `MPC_MANIFEST_DIGEST` set in the env file.

```text
MPC_MANIFEST_DIGEST=sha256:7c0ee6d08f253f7f890883ce4d64c387aab0d1a192a8a827f7db8cdf55a6a3b8
```

```bash

# Sam votes
near contract call-function as-transaction mpc-contract.test.near vote_mpc_node_manifest_digest \
  json-args "{\"mpc_node_manifest_digest\": \"$MPC_NODE_MANIFEST_DIGEST\"}" \
  prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
  sign-as sam.test.near network-config mpc-localnet sign-with-keychain send

# Frodo votes
near contract call-function as-transaction mpc-contract.test.near vote_mpc_node_manifest_digest \
  json-args "{\"mpc_node_manifest_digest\": \"$MPC_NODE_MANIFEST_DIGEST\"}" \
  prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
  sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

### Vote for Launcher Image Hash

A launcher image hash must also be voted in so that compose hashes can be derived.

You set `LAUNCHER_MANIFEST_DIGEST` in `deployment/localnet/tee/frodo.env` / `sam.env` for the deploy. Those files are sourced by `deploy-launcher.sh` but not by your interactive shell — re-export the value here. Either re-source the env file or paste the same hex directly:

```bash
# Option A: pull from the env file you already edited
set -a; source deployment/localnet/tee/frodo.env; set +a   # frodo and sam should match
export LAUNCHER_HASH="${LAUNCHER_MANIFEST_DIGEST#sha256:}"

# Option B: paste the same hex you put in the .env (no 'sha256:' prefix)
export LAUNCHER_HASH=<launcher digest hex>
```

```bash
# Sam votes
near contract call-function as-transaction mpc-contract.test.near vote_add_launcher_hash \
  json-args "{\"launcher_hash\": \"$LAUNCHER_HASH\"}" \
  prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
  sign-as sam.test.near network-config mpc-localnet sign-with-keychain send

# Frodo votes
near contract call-function as-transaction mpc-contract.test.near vote_add_launcher_hash \
  json-args "{\"launcher_hash\": \"$LAUNCHER_HASH\"}" \
  prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
  sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

### Vote for OS Measurements

The allowed OS measurements start empty too, and the contract rejects every Dstack attestation until one set is voted in. Both nodes vote for the measurement set of the OS image the CVMs run: `crates/mpc-attestation/assets/tcb_info.json` for dstack 0.6.8, `crates/mpc-attestation/assets/tcb_info_dstack_0.6.5.json` for dstack 0.6.5, or `crates/mpc-attestation/assets/tcb_info_dstack_0.5.8.json` for dstack 0.5.8:

```bash
TCB_FILE=crates/mpc-attestation/assets/tcb_info.json  # dstack 0.6.5: tcb_info_dstack_0.6.5.json, dstack 0.5.8: tcb_info_dstack_0.5.8.json
MRTD=$(jq -r '.mrtd' $TCB_FILE)
RTMR0=$(jq -r '.rtmr0' $TCB_FILE)
RTMR1=$(jq -r '.rtmr1' $TCB_FILE)
RTMR2=$(jq -r '.rtmr2' $TCB_FILE)
KP_DIGEST=$(jq -r '.event_log[] | select(.event == "key-provider") | .digest' $TCB_FILE)
```

```bash
# Sam votes
near contract call-function as-transaction mpc-contract.test.near vote_add_os_measurement \
  json-args "{\"measurement\": {\"mrtd\": \"$MRTD\", \"rtmr0\": \"$RTMR0\", \"rtmr1\": \"$RTMR1\", \"rtmr2\": \"$RTMR2\", \"key_provider_event_digest\": \"$KP_DIGEST\"}}" \
  prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
  sign-as sam.test.near network-config mpc-localnet sign-with-keychain send

# Frodo votes
near contract call-function as-transaction mpc-contract.test.near vote_add_os_measurement \
  json-args "{\"measurement\": {\"mrtd\": \"$MRTD\", \"rtmr0\": \"$RTMR0\", \"rtmr1\": \"$RTMR1\", \"rtmr2\": \"$RTMR2\", \"key_provider_event_digest\": \"$KP_DIGEST\"}}" \
  prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
  sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

Verify the contract state:

```bash
near contract call-function as-read-only mpc-contract.test.near state json-args {} network-config mpc-localnet now
```

Or view the allowed code hashes and launcher image hashes:

```bash
near contract call-function as-read-only mpc-contract.test.near allowed_docker_image_hashes json-args {} network-config mpc-localnet now

near contract call-function as-read-only mpc-contract.test.near allowed_launcher_image_hashes json-args {} network-config mpc-localnet now
```

### Check That Valid Attestations Are Registered

```bash
near contract call-function as-transaction \
  mpc-contract.test.near \
  get_tee_accounts \
  json-args '{}' \
  prepaid-gas '300 Tgas' \
  attached-deposit '0 NEAR' \
  sign-as sam.test.near \
  network-config mpc-localnet \
  sign-with-keychain send
```

You should see both nodes with valid attestations containing a `tls_public_key` and an `account_public_key`.

> **Note:** A node is listed only once the contract has accepted its attestation. If one is missing, its logs show why its submissions are rejected.


---

## Add a Domain

Now the contract should be initialized and both nodes should be running.
To verify that the network is functional, request a signature from it.
Before that, add a domain.

Both Frodo and Sam should vote to add a **Secp256k1** domain:

```bash
near contract call-function as-transaction mpc-contract.test.near vote_add_domains file-args docs/development/localnet/args/add_domain.json prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send

near contract call-function as-transaction mpc-contract.test.near vote_add_domains file-args docs/development/localnet/args/add_domain.json prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as sam.test.near network-config mpc-localnet sign-with-keychain send
```

Check the contract state again. The status should transition from **Running** → **Initializing** → **Running** after DKG completion.

```bash
near contract call-function as-read-only mpc-contract.test.near state json-args {} network-config mpc-localnet now
```

In the MPC node's logs you should see something like this:

```bash
2025-11-16T07:42:09.728557971Z 2025-11-16T07:42:09.728318Z  INFO mpc_node::p2p: Outgoing 1 --> 0 connected
2025-11-16T07:42:09.855900011Z 2025-11-16T07:42:09.855671Z  INFO mpc_node::p2p: Incoming 1 <-- 0 connected
```

> 📝 *Note:* If the contract remains stuck in the *Initializing* state, your nodes may be unable to connect to each other.


---

## Sending a Sign Command to the MPC Network

```bash
near contract call-function as-transaction mpc-contract.test.near sign \
  file-args docs/development/localnet/args/sign_ecdsa.json \
  prepaid-gas '300.0 Tgas' attached-deposit '100 yoctoNEAR' \
  sign-as frodo.test.near network-config mpc-localnet sign-with-keychain send
```

**Expected Output:**

```
 INFO Function execution return value (printed to stdout):
{
  "big_r": {
    "affine_point": "0266959C2F1A155D38FAB0B15A7E6FAD8DDEB857594FB2F1DFEF323E395949F8E2"
  },
  "recovery_id": 0,
  "s": {
    "scalar": "6C38CCEF118EA86F3A5DB5CC8703E9A2B5289FCD564D3224DC61E374B58ABB8C"
  },
  "scheme": "Secp256k1"
}
 INFO

 |    The "sign" call to <mpc-contract.test.near> on behalf of <frodo.test.near> succeeded.
```


---

## Troubleshooting

You can view a transaction using:
```bash
near transaction view-status <transaction_Id>  network-config mpc-localnet
```


### NearD Dashboard

When running a localnet, you can use the **NearD debug dashboard** to inspect the state of the chain and monitor your MPC nodes.

#### Example

In the example below (running on a machine with external IP **57.129.140.254**), the dashboard displays two MPC nodes — one fully synced and the other still catching up:

**Dashboard URL:**
```
http://debug.nearone.org/57.129.140.254:3030/network_info/current
```

**Screenshot:**

![NearD Dashboard](./attachments/dashboard.png)

