# Deploying a PQ signer

A signer runs in a dstack CVM under the same launcher image, compose template and deploy script as an
MPC node. Set up the host as described in the [MPC node guide][guide].

## What the launcher guarantees

The DAO approves the launcher's compose file together with the signer image and the measurements of
the platform. The compose file fixes everything that decides which requests are authentic:

| Setting | Fixed by |
|---------|----------|
| Signer image | `DEFAULT_IMAGE_DIGEST` in the compose file, measured into RTMR3 |
| Governance contract | `MPC_CONTRACT_ID` in the compose file |
| Chain | `NEAR_GENESIS_HASH` in the compose file |
| Home directory | The launcher: `/data`, on the encrypted disk of the CVM |

The launcher rejects an operator config that changes the contract, the chain or the home directory.
The signer creates the content of its home directory itself, runs as a non-root user on a read-only
root filesystem, and has no RPC port.

The operator chooses the slot, the boot nodes, the public address and the servers
for attestation collateral.

## Steps

1. **Build the image.** Everyone who votes for it should build it and compare the digest:

   ```bash
   ./deployment/build-images.sh --pq-signer
   ```

2. **Approve it.** The DAO calls `approve_image` on the governance contract with:
   - `image_hash`: the manifest digest of the signer image
   - `launcher_compose_hash`: the SHA-256 of the compose file that the deploy script renders and
     prints. It must be the exact file, including the final newline
   - the measurements of the dstack OS image, which are the same as for MPC nodes
   - `schemes`: the signature schemes that the image may be used for. It only runs in slots that have
     no other schemes
3. **Configure the slot.** Fill in [`user-config.toml`](user-config.toml) and
   [`deploy.env`](deploy.env).
4. **Deploy:**

   ```bash
   cd deployment/cvm-deployment
   ./deploy-launcher.sh --env-file ../pq-signer/deploy.env --base-path <dstack>/dstack
   ```

5. **Register.** Once its NEAR node is synced, the signer logs the arguments of
   `request_root_secret`. Submit them from the slot operator's account. Until it is registered, the
   signer logs a new attestation every 10 minutes; use the latest.
6. **Let it respond.** The signer also logs an access key. Add it to the slot operator's
   account as a function-call key for the method `respond` of the governance contract. The signer
   uses it to return signatures to callers of `sign`, and the operator's account pays the gas.

Every registration has a new access key, also after a restart, so repeat both steps then. The old key
can be deleted.

A new image needs a new compose file, and so a new CVM. Start it, register it, then revoke the old
image.

## Running the signer inside an MPC node

An operator of an MPC node can serve a slot without another CVM or NEAR node. Add this to the
`user-config.toml` of the MPC node, and restart it:

```toml
[mpc_node_config.node.pq_signer]
slot = 0
governance_contract_id = "<governance contract>"
```

Steps 5 and 6 are the same: submit the registration and add the access key, both from the slot
operator's account, after every restart. They are in the node's log, at level `info`.

What differs from a signer of its own:

- **Image.** The DAO approves the image of the MPC node, together with the compose file of its launcher.
  Approve every new release before nodes upgrade, and early enough for the approval delay. Otherwise
  their signers stop, while the MPC nodes keep running.
- **NEAR node.** It also tracks the shard of the governance contract. If that is another shard than the
  one of the MPC contract, the node needs more resources, and must first sync the state of that shard.
  This has not been tested on a node with existing data. If the node does not catch up, set a new
  `wipe_near_data_token` to sync from scratch.
- **Isolation.** The signing keys share a process with the node's key shares, and a crash of the signer
  restarts the node.
- **Governance contract.** The operator sets it, not the compose file. The attestation commits to it, so
  a signer with another contract never gets the secret of the slot.

The node refuses to start with this section outside a TEE.

[guide]: ../../docs/guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md
