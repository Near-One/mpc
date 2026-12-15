# 🛠 `deploy-launcher.sh` – Dstack VM Deployment Script

This script automates the deployment of a **Dstack Launcher VM** (`launcher_test_app`) using a templated Docker Compose file and the Dstack VMM CLI.

> **Note:** This script must be run **from within the server that hosts the VMs** (i.e., where `dstack-vmm` is running).

It:

- Loads deployment parameters from a `.env` file (defaults to `default.env`)
- Renders the launcher Docker Compose template (`crates/contract/assets/launcher_docker_compose.yaml.template`) using the `LAUNCHER_MANIFEST_DIGEST`, `MPC_MANIFEST_DIGEST`, `MPC_CONTRACT_ID` and `NEAR_GENESIS_HASH` env vars
- Loads the rendered compose and `user_config` files
- Generates an `app-compose.json` configuration
- Deploys and starts CVM  via `vmm-cli`

---

## 📦 Requirements

- A working Dstack setup and Dstack VMM service (`vmm-server`) accessible at `$VMM_RPC`.
See Phala's [setup guide](https://github.com/Dstack-TEE/dstack).
Also review specific MPC configuration in [running-an-mpc-node-in-tdx-external-guide.md](https://github.com/near/mpc/blob/main/docs/guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md#mpc-node-setup-and-deployment)
- Python 3.6 or higher installed
- Required Python packages (cryptography, eth_keys, eth_utils)
- `vmm-cli.py` should be located under $basePath/vmm/src/vmm-cli.py
- Launcher and MPC node manifest digests set via `LAUNCHER_MANIFEST_DIGEST` and `MPC_MANIFEST_DIGEST`, the contract account id via `MPC_CONTRACT_ID` and the genesis hash of its chain via `NEAR_GENESIS_HASH` (the script renders `crates/contract/assets/launcher_docker_compose.yaml.template` with them)
- Deployment configuration in `*.env` file
- user-config.toml file (TOML format)
- See full CLI documentation here: [vmm-cli-user-guide.md](https://github.com/Dstack-TEE/dstack/blob/v0.6.8/docs/vmm-cli-user-guide.md)

---

## 📂 Expected Files

Ensure the following files are present in the working directory before running the script:

- `default.env` – default environment configuration
- `$USER_CONFIG_FILE_PATH` – e.g. `user-config.toml`

You can also use the example `.env` files under `configs/`:

- `configs/kms.env`
- `configs/sgx.env`

---

## 🚀 How to Use

1. **Make the script executable** (if not already):

   ```bash
   chmod +x deploy-launcher.sh
   ```

2. **Run the script**, optionally specifying any of the following:

   ```bash
   ./deploy-launcher.sh \
     --env-file configs/sgx.env \
     --base-path /project \
     --python-exec /project/.venv/bin/python
   ```

   Or use just the `.env` override:

   ```bash
   ./deploy-launcher.sh --env-file configs/sgx.env
   ```

   Or use all defaults (`default.env`, default paths):

   ```bash
   ./deploy-launcher.sh
   ```

3. **Follow the prompt** to confirm deployment.

---

## 🔧 Available Options

| Option                | Description                                                               |
| --------------------- | ------------------------------------------------------------------------- |
| `--env-file`, `-e`    | Path to a `.env` file with deployment parameters (default: `default.env`) |
| `--base-path`, `-b`   | Path to the directory containing the `vmm` folder. From dstack v0.6 it is under `dstack/` in the repo: for a checkout at `/opt/mpc/dstack`, set `--base-path /opt/mpc/dstack/dstack`. |
| `--python-exec`, `-p` | Path to the Python executable to use (default: python from PATH)           |
| `COMPOSE_TEMPLATE` env | Launcher compose template to render (default: the one the contract derives its allowed hash from) |

---

## 💡 Examples

```bash
# Use KMS config from configs directory
./deploy-launcher.sh --env-file configs/kms.env

# Use SGX config
./deploy-launcher.sh --env-file configs/sgx.env

# Override Python path only
./deploy-launcher.sh --python-exec python3

# Override both base path and Python path
./deploy-launcher.sh \
  --base-path /opt/mpc/dstack/dstack \
  --python-exec python3
```

---

## 📄 `.env` File Format

Make sure to create and fill in a `.env` file. Example (`default.env`):

```env
APP_NAME=launcher_test_app
VMM_RPC=http://127.0.0.1:16000

# Sealing key type (SGX for production; KMS only for dev/testing)
SEALING_KEY_TYPE=SGX

# Port on the host machine to connect to the dstack guest agent
EXTERNAL_DSTACK_AGENT_PORT=127.0.0.1:9206

# External MPC ports (host machine).
# The address part is the host IP qemu binds each forward to.
#   0.0.0.0  — bind on every host interface; the canonical single-node default.
#   <ip>     — bind only to that public IP. Use this when running multiple
#              CVMs on one host (mainnet + testnet) so each CVM lands on a
#              distinct IP. See:
#              docs/guide/running-multiple-mpc-nodes-on-one-host.md
EXTERNAL_MPC_PUBLIC_DEBUG_PORT=0.0.0.0:8080
EXTERNAL_MPC_LOCAL_DEBUG_PORT=127.0.0.1:3030
EXTERNAL_MPC_DECENTRALIZED_STATE_SYNC=0.0.0.0:24567
EXTERNAL_MPC_MAIN_PORT=0.0.0.0:80
EXTERNAL_MPC_MIGRATION_PORT=0.0.0.0:8079

# Internal MPC ports (inside CVM)
INTERNAL_MPC_PUBLIC_DEBUG_PORT=8080
INTERNAL_MPC_LOCAL_DEBUG_PORT=3030
INTERNAL_MPC_DECENTRALIZED_STATE_SYNC=24567
INTERNAL_MPC_MAIN_PORT=80
INTERNAL_MPC_MIGRATION_PORT=8079

# OS image
OS_IMAGE=dstack-0.6.8

# Launcher and MPC node manifest digests (filled into the launcher compose
# template at deploy time). These must match digests voted into the contract.
# Both are commented out in the shipped .env files — uncomment and set
# before running deploy-launcher.sh, which refuses to run otherwise.
LAUNCHER_MANIFEST_DIGEST=sha256:<your launcher digest>
MPC_MANIFEST_DIGEST=sha256:<your mpc node digest>
MPC_CONTRACT_ID=v1.signer-prod.testnet # mainnet: v1.signer
NEAR_GENESIS_HASH=FWJ9kR6KFWoyMoNjpLXXGHeuiy7tEY6GmoFeCA5yuc6b # mainnet: EPnLgE7iEq9s7yTkos96M3cWymH5avBAPm3qx3NXqR8H

# Path of the user_config file
USER_CONFIG_FILE_PATH=user-config.toml

# CVM disk size. VCPU and MEMORY are NOT settable here — they're hardcoded
# in deploy-launcher.sh (8 vCPU / 64G) because those values are measured
# into the TDX attestation.
DISK=1000G
```

---

Based on: [Original Dstack deploy script](https://github.com/Dstack-TEE/dstack/blob/be9d0476a63e937eda4c13659547a25088393394/kms/dstack-app/deploy-to-vmm.sh)
