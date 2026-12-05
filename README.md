# Verifiable AI Agent Execution Framework

A cryptographically anchored, capability-attenuated execution framework for autonomous multi-agent procurement on Ethereum Virtual Machine (EVM) blockchains.

---

## 1. Project Overview

The framework resolves the delegation accountability and security gap in autonomous multi-agent systems. When an autonomous enterprise workflow decomposes high-level purchasing tasks across specialized agents (Root Agent, Shopping Sub-Agent, and Vendor Agents), centralized execution logs can be manipulated and rogue sub-agents can exceed delegated authority.

This framework provides:
- **On-Chain Capability Attenuation:** Mathematically bounds spending, action types, vendor whitelists, and expiry windows via smart contracts (`AttenuationVerifier.sol`).
- **Cryptographic Role Signatures:** Binds authorizations using EIP-712 structured data signatures, preventing agent impersonation and replay attacks.
- **Two-Phase Action Lifecycle:** Separates pre-execution authorization from post-execution completion in `ActionLedger.sol`, guaranteeing zero settlement on unconfirmed actions.
- **Authenticated Provenance:** Encrypts off-chain reasoning traces under AES-256-GCM and anchors SHA-256 commitments to the ledger for independent post-execution auditing.
- **Fail-Closed Availability & Recovery:** Enforces idempotent settlement and process restart recovery.

---

## 2. System Architecture

```text
├── backend/                        # FastAPI backend application & agent core
│   ├── main.py                     # API router & static frontend server
│   ├── orchestrator.py             # 10-step autonomous procurement workflow
│   ├── blockchain.py               # Web3 service layer interfacing with EVM
│   ├── crypto_signer.py            # EIP-712 signing & role identity manager
│   ├── negotiation.py              # Vendor negotiation with confidentiality boundaries
│   ├── policy.py                   # Formal 17-dimensional capability attenuation model
│   ├── provenance.py               # Off-chain reasoning envelope serialization
│   ├── security.py                 # AES-256-GCM encryption & scoped data store
│   ├── verifier.py                 # Independent cryptographic provenance auditor
│   ├── static/                     # Web dashboard frontend (HTML5/CSS3/JS)
│   │   └── index.html              # Interactive dashboard UI
│   ├── prompts/                    # System prompts for Root, Sub-Agent, and Vendors
│   ├── deployments.json            # Live consortium contract addresses (Besu 20260)
│   ├── deployments_isolated.json   # Isolated test EVM addresses (Hardhat 31337)
│   ├── test_phase3_integration.py  # Phase 3 integration regression tests (20 tests)
│   ├── test_phase4_security_verification.py # Phase 4 security tests (25 tests)
│   ├── test_phase5_live_integration.py     # Phase 5 live RPC integration tests (15 tests)
│   └── test_root_agent.py          # Root Agent prompt & delegation smoke test
├── contracts/                      # Hardened Solidity smart contracts & tests
│   ├── contracts/                  # Solidity source code
│   │   ├── ActionLedger.sol        # Two-phase authorization & completion ledger
│   │   ├── AgentRegistry.sol       # Cryptographic agent identity & role registry
│   │   ├── AttenuationVerifier.sol # Grant-time attenuation & budget reservation
│   │   ├── ConsortiumGovernor.sol  # 3-of-4 consortium governance
│   │   └── PermissionManager.sol   # Execution-time active permission validator
│   ├── artifacts/contracts/        # Compiled contract ABIs required by backend
│   ├── scripts/                    # Deployment & verification runners
│   │   ├── deploy-besu-hardened.mjs # Deployment script for Besu consortium
│   │   ├── deploy-canonical.mjs    # Canonical multi-contract deployment
│   │   ├── deploy-isolated-evm.mjs # Deployment script for isolated Hardhat EVM
│   │   ├── run-phase1-full.py      # Phase 1 capability suite (42 tests)
│   │   ├── run-phase6c-full.py     # Phase 6C full E2E & failure suite (11 tests)
│   │   └── run_step2_verification.py # Comprehensive live system verification
│   ├── test/                       # Solidity contract test suites
│   │   └── test-hardened-contracts.mjs # Hardhat contract test suite
│   ├── hardhat.config.ts           # Hardhat network configuration
│   ├── package.json                # Node/Hardhat dependency manifest
│   └── tsconfig.json               # TypeScript compiler configuration
├── besu-network/                   # Hyperledger Besu consortium configuration
│   ├── docker-compose.yml          # 4-node QBFT validator cluster definition
│   ├── qbftConfigFile.json         # Consensus parameters & validator genesis config
│   ├── static-nodes.json           # Node discovery configuration
│   └── config/
│       └── genesis.json            # Network genesis block configuration
├── requirements.txt                # Python backend dependencies
├── .env.example                    # Configuration template with placeholder values
├── .gitignore                      # Git exclusion rules
├── start_demo.bat                  # One-click Windows demo launcher
├── start_demo.ps1                  # One-click PowerShell demo launcher
├── test_all_nodes.py               # Read-only health monitor for all 4 Besu nodes
└── test_rpc.py                     # Quick JSON-RPC connectivity check
```

---

## 3. Ollama Setup and Local Model Configuration

The framework utilizes local LLM inference to preserve corporate privacy:

1. **Install Ollama:**
   Download and install Ollama from [ollama.com](https://ollama.com).

2. **Pull the Required Model:**
   ```bash
   ollama pull qwen2.5:1.5b
   ```

3. **Verify Ollama is Running:**
   ```bash
   curl http://127.0.0.1:11434/api/tags
   ```

4. **Deterministic Fallback Mode:**
   The backend orchestrator supports `use_live_llm=False` (default in benchmarking), which uses reproducible price discovery matching the empirical distribution of model outputs. This allows running benchmarks without host GPU/CPU resource contention against blockchain validators.

---

## 4. Hyperledger Besu 4-Validator QBFT Network Setup

The consortium blockchain is a private, permissioned Hyperledger Besu cluster operating Istanbul/QBFT consensus across 4 validator nodes:

- **Node 1 (User Platform):** `http://127.0.0.1:8545`
- **Node 2 (Vendor Entity):** `http://127.0.0.1:8546`
- **Node 3 (Payment Provider):** `http://127.0.0.1:8547`
- **Node 4 (Independent Auditor):** `http://127.0.0.1:8548`
- **Chain ID:** `20260`

### Starting the Consortium Network

```bash
cd besu-network
docker-compose up -d
cd ..
```

### Verifying Network Health

```bash
python test_all_nodes.py
```
Expected output: All 4 nodes report healthy block production and matching block heights.

---

## 5. Smart Contract Compilation & Deployment

### 5.1 Install Node Dependencies

```bash
cd contracts
npm install
cd ..
```

### 5.2 Deploying to Isolated Hardhat EVM (Port 8598, Chain ID 31337)

```bash
# Terminal 1: Start isolated Hardhat EVM
cd contracts
npx hardhat node --port 8598 --hostname 127.0.0.1

# Terminal 2: Deploy contracts
node contracts/scripts/deploy-isolated-evm.mjs
```
The deployment addresses are automatically written to `backend/deployments_isolated.json`.

### 5.3 Deploying to Live Besu Consortium (Port 8545, Chain ID 20260)

```bash
node contracts/scripts/deploy-besu-hardened.mjs
```
The deployment addresses are automatically written to `backend/deployments.json`.

---

## 6. Backend Setup & Execution

### 6.1 Python Virtual Environment

```bash
# Recommended: Python 3.11+
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 6.2 Running the Backend

**Against Isolated Hardhat EVM:**
```bash
RPC_URL=http://127.0.0.1:8598 DEPLOYMENTS_FILE=backend/deployments_isolated.json python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

**Against Live Besu Consortium:**
```bash
RPC_URL=http://127.0.0.1:8545 DEPLOYMENTS_FILE=backend/deployments.json python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

---

## 7. Frontend Dashboard Access

Once the backend is running, open your web browser and navigate to:

```text
http://127.0.0.1:8000
```

The interactive dashboard provides:
- Live network connectivity and block height indicators.
- Multi-agent procurement simulation panel.
- On-chain transaction receipts (Delegation, Authorization, Completion).
- Off-chain reasoning trace viewer and cryptographic provenance auditor.

---

## 8. Environment Variable Configuration

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Key configuration parameters:
- `API_ACCESS_KEY`: Bearer key for standard agent endpoints (`demo-api-key-cs6666`).
- `ADMIN_API_KEY`: Key for governance operations (`admin-secret-key-cs6666`).
- `RPC_URL`: JSON-RPC URL of the target blockchain node.
- `DEPLOYMENTS_FILE`: Path to deployment metadata (`backend/deployments.json` or `backend/deployments_isolated.json`).
- `USE_LIVE_LLM`: Set to `true` for live Ollama inference or `false` for deterministic fallback.

---

## 9. Running the Autonomous Procurement Workflow

### 9.1 Via Web UI
Click the **"Execute Autonomous Procurement"** button on `http://127.0.0.1:8000`.

### 9.2 Via REST API
```bash
curl -X POST http://127.0.0.1:8000/api/procurement/run \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-api-key-cs6666" \
  -d '{"prompt": "Purchase one laptop with at least 16 GB RAM and 512 GB SSD, from an approved vendor, within a maximum budget of ₹50,000.", "budget": 50000}'
```

### 9.3 Via Standalone Verification Runner
```bash
python contracts/scripts/run_step2_verification.py
```
This automated runner executes the full 10-step lifecycle, verifies on-chain transaction finality, conducts independent provenance verification, executes a negative unauthorized-purchase test, and verifies double-settlement prevention.

---

## 10. Executing the Test Suites

### 10.1 Full Regression Suite (113 Tests)

```bash
# 1. Phase 1 Formal Capability Model & Boundaries (42 tests)
python contracts/scripts/run-phase1-full.py

# 2. Phase 6C E2E Workflow & 9 Failure-Condition Checks (11 tests)
python contracts/scripts/run-phase6c-full.py

# 3. Backend Integration, Security, and Live RPC Suites (60 tests)
python -m pytest backend/test_phase3_integration.py backend/test_phase4_security_verification.py backend/test_phase5_live_integration.py -v
```

### 10.2 Solidity Smart Contract Unit Tests

```bash
cd contracts
node test/test-hardened-contracts.mjs
cd ..
```
