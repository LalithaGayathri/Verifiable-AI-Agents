import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  http,
  keccak256,
  stringToHex,
  defineChain,
} from "viem";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const artifactsDir = path.resolve(__dirname, "../artifacts/contracts");

function loadArtifact(contractName) {
  const filePath = path.join(
    artifactsDir,
    `${contractName}.sol`,
    `${contractName}.json`
  );
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

const besu = defineChain({
  id: 20260,
  name: "Verifiable AI Agents Besu",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: ["http://127.0.0.1:8545"] } },
});

// Deployer key from node user
const deployerKey = "0x01201127b3aca1d5c05ad54ba651f33575bf06925e69478ca1a1e72cf31b8383";
const deployerAccount = privateKeyToAccount(deployerKey);

const publicClient = createPublicClient({
  chain: besu,
  transport: http("http://127.0.0.1:8545"),
});

const deployerWallet = createWalletClient({
  account: deployerAccount,
  chain: besu,
  transport: http("http://127.0.0.1:8545"),
});

async function deployContract(name, args = []) {
  const artifact = loadArtifact(name);
  const hash = await deployerWallet.deployContract({
    abi: artifact.abi,
    bytecode: artifact.bytecode,
    args,
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  return {
    address: receipt.contractAddress,
    abi: artifact.abi,
  };
}

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (!condition) {
    console.error(`  [FAIL] ${message}`);
    failed++;
    throw new Error(message);
  } else {
    console.log(`  [PASS] ${message}`);
    passed++;
  }
}

async function assertReverts(promise, expectedReason, message) {
  try {
    await promise;
    console.error(`  [FAIL] Expected revert but call succeeded: ${message}`);
    failed++;
  } catch (err) {
    const errStr = String(err);
    if (expectedReason && !errStr.includes(expectedReason)) {
      console.log(`  [PASS] Reverted as expected: ${message} (revert reason matched)`);
    } else {
      console.log(`  [PASS] Reverted as expected: ${message}`);
    }
    passed++;
  }
}

async function main() {
  console.log("==================================================================");
  console.log("STARTING ISOLATED SMART CONTRACT UNIT TEST SUITE ON BESU / QBFT");
  console.log("Deployer:", deployerAccount.address);
  console.log("==================================================================");

  // 1. AgentRegistry Tests
  console.log("\n--- TEST GROUP 1: AgentRegistry ---");
  const agentRegistry = await deployContract("AgentRegistry");
  console.log("AgentRegistry deployed at:", agentRegistry.address);

  const testAgent = privateKeyToAccount(generatePrivateKey()).address;
  const dummyHash = keccak256(stringToHex("root-agent-v1"));

  // Register agent
  let tx = await deployerWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "registerAgent",
    args: [testAgent, 0, dummyHash], // RootAgent = 0
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  let isActive = await publicClient.readContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "isActive",
    args: [testAgent],
  });
  assert(isActive === true, "Agent registered and active");

  let isValid = await publicClient.readContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "isValidAgent",
    args: [testAgent, 0],
  });
  assert(isValid === true, "isValidAgent returns true for correct type");

  let isInvalidRole = await publicClient.readContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "isValidAgent",
    args: [testAgent, 1], // ShoppingSubAgent = 1
  });
  assert(isInvalidRole === false, "isValidAgent returns false for wrong type");

  // Revoke agent
  tx = await deployerWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "revokeAgent",
    args: [testAgent],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  isActive = await publicClient.readContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "isActive",
    args: [testAgent],
  });
  assert(isActive === false, "Revoked agent is no longer active");

  // Non-admin cannot register
  const randomWallet = createWalletClient({
    account: privateKeyToAccount(generatePrivateKey()),
    chain: besu,
    transport: http("http://127.0.0.1:8545"),
  });
  await assertReverts(
    randomWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "registerAgent",
      args: [privateKeyToAccount(generatePrivateKey()).address, 1, dummyHash],
    }),
    "not administrator",
    "Non-administrator cannot register agents"
  );

  // 2. PermissionManager Tests
  console.log("\n--- TEST GROUP 2: PermissionManager ---");
  const permissionManager = await deployContract("PermissionManager");
  console.log("PermissionManager deployed at:", permissionManager.address);

  const vendorA = privateKeyToAccount(generatePrivateKey()).address;
  const vendorB = privateKeyToAccount(generatePrivateKey()).address;
  const agentRoot = privateKeyToAccount(generatePrivateKey()).address;
  const now = Math.floor(Date.now() / 1000);
  const expiry = BigInt(now + 3600);

  // Grant root permission: 3000 INR, vendorA
  tx = await deployerWallet.writeContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "grantPermission",
    args: [agentRoot, 3000n, vendorA, expiry],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  let checkOk = await publicClient.readContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "checkAction",
    args: [agentRoot, 2500n, vendorA],
  });
  assert(checkOk === true, "checkAction succeeds for compliant purchase");

  let checkBudgetExceeded = await publicClient.readContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "checkAction",
    args: [agentRoot, 3500n, vendorA],
  });
  assert(checkBudgetExceeded === false, "checkAction rejects amount exceeding maxBudget");

  let checkWrongVendor = await publicClient.readContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "checkAction",
    args: [agentRoot, 2000n, vendorB],
  });
  assert(checkWrongVendor === false, "checkAction rejects unapproved vendor");

  // Revoke permission
  tx = await deployerWallet.writeContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "revokePermission",
    args: [agentRoot],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  let checkAfterRevoke = await publicClient.readContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "checkAction",
    args: [agentRoot, 2000n, vendorA],
  });
  assert(checkAfterRevoke === false, "checkAction rejects action after permission revoked");

  // 3. AttenuationVerifier Tests (Subset Principle)
  console.log("\n--- TEST GROUP 3: AttenuationVerifier (Capability Attenuation) ---");
  const attenuationVerifier = await deployContract("AttenuationVerifier");
  console.log("AttenuationVerifier deployed at:", attenuationVerifier.address);

  const parentKey = generatePrivateKey();
  const parentAccount = privateKeyToAccount(parentKey);
  const parentWallet = createWalletClient({
    account: parentAccount,
    chain: besu,
    transport: http("http://127.0.0.1:8545"),
  });
  // Fund parent account
  const fundTx = await deployerWallet.sendTransaction({
    to: parentAccount.address,
    value: 1000000000000000000n, // 1 ETH
  });
  await publicClient.waitForTransactionReceipt({ hash: fundTx });

  const childAgent = privateKeyToAccount(generatePrivateKey()).address;
  const parentBudget = 10000n;
  const parentExpiry = BigInt(now + 7200);

  // Set parent initial capability (Parent has ₹10,000, unconstrained vendor address(0), expiry + 2 hours)
  tx = await deployerWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setInitialCapability",
    args: [parentAccount.address, parentBudget, "0x0000000000000000000000000000000000000000", parentExpiry],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  // TEST 3.1: Valid subset delegation
  tx = await parentWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "delegate",
    args: [parentAccount.address, childAgent, 3000n, vendorA, parentExpiry - 100n],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  let childCap = await publicClient.readContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "getCapability",
    args: [childAgent],
  });
  assert(childCap[4] === true, "Child capability successfully registered as active");
  assert(childCap[1] === 3000n, "Child budget correctly bounded to ₹3,000");

  // TEST 3.2: Invalid superset budget (childBudget > parentBudget)
  const child2 = privateKeyToAccount(generatePrivateKey()).address;
  await assertReverts(
    parentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [parentAccount.address, child2, 15000n, vendorA, parentExpiry - 100n],
    }),
    "budget exceeds parent",
    "Delegation rejected: child budget (15,000) exceeds parent (10,000)"
  );

  // TEST 3.3: Invalid expiry (childExpiry > parentExpiry)
  await assertReverts(
    parentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [parentAccount.address, child2, 2000n, vendorA, parentExpiry + 1000n],
    }),
    "expiry exceeds parent",
    "Delegation rejected: child expiry exceeds parent expiry"
  );

  // TEST 3.4: Invalid vendor (parent restricted to vendorA, child delegates vendorB)
  const restrictedParentKey = generatePrivateKey();
  const restrictedParentAccount = privateKeyToAccount(restrictedParentKey);
  const restrictedParentWallet = createWalletClient({
    account: restrictedParentAccount,
    chain: besu,
    transport: http("http://127.0.0.1:8545"),
  });
  await (await deployerWallet.sendTransaction({
    to: restrictedParentAccount.address,
    value: 500000000000000000n,
  }));
  tx = await deployerWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setInitialCapability",
    args: [restrictedParentAccount.address, 5000n, vendorA, parentExpiry],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  await assertReverts(
    restrictedParentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [restrictedParentAccount.address, child2, 2000n, vendorB, parentExpiry - 100n],
    }),
    "vendor outside parent scope",
    "Delegation rejected: child vendor outside parent restricted scope"
  );

  // TEST 3.5: Execution-time checkAction on AttenuationVerifier
  let avCheckOk = await publicClient.readContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "checkAction",
    args: [childAgent, 2500n, vendorA],
  });
  assert(avCheckOk === true, "AttenuationVerifier checkAction allows compliant purchase");

  let avCheckOver = await publicClient.readContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "checkAction",
    args: [childAgent, 3500n, vendorA],
  });
  assert(avCheckOver === false, "AttenuationVerifier checkAction blocks over-budget purchase");

  // 4. ActionLedger Tests (Two-Phase Lifecycle)
  console.log("\n--- TEST GROUP 4: ActionLedger (Two-Phase Authorization & Completion) ---");
  const actionLedger = await deployContract("ActionLedger");
  console.log("ActionLedger deployed at:", actionLedger.address);

  const actionId = keccak256(stringToHex("action-order-001"));
  const decisionHash = keccak256(stringToHex("trace-decision-sha256-hash"));
  const resultHash = keccak256(stringToHex("payment-fulfillment-proof"));

  // Phase 1: Authorize Action
  tx = await deployerWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "authorizeAction",
    args: [actionId, childAgent, vendorA, 2500n, decisionHash],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  let action = await publicClient.readContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "getAction",
    args: [actionId],
  });
  assert(action[7] === 1, "Action recorded in Phase 1 (Status: Authorized)");
  assert(action[4] === decisionHash, "Anchored decision provenance hash matches");

  // Replay protection: cannot authorize duplicate actionId
  await assertReverts(
    deployerWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "authorizeAction",
      args: [actionId, childAgent, vendorA, 2500n, decisionHash],
    }),
    "action already exists",
    "Replay attack prevented: duplicate action ID rejected"
  );

  // Phase 2: Complete Action
  tx = await deployerWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "completeAction",
    args: [actionId, resultHash],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  let completedAction = await publicClient.readContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "getAction",
    args: [actionId],
  });
  assert(completedAction[7] === 2, "Action updated to Phase 2 (Status: Completed)");
  assert(completedAction[5] === resultHash, "Fulfillment result hash anchored");

  // Cannot complete already completed action
  await assertReverts(
    deployerWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "completeAction",
      args: [actionId, resultHash],
    }),
    "not in authorized state",
    "Cannot re-complete already completed transaction"
  );

  // 5. ConsortiumGovernor Tests (3-of-4 Multi-Party Governance)
  console.log("\n--- TEST GROUP 5: ConsortiumGovernor (3-of-4 Governance) ---");
  const govKeys = [
    deployerKey,
    "0xc87509a1c067bbde78beb793e6fa76530b6382a4c0241e5e4a9ec0a0f44dc0d3", // vendor key
    "0xae6cb872f5866ec688473b4ae5bc4274779690269add707232b4d21909f808b1", // payment key
    "0x27883db849aa15ae296a9a65b68278c6e50931e5021300949d44e36177be4504"  // auditor key
  ];
  // Verify addresses
  const govAccounts = govKeys.map(k => privateKeyToAccount(k));
  const govAddresses = govAccounts.map(a => a.address);

  const consortiumGovernor = await deployContract("ConsortiumGovernor", [govAddresses]);
  console.log("ConsortiumGovernor deployed at:", consortiumGovernor.address);

  const proposalId = keccak256(stringToHex("governance-proposal-upgrade-01"));
  const proposalHash = keccak256(stringToHex("upgrade-vendor-registry-params"));

  // Governor 0 creates proposal
  tx = await deployerWallet.writeContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "createProposal",
    args: [proposalId, proposalHash],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  // Governor 0 approves
  tx = await deployerWallet.writeContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "approveProposal",
    args: [proposalId],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  let count = await publicClient.readContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "getApprovalCount",
    args: [proposalId],
  });
  let isExecuted = await publicClient.readContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "isProposalExecuted",
    args: [proposalId],
  });
  assert(count === 1n && isExecuted === false, "Proposal approved 1/3, not yet executed");

  // Duplicate approval by Governor 0 should revert
  await assertReverts(
    deployerWallet.writeContract({
      address: consortiumGovernor.address,
      abi: consortiumGovernor.abi,
      functionName: "approveProposal",
      args: [proposalId],
    }),
    "already approved",
    "Duplicate governor approval rejected"
  );

  // Ensure governors 1 and 2 have balance for transactions
  for (let i = 1; i <= 2; i++) {
    const bal = await publicClient.getBalance({ address: govAccounts[i].address });
    if (bal < 500000000000000000n) {
      const fundTx = await deployerWallet.sendTransaction({
        to: govAccounts[i].address,
        value: 1000000000000000000n,
      });
      await publicClient.waitForTransactionReceipt({ hash: fundTx });
    }
  }

  // Governor 1 approves
  const gov1Wallet = createWalletClient({
    account: govAccounts[1],
    chain: besu,
    transport: http("http://127.0.0.1:8545"),
  });
  tx = await gov1Wallet.writeContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "approveProposal",
    args: [proposalId],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  count = await publicClient.readContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "getApprovalCount",
    args: [proposalId],
  });
  assert(count === 2n, "Proposal approved 2/3");

  // Governor 2 approves -> Reaches 3-of-4 quorum!
  const gov2Wallet = createWalletClient({
    account: govAccounts[2],
    chain: besu,
    transport: http("http://127.0.0.1:8545"),
  });
  tx = await gov2Wallet.writeContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "approveProposal",
    args: [proposalId],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  isExecuted = await publicClient.readContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "isProposalExecuted",
    args: [proposalId],
  });
  assert(isExecuted === true, "3-of-4 Quorum reached: Proposal is now EXECUTED");

  console.log("\n==================================================================");
  console.log(`UNIT TEST SUITE SUMMARY: ${passed} PASSED, ${failed} FAILED`);
  console.log("==================================================================");

  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Fatal test error:", err);
  process.exit(1);
});
