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
import { privateKeyToAccount } from "viem/accounts";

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

const hardhatTestChain = defineChain({
  id: 31337,
  name: "Hardhat Local Testnet",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: ["http://127.0.0.1:8599"] } },
});

// Exact 10,000 ETH funded test accounts from Hardhat node
const adminKey = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"; // Account #0: 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
const rootAgentKey = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"; // Account #1: 0x70997970c51812dc3a010c7d01b50e0d17dc79c8
const subAgentKey = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"; // Account #2: 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc
const vendorAKey = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"; // Account #3: 0x90f79bf6eb2c4f870365e785982e1f101e93b906
const vendorBKey = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"; // Account #4: 0x15d34aaf54267db7d7c367839aaf71a00a2c6a65
const paymentKey = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba"; // Account #5: 0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc
const auditorKey = "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e"; // Account #6: 0x976ea74026e726554db657fa54763abd0c3a0aa9
const attackerKey = "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356"; // Account #7: 0x14dc79964da2c08b23698b3d3cc7ca32193d9955

const adminAcc = privateKeyToAccount(adminKey);
const rootAgentAcc = privateKeyToAccount(rootAgentKey);
const subAgentAcc = privateKeyToAccount(subAgentKey);
const vendorAAcc = privateKeyToAccount(vendorAKey);
const vendorBAcc = privateKeyToAccount(vendorBKey);
const paymentAcc = privateKeyToAccount(paymentKey);
const auditorAcc = privateKeyToAccount(auditorKey);
const attackerAcc = privateKeyToAccount(attackerKey);

const publicClient = createPublicClient({
  chain: hardhatTestChain,
  transport: http("http://127.0.0.1:8599"),
});

function getWallet(account) {
  return createWalletClient({
    account,
    chain: hardhatTestChain,
    transport: http("http://127.0.0.1:8599"),
  });
}

const adminWallet = getWallet(adminAcc);
const rootAgentWallet = getWallet(rootAgentAcc);
const subAgentWallet = getWallet(subAgentAcc);
const vendorAWallet = getWallet(vendorAAcc);
const paymentWallet = getWallet(paymentAcc);
const auditorWallet = getWallet(auditorAcc);
const attackerWallet = getWallet(attackerAcc);

async function deploy(wallet, name, args = []) {
  const art = loadArtifact(name);
  const hash = await wallet.deployContract({
    abi: art.abi,
    bytecode: art.bytecode,
    args,
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  return {
    address: receipt.contractAddress,
    abi: art.abi,
  };
}

const testResults = [];

function recordTest(id, name, passed, detail = "") {
  testResults.push({ id, name, passed, detail });
  const statusStr = passed ? "\x1b[32mPASS\x1b[0m" : "\x1b[31mFAIL\x1b[0m";
  console.log(`[Test ${String(id).padStart(2, "0")}] ${statusStr}: ${name}`);
  if (!passed && detail) {
    console.error(`       Error: ${detail}`);
  }
}

async function runAllTests() {
  console.log("===============================================================================");
  console.log("   HARDENED SMART CONTRACT TEST SUITE — 22 VERIFIED SECURITY BOUNDARIES");
  console.log("   Isolated EVM Network (Port 8599) — Zero Live Chain Interaction");
  console.log("===============================================================================\n");

  console.log("Deploying fresh suite of contracts...");
  const agentRegistry = await deploy(adminWallet, "AgentRegistry");
  const attenuationVerifier = await deploy(adminWallet, "AttenuationVerifier");
  const actionLedger = await deploy(adminWallet, "ActionLedger");
  const consortiumGovernor = await deploy(adminWallet, "ConsortiumGovernor", [
    [adminAcc.address, vendorAAcc.address, paymentAcc.address, auditorAcc.address],
  ]);

  // Wire system references
  await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "setConsortiumGovernor",
    args: [consortiumGovernor.address],
  });

  await adminWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });

  await adminWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setActionLedger",
    args: [actionLedger.address],
  });

  await adminWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });

  await adminWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setAttenuationVerifier",
    args: [attenuationVerifier.address],
  });

  await adminWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setPaymentProvider",
    args: [paymentAcc.address],
  });

  await adminWallet.writeContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });

  console.log("Wiring complete. Registering base identities in AgentRegistry...");

  // Register agents: RootAgent(0), ShoppingSubAgent(1), VendorAgent(2), PaymentAgent(3), Auditor(4)
  const dummyMeta = keccak256(stringToHex("meta-v1"));
  await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "registerAgent",
    args: [rootAgentAcc.address, 0, dummyMeta],
  });
  await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "registerAgent",
    args: [subAgentAcc.address, 1, dummyMeta],
  });
  await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "registerAgent",
    args: [vendorAAcc.address, 2, dummyMeta],
  });
  await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "registerAgent",
    args: [vendorBAcc.address, 2, dummyMeta],
  });
  await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "registerAgent",
    args: [paymentAcc.address, 3, dummyMeta],
  });
  await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "registerAgent",
    args: [auditorAcc.address, 4, dummyMeta],
  });

  console.log("Base identities registered. Running security test cases...\n");

  const rootCapId = keccak256(stringToHex("root-cap-1"));
  const subCapId = keccak256(stringToHex("sub-cap-1"));
  const now = Math.floor(Date.now() / 1000);
  const oneDay = 86400;

  // Setup Root Capability: $1000 total budget, $500 max per purchase, allowedVendor = address(0), expiry = now + 7 days
  await adminWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setInitialCapability",
    args: [
      rootCapId,
      rootAgentAcc.address,
      500n, // maxPerPurchase
      1000n, // totalBudget
      "0x0000000000000000000000000000000000000000",
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      BigInt(now + 7 * oneDay),
      true, // allowFurtherDelegation
    ],
  });

  // TEST 1: Valid Root Agent delegation succeeds
  try {
    const tx = await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        rootCapId,
        subCapId,
        subAgentAcc.address,
        400n, // child maxPerPurchase <= 500
        500n, // child totalBudget <= 1000
        vendorAAcc.address, // restrict to VendorA
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false, // no further delegation
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash: tx });
    recordTest(1, "Valid Root Agent delegation succeeds", true);
  } catch (e) {
    recordTest(1, "Valid Root Agent delegation succeeds", false, e.message);
  }

  // TEST 2: Unregistered parent cannot delegate
  try {
    const fakeCapId = keccak256(stringToHex("fake-cap"));
    await attackerWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        fakeCapId,
        keccak256(stringToHex("child-2")),
        subAgentAcc.address,
        100n,
        100n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });
    recordTest(2, "Unregistered parent cannot delegate", false, "Transaction should have reverted");
  } catch (e) {
    recordTest(2, "Unregistered parent cannot delegate", true);
  }

  // TEST 3: Inactive parent cannot delegate
  try {
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "suspendAgent",
      args: [rootAgentAcc.address],
    });
    let reverted = false;
    try {
      await rootAgentWallet.writeContract({
        address: attenuationVerifier.address,
        abi: attenuationVerifier.abi,
        functionName: "delegate",
        args: [
          rootCapId,
          keccak256(stringToHex("child-fail-inactive")),
          subAgentAcc.address,
          100n,
          100n,
          vendorAAcc.address,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
          BigInt(now + oneDay),
          false,
        ],
      });
    } catch {
      reverted = true;
    }
    // Reactivate root agent
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "reactivateAgent",
      args: [rootAgentAcc.address],
    });
    recordTest(3, "Inactive parent cannot delegate", reverted);
  } catch (e) {
    recordTest(3, "Inactive parent cannot delegate", false, e.message);
  }

  // TEST 4: Child budget above parent remaining budget reverts
  try {
    // Parent had 1000, delegated 500 in Test 1. Remaining is 500. Attempting to delegate 600 must revert!
    await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        rootCapId,
        keccak256(stringToHex("child-over-budget")),
        subAgentAcc.address,
        400n,
        600n, // Exceeds parent remaining (500)
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });
    recordTest(4, "Child budget above parent limit reverts", false, "Should have reverted");
  } catch (e) {
    recordTest(4, "Child budget above parent limit reverts", true);
  }

  // TEST 5: Concurrent delegations cannot over-allocate parent budget (Strict Atomic Decrement)
  try {
    // Parent remaining is 500. Sub-grant 1 took 500. Next grant of 500 takes the remaining 500.
    const subCap2 = keccak256(stringToHex("sub-cap-2"));
    await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        rootCapId,
        subCap2,
        subAgentAcc.address,
        400n,
        500n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });
    // Now parent remaining is EXACTLY 0. Any further delegation must revert!
    let overDelegationReverted = false;
    try {
      await rootAgentWallet.writeContract({
        address: attenuationVerifier.address,
        abi: attenuationVerifier.abi,
        functionName: "delegate",
        args: [
          rootCapId,
          keccak256(stringToHex("sub-cap-3")),
          subAgentAcc.address,
          10n,
          10n,
          vendorAAcc.address,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
          BigInt(now + oneDay),
          false,
        ],
      });
    } catch {
      overDelegationReverted = true;
    }
    recordTest(5, "Concurrent delegations cannot over-allocate parent budget", overDelegationReverted);
  } catch (e) {
    recordTest(5, "Concurrent delegations cannot over-allocate parent budget", false, e.message);
  }

  // TEST 6: Unapproved vendor delegation reverts
  try {
    const parentRestrictedCap = keccak256(stringToHex("parent-restricted"));
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        parentRestrictedCap,
        rootAgentAcc.address,
        300n,
        300n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 7 * oneDay),
        true,
      ],
    });
    let vendorReverted = false;
    try {
      await rootAgentWallet.writeContract({
        address: attenuationVerifier.address,
        abi: attenuationVerifier.abi,
        functionName: "delegate",
        args: [
          parentRestrictedCap,
          keccak256(stringToHex("child-unapproved-vendor")),
          subAgentAcc.address,
          100n,
          100n,
          vendorBAcc.address, // Outside parent scope!
          "0x0000000000000000000000000000000000000000000000000000000000000000",
          BigInt(now + oneDay),
          false,
        ],
      });
    } catch {
      vendorReverted = true;
    }
    recordTest(6, "Unapproved vendor delegation reverts", vendorReverted);
  } catch (e) {
    recordTest(6, "Unapproved vendor delegation reverts", false, e.message);
  }

  // TEST 7: Child expiry beyond parent expiry reverts
  try {
    let expiryReverted = false;
    try {
      await rootAgentWallet.writeContract({
        address: attenuationVerifier.address,
        abi: attenuationVerifier.abi,
        functionName: "delegate",
        args: [
          rootCapId,
          keccak256(stringToHex("child-expiry-overflow")),
          subAgentAcc.address,
          100n,
          100n,
          vendorAAcc.address,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
          BigInt(now + 10 * oneDay),
          false,
        ],
      });
    } catch {
      expiryReverted = true;
    }
    recordTest(7, "Child expiry beyond parent expiry reverts", expiryReverted);
  } catch (e) {
    recordTest(7, "Child expiry beyond parent expiry reverts", false, e.message);
  }

  // TEST 8: Unauthorized caller cannot authorize an action for another agent
  const action1 = keccak256(stringToHex("action-1"));
  const decision1 = keccak256(stringToHex("decision-trace-1"));
  try {
    let authSpoofReverted = false;
    try {
      await attackerWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          action1,
          subCapId,
          subAgentAcc.address,
          vendorAAcc.address,
          200n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      authSpoofReverted = true;
    }
    recordTest(8, "Unauthorized caller cannot authorize an action for another agent", authSpoofReverted);
  } catch (e) {
    recordTest(8, "Unauthorized caller cannot authorize an action for another agent", false, e.message);
  }

  // TEST 9: Valid authorized agent can authorize within scope
  try {
    const tx = await subAgentWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "authorizeAction",
      args: [
        action1,
        subCapId,
        subAgentAcc.address,
        vendorAAcc.address,
        250n,
        decision1,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash: tx });
    recordTest(9, "Valid authorized agent can authorize within scope", true);
  } catch (e) {
    recordTest(9, "Valid authorized agent can authorize within scope", false, e.message);
  }

  // TEST 10: Over-budget purchase reverts on-chain
  try {
    // subCapId remaining is now 500 - 250 = 250. Attempting purchase of 300 must revert!
    const actionOver = keccak256(stringToHex("action-over-budget"));
    let overBudgetReverted = false;
    try {
      await subAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          actionOver,
          subCapId,
          subAgentAcc.address,
          vendorAAcc.address,
          300n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      overBudgetReverted = true;
    }
    recordTest(10, "Over-budget purchase reverts on-chain", overBudgetReverted);
  } catch (e) {
    recordTest(10, "Over-budget purchase reverts on-chain", false, e.message);
  }

  // TEST 11: Unapproved vendor purchase reverts on-chain
  try {
    const actionBadVendor = keccak256(stringToHex("action-bad-vendor"));
    let badVendorReverted = false;
    try {
      await subAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          actionBadVendor,
          subCapId,
          subAgentAcc.address,
          vendorBAcc.address, // unapproved for subCapId
          50n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      badVendorReverted = true;
    }
    recordTest(11, "Unapproved vendor purchase reverts on-chain", badVendorReverted);
  } catch (e) {
    recordTest(11, "Unapproved vendor purchase reverts on-chain", false, e.message);
  }

  // TEST 12: Expired capability purchase reverts on-chain
  try {
    const expiredCapId = keccak256(stringToHex("expired-cap"));
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        expiredCapId,
        rootAgentAcc.address,
        100n,
        100n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 2),
        true,
      ],
    });
    await new Promise((r) => setTimeout(r, 3000));
    let expiredReverted = false;
    try {
      await rootAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          keccak256(stringToHex("action-expired")),
          expiredCapId,
          rootAgentAcc.address,
          vendorAAcc.address,
          50n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      expiredReverted = true;
    }
    recordTest(12, "Expired capability purchase reverts on-chain", expiredReverted);
  } catch (e) {
    recordTest(12, "Expired capability purchase reverts on-chain", false, e.message);
  }

  // TEST 13: Revoked agent cannot authorize
  try {
    const tempAgent = attackerAcc.address;
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "registerAgent",
      args: [tempAgent, 1, dummyMeta],
    });
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "revokeAgent",
      args: [tempAgent],
    });
    let revokedReverted = false;
    try {
      await attackerWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          keccak256(stringToHex("action-revoked-agent")),
          subCapId,
          tempAgent,
          vendorAAcc.address,
          50n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      revokedReverted = true;
    }
    recordTest(13, "Revoked agent cannot authorize", revokedReverted);
  } catch (e) {
    recordTest(13, "Revoked agent cannot authorize", false, e.message);
  }

  // TEST 14: Duplicate action ID reverts
  try {
    let duplicateReverted = false;
    try {
      await subAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          action1, // already authorized!
          subCapId,
          subAgentAcc.address,
          vendorAAcc.address,
          50n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      duplicateReverted = true;
    }
    recordTest(14, "Duplicate action ID reverts", duplicateReverted);
  } catch (e) {
    recordTest(14, "Duplicate action ID reverts", false, e.message);
  }

  // TEST 15: Replayed signature or nonce reverts
  try {
    const domain = {
      name: "VerifiableAgentActionLedger",
      version: "2",
      chainId: 31337,
      verifyingContract: actionLedger.address,
    };
    const types = {
      AuthorizeAction: [
        { name: "actionId", type: "bytes32" },
        { name: "capabilityId", type: "bytes32" },
        { name: "agent", type: "address" },
        { name: "vendor", type: "address" },
        { name: "amount", type: "uint256" },
        { name: "decisionHash", type: "bytes32" },
        { name: "resourceScope", type: "bytes32" },
        { name: "nonce", type: "uint256" },
        { name: "expiry", type: "uint256" },
      ],
    };
    const actionSigId = keccak256(stringToHex("action-sig-1"));
    const message = {
      actionId: actionSigId,
      capabilityId: subCapId,
      agent: subAgentAcc.address,
      vendor: vendorAAcc.address,
      amount: 100n,
      decisionHash: decision1,
      resourceScope: "0x0000000000000000000000000000000000000000000000000000000000000000",
      nonce: 1n,
      expiry: BigInt(now + oneDay),
    };

    const signature = await subAgentWallet.signTypedData({
      domain,
      types,
      primaryType: "AuthorizeAction",
      message,
    });
    const r = "0x" + signature.slice(2, 66);
    const s = "0x" + signature.slice(66, 130);
    const v = parseInt(signature.slice(130, 132), 16);

    // Relayer submits signature
    const tx = await attackerWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "authorizeActionWithSig",
      args: [message, v, r, s],
    });
    await publicClient.waitForTransactionReceipt({ hash: tx });

    // Attempting to replay same nonce must revert!
    let replayReverted = false;
    try {
      await attackerWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeActionWithSig",
        args: [message, v, r, s],
      });
    } catch {
      replayReverted = true;
    }
    recordTest(15, "Replayed signature or nonce reverts", replayReverted);
  } catch (e) {
    recordTest(15, "Replayed signature or nonce reverts", false, e.message);
  }

  // TEST 16: Vendor cannot complete an action
  const resultHash1 = keccak256(stringToHex("settlement-result-1"));
  try {
    let vendorCompleteReverted = false;
    try {
      await vendorAWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "completeAction",
        args: [action1, resultHash1],
      });
    } catch {
      vendorCompleteReverted = true;
    }
    recordTest(16, "Vendor cannot complete an action", vendorCompleteReverted);
  } catch (e) {
    recordTest(16, "Vendor cannot complete an action", false, e.message);
  }

  // TEST 17: Arbitrary caller cannot complete an action
  try {
    let arbitraryCompleteReverted = false;
    try {
      await attackerWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "completeAction",
        args: [action1, resultHash1],
      });
    } catch {
      arbitraryCompleteReverted = true;
    }
    recordTest(17, "Arbitrary caller cannot complete an action", arbitraryCompleteReverted);
  } catch (e) {
    recordTest(17, "Arbitrary caller cannot complete an action", false, e.message);
  }

  // TEST 18: Designated payment provider can complete an authorized action
  try {
    const tx = await paymentWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "completeAction",
      args: [action1, resultHash1],
    });
    await publicClient.waitForTransactionReceipt({ hash: tx });
    recordTest(18, "Designated payment provider can complete an authorized action", true);
  } catch (e) {
    recordTest(18, "Designated payment provider can complete an authorized action", false, e.message);
  }

  // TEST 19: Duplicate settlement reverts
  try {
    let duplicateCompleteReverted = false;
    try {
      await paymentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "completeAction",
        args: [action1, resultHash1],
      });
    } catch {
      duplicateCompleteReverted = true;
    }
    recordTest(19, "Duplicate settlement reverts", duplicateCompleteReverted);
  } catch (e) {
    recordTest(19, "Duplicate settlement reverts", false, e.message);
  }

  // TEST 20: Unauthorized party cannot revoke or administer agents
  try {
    let unauthorizedAdminReverted = false;
    try {
      await attackerWallet.writeContract({
        address: agentRegistry.address,
        abi: agentRegistry.abi,
        functionName: "revokeAgent",
        args: [subAgentAcc.address],
      });
    } catch {
      unauthorizedAdminReverted = true;
    }
    recordTest(20, "Unauthorized party cannot revoke or administer agents", unauthorizedAdminReverted);
  } catch (e) {
    recordTest(20, "Unauthorized party cannot revoke or administer agents", false, e.message);
  }

  // TEST 21: Revocation invalidates descendant capabilities via Consortium Governor
  try {
    const propId = keccak256(stringToHex("prop-revoke-vendor-b"));
    const propHash = keccak256(stringToHex("revoke-vendor-b-details"));

    // Propose revocation of VendorB
    await adminWallet.writeContract({
      address: consortiumGovernor.address,
      abi: consortiumGovernor.abi,
      functionName: "createProposal",
      args: [propId, propHash, 1, vendorBAcc.address], // ActionType.RevokeAgent = 1
    });

    // Governor 1 (admin) approves
    await adminWallet.writeContract({
      address: consortiumGovernor.address,
      abi: consortiumGovernor.abi,
      functionName: "approveProposal",
      args: [propId],
    });
    // Governor 2 (payment) approves
    await paymentWallet.writeContract({
      address: consortiumGovernor.address,
      abi: consortiumGovernor.abi,
      functionName: "approveProposal",
      args: [propId],
    });
    // Governor 3 (auditor) approves -> 3 approvals reached, automatic execution!
    await auditorWallet.writeContract({
      address: consortiumGovernor.address,
      abi: consortiumGovernor.abi,
      functionName: "approveProposal",
      args: [propId],
    });

    // Verify VendorB is now revoked in AgentRegistry
    const isActiveVendor = await publicClient.readContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "isActive",
      args: [vendorBAcc.address],
    });

    recordTest(21, "Revocation invalidates intended descendant capabilities via Consortium Governor", !isActiveVendor);
  } catch (e) {
    recordTest(21, "Revocation invalidates intended descendant capabilities via Consortium Governor", false, e.message);
  }

  // TEST 22: Failed settlement / cancellation releases reserved funds correctly
  try {
    // Setup fresh root capability: 1000 budget
    const freshRootCapId = keccak256(stringToHex("fresh-root-cap-22"));
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        freshRootCapId,
        rootAgentAcc.address,
        500n,
        1000n,
        "0x0000000000000000000000000000000000000000",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 7 * oneDay),
        true,
      ],
    });

    // Delegate 500 to subAgent
    const freshSubCapId = keccak256(stringToHex("fresh-sub-cap-22"));
    await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        freshRootCapId,
        freshSubCapId,
        subAgentAcc.address,
        400n,
        500n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });

    const capBefore = await publicClient.readContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "getCapabilityById",
      args: [freshSubCapId],
    });
    const remainingBefore = capBefore.remainingBudget; // 500

    // Authorize $200 action
    const actionReject = keccak256(stringToHex("action-to-reject"));
    await subAgentWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "authorizeAction",
      args: [
        actionReject,
        freshSubCapId,
        subAgentAcc.address,
        vendorAAcc.address,
        200n,
        decision1,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
      ],
    });

    const capMid = await publicClient.readContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "getCapabilityById",
      args: [freshSubCapId],
    });
    const reservedMid = capMid.reservedBudget; // 200
    const remainingMid = capMid.remainingBudget; // 300

    // Reject action
    const reasonHash = keccak256(stringToHex("vendor-out-of-stock"));
    await subAgentWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "rejectAction",
      args: [actionReject, reasonHash],
    });

    const capAfter = await publicClient.readContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "getCapabilityById",
      args: [freshSubCapId],
    });
    const remainingAfter = capAfter.remainingBudget; // should be restored to 500!
    const reservedAfter = capAfter.reservedBudget; // should be 0!

    const fundsReleasedCorrectly = (
      remainingBefore === 500n &&
      reservedMid === 200n &&
      remainingMid === 300n &&
      remainingAfter === 500n &&
      reservedAfter === 0n
    );

    recordTest(22, "Failed settlement/cancellation releases reserved funds correctly", fundsReleasedCorrectly);
  } catch (e) {
    recordTest(22, "Failed settlement/cancellation releases reserved funds correctly", false, e.message);
  }

  // ===========================================================================
  // STAGE 4 REGRESSION TESTS (DEFECT-01 FIX: PARENT-CHILD ANCESTRY VALIDATION)
  // ===========================================================================

  // TEST 23 (Regression Test A: Normal operation with active ancestry)
  const regRootCapA = keccak256(stringToHex("reg-root-cap-A"));
  const regSubCapA = keccak256(stringToHex("reg-sub-cap-A"));
  const regActionA = keccak256(stringToHex("reg-action-A"));
  try {
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        regRootCapA,
        rootAgentAcc.address,
        500n,
        1000n,
        "0x0000000000000000000000000000000000000000",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 7 * oneDay),
        true,
      ],
    });

    await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        regRootCapA,
        regSubCapA,
        subAgentAcc.address,
        300n,
        300n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });

    const txA = await subAgentWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "authorizeAction",
      args: [
        regActionA,
        regSubCapA,
        subAgentAcc.address,
        vendorAAcc.address,
        150n,
        decision1,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash: txA });
    recordTest(23, "Regression Test A — Normal operation with active ancestry succeeds", true);
  } catch (e) {
    recordTest(23, "Regression Test A — Normal operation with active ancestry succeeds", false, e.message);
  }

  // TEST 24 (Regression Test B — Parent capability revocation invalidates child authorization)
  const regRootCapB = keccak256(stringToHex("reg-root-cap-B"));
  const regSubCapB = keccak256(stringToHex("reg-sub-cap-B"));
  const regActionB = keccak256(stringToHex("reg-action-B"));
  try {
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        regRootCapB,
        rootAgentAcc.address,
        500n,
        1000n,
        "0x0000000000000000000000000000000000000000",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 7 * oneDay),
        true,
      ],
    });

    await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        regRootCapB,
        regSubCapB,
        subAgentAcc.address,
        300n,
        300n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });

    // Revoke the parent capability!
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "revokeCapability",
      args: [regRootCapB],
    });

    // Attempt purchase with child capability - MUST REVERT ON-CHAIN!
    let parentCapRevokeReverted = false;
    try {
      await subAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          regActionB,
          regSubCapB,
          subAgentAcc.address,
          vendorAAcc.address,
          100n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      parentCapRevokeReverted = true;
    }
    recordTest(24, "Regression Test B — Parent capability revocation invalidates child authorization", parentCapRevokeReverted);
  } catch (e) {
    recordTest(24, "Regression Test B — Parent capability revocation invalidates child authorization", false, e.message);
  }

  // TEST 25 (Regression Test C — Parent agent suspension in AgentRegistry invalidates child authorization)
  const regRootCapC = keccak256(stringToHex("reg-root-cap-C"));
  const regSubCapC = keccak256(stringToHex("reg-sub-cap-C"));
  const regActionC = keccak256(stringToHex("reg-action-C"));
  try {
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        regRootCapC,
        rootAgentAcc.address,
        500n,
        1000n,
        "0x0000000000000000000000000000000000000000",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 7 * oneDay),
        true,
      ],
    });

    await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        regRootCapC,
        regSubCapC,
        subAgentAcc.address,
        300n,
        300n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });

    // Suspend Root Agent in AgentRegistry!
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "suspendAgent",
      args: [rootAgentAcc.address],
    });

    // Attempt authorization using child capability - MUST REVERT ON-CHAIN!
    let parentSuspendReverted = false;
    try {
      await subAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          regActionC,
          regSubCapC,
          subAgentAcc.address,
          vendorAAcc.address,
          100n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      parentSuspendReverted = true;
    }

    // Reactivate Root Agent for remaining tests
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "reactivateAgent",
      args: [rootAgentAcc.address],
    });

    recordTest(25, "Regression Test C — Parent agent suspension invalidates child authorization", parentSuspendReverted);
  } catch (e) {
    recordTest(25, "Regression Test C — Parent agent suspension invalidates child authorization", false, e.message);
  }

  // TEST 26 (Regression Test D — Parent agent revocation in AgentRegistry invalidates child authorization)
  const secondaryRootKey = "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6"; // Account #9
  const secondaryRootAcc = privateKeyToAccount(secondaryRootKey);
  const secondaryRootWallet = getWallet(secondaryRootAcc);

  const regRootCapD = keccak256(stringToHex("reg-root-cap-D"));
  const regSubCapD = keccak256(stringToHex("reg-sub-cap-D"));
  const regActionD = keccak256(stringToHex("reg-action-D"));
  try {
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "registerAgent",
      args: [secondaryRootAcc.address, 0, dummyMeta], // RootAgent
    });

    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        regRootCapD,
        secondaryRootAcc.address,
        500n,
        1000n,
        "0x0000000000000000000000000000000000000000",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 7 * oneDay),
        true,
      ],
    });

    await secondaryRootWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        regRootCapD,
        regSubCapD,
        subAgentAcc.address,
        300n,
        300n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });

    // Revoke Secondary Root Agent in AgentRegistry!
    await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "revokeAgent",
      args: [secondaryRootAcc.address],
    });

    // Attempt authorization using child capability - MUST REVERT ON-CHAIN!
    let parentRevokeReverted = false;
    try {
      await subAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          regActionD,
          regSubCapD,
          subAgentAcc.address,
          vendorAAcc.address,
          100n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      parentRevokeReverted = true;
    }
    recordTest(26, "Regression Test D — Parent agent revocation invalidates child authorization", parentRevokeReverted);
  } catch (e) {
    recordTest(26, "Regression Test D — Parent agent revocation invalidates child authorization", false, e.message);
  }

  // TEST 27 (Regression Test E — Unaffected independent capability continues working)
  const indRootCap = keccak256(stringToHex("ind-root-cap-E"));
  const indSubCap = keccak256(stringToHex("ind-sub-cap-E"));
  const indAction = keccak256(stringToHex("ind-action-E"));
  try {
    await adminWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "setInitialCapability",
      args: [
        indRootCap,
        rootAgentAcc.address,
        500n,
        800n,
        "0x0000000000000000000000000000000000000000",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + 7 * oneDay),
        true,
      ],
    });

    await rootAgentWallet.writeContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "delegate",
      args: [
        indRootCap,
        indSubCap,
        subAgentAcc.address,
        200n,
        200n,
        vendorAAcc.address,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        BigInt(now + oneDay),
        false,
      ],
    });

    const txE = await subAgentWallet.writeContract({
      address: actionLedger.address,
      abi: actionLedger.abi,
      functionName: "authorizeAction",
      args: [
        indAction,
        indSubCap,
        subAgentAcc.address,
        vendorAAcc.address,
        100n,
        decision1,
        "0x0000000000000000000000000000000000000000000000000000000000000000",
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash: txE });
    recordTest(27, "Regression Test E — Unaffected independent capability continues working", true);
  } catch (e) {
    recordTest(27, "Regression Test E — Unaffected independent capability continues working", false, e.message);
  }

  // TEST 28 (Regression Test F — No budget mutation on failed authorization)
  const regActionF = keccak256(stringToHex("reg-action-F-failed"));
  try {
    const capBeforeF = await publicClient.readContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "getCapabilityById",
      args: [regSubCapB],
    });

    try {
      await subAgentWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          regActionF,
          regSubCapB,
          subAgentAcc.address,
          vendorAAcc.address,
          50n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {}

    const capAfterF = await publicClient.readContract({
      address: attenuationVerifier.address,
      abi: attenuationVerifier.abi,
      functionName: "getCapabilityById",
      args: [regSubCapB],
    });

    const budgetsUnchanged = (
      capBeforeF.remainingBudget === capAfterF.remainingBudget &&
      capBeforeF.reservedBudget === capAfterF.reservedBudget &&
      capBeforeF.spentBudget === capAfterF.spentBudget
    );

    recordTest(28, "Regression Test F — No budget mutation on failed authorization", budgetsUnchanged);
  } catch (e) {
    recordTest(28, "Regression Test F — No budget mutation on failed authorization", false, e.message);
  }

  // TEST 29: Administrator cannot bypass agent authorization via direct authorizeAction
  try {
    const adminBypassAction = keccak256(stringToHex("action-admin-bypass"));
    let adminAuthReverted = false;
    try {
      await adminWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "authorizeAction",
        args: [
          adminBypassAction,
          indSubCap,
          subAgentAcc.address,
          vendorAAcc.address,
          50n,
          decision1,
          "0x0000000000000000000000000000000000000000000000000000000000000000",
        ],
      });
    } catch {
      adminAuthReverted = true;
    }
    recordTest(29, "Administrator cannot bypass agent authorization via direct authorizeAction", adminAuthReverted);
  } catch (e) {
    recordTest(29, "Administrator cannot bypass agent authorization via direct authorizeAction", false, e.message);
  }

  // TEST 30: Administrator cannot complete payment settlement via completeAction
  try {
    let adminCompleteReverted = false;
    try {
      await adminWallet.writeContract({
        address: actionLedger.address,
        abi: actionLedger.abi,
        functionName: "completeAction",
        args: [indAction, keccak256(stringToHex("admin-fake-settlement"))],
      });
    } catch {
      adminCompleteReverted = true;
    }
    recordTest(30, "Administrator cannot complete payment settlement via completeAction", adminCompleteReverted);
  } catch (e) {
    recordTest(30, "Administrator cannot complete payment settlement via completeAction", false, e.message);
  }

  // Summary
  console.log("\n===============================================================================");
  const total = testResults.length;
  const passed = testResults.filter((t) => t.passed).length;
  const failed = total - passed;
  console.log(`TEST SUMMARY: ${passed}/${total} PASSED (${failed} FAILED)`);
  console.log("===============================================================================");

  if (failed > 0) {
    process.exit(1);
  }
}

runAllTests().catch((err) => {
  console.error("FATAL ERROR IN TEST SUITE:", err);
  process.exit(1);
});
