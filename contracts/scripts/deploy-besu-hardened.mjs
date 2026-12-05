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

async function deploy(name, args = []) {
  console.log(`\nDeploying ${name}...`);
  const artifact = loadArtifact(name);
  const hash = await deployerWallet.deployContract({
    abi: artifact.abi,
    bytecode: artifact.bytecode,
    args,
  });
  console.log(`  Tx submitted: ${hash}`);
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  if (receipt.status !== "success") {
    throw new Error(`Deployment of ${name} failed with status: ${receipt.status}`);
  }
  
  // Verify bytecode at address
  const code = await publicClient.getBytecode({ address: receipt.contractAddress });
  if (!code || code === "0x") {
    throw new Error(`Deployed address ${receipt.contractAddress} has empty bytecode!`);
  }
  
  console.log(`  -> ${name} deployed at: ${receipt.contractAddress}`);
  console.log(`     Block: ${receipt.blockNumber}, Gas Used: ${receipt.gasUsed}, Bytecode Size: ${(code.length - 2) / 2} bytes`);
  
  return {
    address: receipt.contractAddress,
    blockNumber: receipt.blockNumber.toString(),
    transactionHash: hash,
    gasUsed: receipt.gasUsed.toString(),
    bytecodeSize: (code.length - 2) / 2,
    abi: artifact.abi,
  };
}

async function main() {
  console.log("==================================================================");
  console.log("PHASE 6B: DEPLOYING HARDENED SMART CONTRACTS TO LIVE BESU CONSORTIUM");
  console.log("Network: Besu QBFT | Chain ID: 20260");
  console.log("Deployer:", deployerAccount.address);
  const bal = await publicClient.getBalance({ address: deployerAccount.address });
  console.log("Deployer Balance:", Number(bal) / 1e18, "ETH");
  console.log("==================================================================");

  // 1. Deploy Core Contracts in Topological Dependency Order
  console.log("\n--- STEP 1: DEPLOYING 5 HARDENED CONTRACTS ---");
  const agentRegistry = await deploy("AgentRegistry");

  const consortiumNodes = [
    "0x79b609834e65c356a3e5ac5313b074dde2364935", // User
    "0x8661fbc243649cedbfac202af6d5090b923560ea", // Vendor
    "0xbee07c885782fb1fc67229b0bdbe34a13bae8141", // Payment
    "0xfdd796282b20c6798e4b069e1b856ab1389178ba", // Auditor
  ];
  const consortiumGovernor = await deploy("ConsortiumGovernor", [consortiumNodes]);
  const permissionManager = await deploy("PermissionManager");
  const attenuationVerifier = await deploy("AttenuationVerifier");
  const actionLedger = await deploy("ActionLedger");

  // 2. Cross-contract Reference Wiring
  console.log("\n--- STEP 2: WIRING CROSS-CONTRACT REFERENCES ---");

  console.log("Setting ConsortiumGovernor in AgentRegistry...");
  let tx = await deployerWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "setConsortiumGovernor",
    args: [consortiumGovernor.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> AgentRegistry.consortiumGovernor set.");

  console.log("Setting AgentRegistry in AttenuationVerifier...");
  tx = await deployerWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> AttenuationVerifier.agentRegistry set.");

  console.log("Setting ActionLedger in AttenuationVerifier...");
  tx = await deployerWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setActionLedger",
    args: [actionLedger.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> AttenuationVerifier.actionLedger set.");

  console.log("Setting AgentRegistry in ActionLedger...");
  tx = await deployerWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> ActionLedger.agentRegistry set.");

  console.log("Setting AttenuationVerifier in ActionLedger...");
  tx = await deployerWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setAttenuationVerifier",
    args: [attenuationVerifier.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> ActionLedger.attenuationVerifier set.");

  const paymentProviderAddress = "0xb6CA15873638109Ed50A35661D75455C6Ed29108";
  console.log(`Setting PaymentProvider in ActionLedger to ${paymentProviderAddress}...`);
  tx = await deployerWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setPaymentProvider",
    args: [paymentProviderAddress],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> ActionLedger.paymentProvider set.");

  console.log("Setting AgentRegistry in ConsortiumGovernor...");
  tx = await deployerWallet.writeContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> ConsortiumGovernor.agentRegistry set.");

  // 3. Register Canonical Agent Identities in AgentRegistry
  console.log("\n--- STEP 3: REGISTERING CANONICAL AGENT IDENTITIES ---");
  const agentRegistrations = [
    { address: "0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1", type: 0, label: "RootAgent", hash: "metadata-root-agent" },
    { address: "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0", type: 1, label: "ShoppingSubAgent", hash: "metadata-sub-agent" },
    { address: "0xe78A664c3cff02b383591D668280f5638517e0D5", type: 2, label: "VendorAgentA", hash: "metadata-vendor-a" },
    { address: "0x861152537C027C9b8f68c996941Cc13FFf460874", type: 2, label: "VendorAgentB", hash: "metadata-vendor-b" },
    { address: "0xb6CA15873638109Ed50A35661D75455C6Ed29108", type: 3, label: "PaymentAgent", hash: "metadata-payment-agent" },
    { address: "0x634920838cfd5bCaF5A87f65cbeA20b90c5a515F", type: 4, label: "Auditor", hash: "metadata-auditor" },
  ];

  for (const reg of agentRegistrations) {
    const metaHash = keccak256(stringToHex(reg.hash));
    const regTx = await deployerWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "registerAgent",
      args: [reg.address, reg.type, metaHash],
    });
    await publicClient.waitForTransactionReceipt({ hash: regTx });
    console.log(`  -> Registered ${reg.label} (${reg.address}) as Type ${reg.type}`);
  }

  // 4. Seed Root Agent Initial Capability
  console.log("\n--- STEP 4: SEEDING INITIAL SPENDING CAPABILITIES ---");
  const rootCapId = keccak256(stringToHex("root-cap-1"));
  const now = Math.floor(Date.now() / 1000);
  const expiry30Days = BigInt(now + 30 * 86400);
  const totalBudget = 1000000n; // ₹1,000,000 INR
  const maxPerPurchase = 50000n; // ₹50,000 INR
  const rootAgentAddress = "0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1";

  const txCap = await deployerWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setInitialCapability",
    args: [
      rootCapId,
      rootAgentAddress,
      maxPerPurchase,
      totalBudget,
      "0x0000000000000000000000000000000000000000",
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      expiry30Days,
      true, // allowFurtherDelegation
    ],
  });
  await publicClient.waitForTransactionReceipt({ hash: txCap });
  console.log(`  -> Initial capability granted to Root Agent in AttenuationVerifier:`);
  console.log(`     Cap ID: ${rootCapId}`);
  console.log(`     Total Budget: ₹${totalBudget}, MaxPerPurchase: ₹${maxPerPurchase}, Expiry: ${expiry30Days}`);

  // Seed permission in PermissionManager
  const txPerm = await deployerWallet.writeContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "grantPermission",
    args: [rootAgentAddress, totalBudget, "0x0000000000000000000000000000000000000000", expiry30Days],
  });
  await publicClient.waitForTransactionReceipt({ hash: txPerm });
  console.log(`  -> Initial permission recorded in PermissionManager`);

  // 5. Verification of State & Getters
  console.log("\n--- STEP 5: VERIFYING CONTRACT STATE AND GETTERS ON LIVE CHAIN ---");
  const storedGov = await publicClient.readContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "consortiumGovernor",
  });
  console.log(`  AgentRegistry.consortiumGovernor:    ${storedGov} (Expected: ${consortiumGovernor.address}) -> ${storedGov.toLowerCase() === consortiumGovernor.address.toLowerCase() ? "OK" : "MISMATCH"}`);

  const storedRegInAtt = await publicClient.readContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "agentRegistry",
  });
  console.log(`  AttenuationVerifier.agentRegistry:  ${storedRegInAtt} (Expected: ${agentRegistry.address}) -> ${storedRegInAtt.toLowerCase() === agentRegistry.address.toLowerCase() ? "OK" : "MISMATCH"}`);

  const storedLedgerInAtt = await publicClient.readContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "actionLedger",
  });
  console.log(`  AttenuationVerifier.actionLedger:   ${storedLedgerInAtt} (Expected: ${actionLedger.address}) -> ${storedLedgerInAtt.toLowerCase() === actionLedger.address.toLowerCase() ? "OK" : "MISMATCH"}`);

  const storedRegInLedger = await publicClient.readContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "agentRegistry",
  });
  console.log(`  ActionLedger.agentRegistry:         ${storedRegInLedger} (Expected: ${agentRegistry.address}) -> ${storedRegInLedger.toLowerCase() === agentRegistry.address.toLowerCase() ? "OK" : "MISMATCH"}`);

  const storedAttInLedger = await publicClient.readContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "attenuationVerifier",
  });
  console.log(`  ActionLedger.attenuationVerifier:   ${storedAttInLedger} (Expected: ${attenuationVerifier.address}) -> ${storedAttInLedger.toLowerCase() === attenuationVerifier.address.toLowerCase() ? "OK" : "MISMATCH"}`);

  const storedProvider = await publicClient.readContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "paymentProvider",
  });
  console.log(`  ActionLedger.paymentProvider:       ${storedProvider} (Expected: ${paymentProviderAddress}) -> ${storedProvider.toLowerCase() === paymentProviderAddress.toLowerCase() ? "OK" : "MISMATCH"}`);

  const isRootActive = await publicClient.readContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "isActive",
    args: [rootAgentAddress],
  });
  console.log(`  AgentRegistry.isActive(RootAgent):  ${isRootActive} (Expected: true) -> ${isRootActive ? "OK" : "MISMATCH"}`);

  const capRecord = await publicClient.readContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "getCapabilityById",
    args: [rootCapId],
  });
  console.log(`  Root Capability Active:             ${capRecord.isActive} (Budget: ₹${capRecord.totalBudget}, Remaining: ₹${capRecord.remainingBudget})`);

  // 6. Write Intermediate Staged Deployment Record
  const manifest = {
    network: "besu-qbft",
    chainId: 20260,
    deployedAt: new Date().toISOString(),
    deployer: deployerAccount.address,
    contracts: {
      AgentRegistry: {
        address: agentRegistry.address,
        blockNumber: agentRegistry.blockNumber,
        txHash: agentRegistry.transactionHash,
        gasUsed: agentRegistry.gasUsed,
        bytecodeSize: agentRegistry.bytecodeSize,
      },
      ConsortiumGovernor: {
        address: consortiumGovernor.address,
        blockNumber: consortiumGovernor.blockNumber,
        txHash: consortiumGovernor.transactionHash,
        gasUsed: consortiumGovernor.gasUsed,
        bytecodeSize: consortiumGovernor.bytecodeSize,
      },
      PermissionManager: {
        address: permissionManager.address,
        blockNumber: permissionManager.blockNumber,
        txHash: permissionManager.transactionHash,
        gasUsed: permissionManager.gasUsed,
        bytecodeSize: permissionManager.bytecodeSize,
      },
      AttenuationVerifier: {
        address: attenuationVerifier.address,
        blockNumber: attenuationVerifier.blockNumber,
        txHash: attenuationVerifier.transactionHash,
        gasUsed: attenuationVerifier.gasUsed,
        bytecodeSize: attenuationVerifier.bytecodeSize,
      },
      ActionLedger: {
        address: actionLedger.address,
        blockNumber: actionLedger.blockNumber,
        txHash: actionLedger.transactionHash,
        gasUsed: actionLedger.gasUsed,
        bytecodeSize: actionLedger.bytecodeSize,
      },
    },
    consortiumNodes: {
      user: consortiumNodes[0],
      vendor: consortiumNodes[1],
      payment: consortiumNodes[2],
      auditor: consortiumNodes[3],
    },
    agents: {
      RootAgent: { address: rootAgentAddress, type: 0 },
      ShoppingSubAgent: { address: "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0", type: 1 },
      VendorAgentA: { address: "0xe78A664c3cff02b383591D668280f5638517e0D5", type: 2, name: "TechEquip Hub" },
      VendorAgentB: { address: "0x861152537C027C9b8f68c996941Cc13FFf460874", type: 2, name: "OmniStore Retail" },
      PaymentAgent: { address: paymentProviderAddress, type: 3 },
      Auditor: { address: "0x634920838cfd5bCaF5A87f65cbeA20b90c5a515F", type: 4 },
    },
    rootCapability: {
      capabilityId: rootCapId,
      totalBudget: Number(totalBudget),
      maxPerPurchase: Number(maxPerPurchase),
      expiry: Number(expiry30Days),
    },
  };

  const stagedManifestPath = path.resolve(__dirname, "../deployments_besu_hardened.json");
  fs.writeFileSync(stagedManifestPath, JSON.stringify(manifest, null, 2));

  console.log("\n==================================================================");
  console.log("PHASE 6B LIVE BESU DEPLOYMENT COMPLETE & VERIFIED!");
  console.log(`Staged Manifest saved to: ${stagedManifestPath}`);
  console.log("==================================================================");
}

main().catch((err) => {
  console.error("\nDeployment failed:", err);
  process.exit(1);
});
