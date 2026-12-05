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

const isolatedChain = defineChain({
  id: 31337,
  name: "Hardhat Isolated EVM",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: ["http://127.0.0.1:8598"] } },
});

const adminKey = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const rootAgentKey = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const subAgentKey = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const vendorAKey = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";
const vendorBKey = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a";
const paymentKey = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba";
const auditorKey = "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e";

const adminAcc = privateKeyToAccount(adminKey);
const rootAgentAcc = privateKeyToAccount(rootAgentKey);
const subAgentAcc = privateKeyToAccount(subAgentKey);
const vendorAAcc = privateKeyToAccount(vendorAKey);
const vendorBAcc = privateKeyToAccount(vendorBKey);
const paymentAcc = privateKeyToAccount(paymentKey);
const auditorAcc = privateKeyToAccount(auditorKey);

const publicClient = createPublicClient({
  chain: isolatedChain,
  transport: http("http://127.0.0.1:8598"),
});

const adminWallet = createWalletClient({
  account: adminAcc,
  chain: isolatedChain,
  transport: http("http://127.0.0.1:8598"),
});

async function deploy(name, args = []) {
  console.log(`Deploying ${name}...`);
  const artifact = loadArtifact(name);
  const hash = await adminWallet.deployContract({
    abi: artifact.abi,
    bytecode: artifact.bytecode,
    args,
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  console.log(`  -> ${name} deployed at: ${receipt.contractAddress} (block ${receipt.blockNumber})`);
  return {
    address: receipt.contractAddress,
    blockNumber: receipt.blockNumber.toString(),
    transactionHash: hash,
    abi: artifact.abi,
  };
}

async function main() {
  console.log("==================================================================");
  console.log("DEPLOYING HARDENED SMART CONTRACTS TO ISOLATED EVM (PORT 8598)");
  console.log("Deployer / Admin:", adminAcc.address);
  console.log("==================================================================");

  // 1. Deploy Core Contracts
  const agentRegistry = await deploy("AgentRegistry");
  const permissionManager = await deploy("PermissionManager");
  const attenuationVerifier = await deploy("AttenuationVerifier");
  const actionLedger = await deploy("ActionLedger");

  const consortiumNodes = [
    adminAcc.address,   // User / Admin
    vendorAAcc.address, // Vendor
    paymentAcc.address, // Payment
    auditorAcc.address, // Auditor
  ];
  const consortiumGovernor = await deploy("ConsortiumGovernor", [consortiumNodes]);

  // 2. Cross-contract Reference Wiring
  console.log("\nWiring cross-contract references...");

  let tx = await adminWallet.writeContract({
    address: agentRegistry.address,
    abi: agentRegistry.abi,
    functionName: "setConsortiumGovernor",
    args: [consortiumGovernor.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  tx = await adminWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  tx = await adminWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setActionLedger",
    args: [actionLedger.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  tx = await adminWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  tx = await adminWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setAttenuationVerifier",
    args: [attenuationVerifier.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  tx = await adminWallet.writeContract({
    address: actionLedger.address,
    abi: actionLedger.abi,
    functionName: "setPaymentProvider",
    args: [paymentAcc.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });

  tx = await adminWallet.writeContract({
    address: consortiumGovernor.address,
    abi: consortiumGovernor.abi,
    functionName: "setAgentRegistry",
    args: [agentRegistry.address],
  });
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("  -> All contract references wired successfully.");

  // 3. Register Base Identities in AgentRegistry
  console.log("\nRegistering agent identities in AgentRegistry...");
  const agentRegistrations = [
    { account: rootAgentAcc, type: 0, label: "RootAgent", hash: "metadata-root-agent" },
    { account: subAgentAcc, type: 1, label: "ShoppingSubAgent", hash: "metadata-sub-agent" },
    { account: vendorAAcc, type: 2, label: "VendorAgentA", hash: "metadata-vendor-a" },
    { account: vendorBAcc, type: 2, label: "VendorAgentB", hash: "metadata-vendor-b" },
    { account: paymentAcc, type: 3, label: "PaymentAgent", hash: "metadata-payment-agent" },
    { account: auditorAcc, type: 4, label: "Auditor", hash: "metadata-auditor" },
  ];

  for (const reg of agentRegistrations) {
    const metaHash = keccak256(stringToHex(reg.hash));
    const regTx = await adminWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "registerAgent",
      args: [reg.account.address, reg.type, metaHash],
    });
    await publicClient.waitForTransactionReceipt({ hash: regTx });
    console.log(`  -> Registered ${reg.label}: ${reg.account.address}`);
  }

  // 4. Seed Root Agent Initial Capability
  console.log("\nSeeding root capability in AttenuationVerifier...");
  const rootCapId = keccak256(stringToHex("root-cap-1"));
  const now = Math.floor(Date.now() / 1000);
  const expiry30Days = BigInt(now + 30 * 86400);
  const totalBudget = 1000000n; // 1,000,000 INR
  const maxPerPurchase = 50000n; // 50,000 INR

  const txCap = await adminWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setInitialCapability",
    args: [
      rootCapId,
      rootAgentAcc.address,
      maxPerPurchase,
      totalBudget,
      "0x0000000000000000000000000000000000000000",
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      expiry30Days,
      true, // allowFurtherDelegation
    ],
  });
  await publicClient.waitForTransactionReceipt({ hash: txCap });
  console.log(`  -> Initial capability granted to Root Agent (Total Budget: ₹${totalBudget}, MaxPerPurchase: ₹${maxPerPurchase})`);

  // Also grant permission in PermissionManager
  const txPerm = await adminWallet.writeContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "grantPermission",
    args: [rootAgentAcc.address, totalBudget, "0x0000000000000000000000000000000000000000", expiry30Days],
  });
  await publicClient.waitForTransactionReceipt({ hash: txPerm });
  console.log(`  -> Permission recorded in PermissionManager`);

  // 5. Write Deployments Manifest
  const manifest = {
    network: "isolated-hardhat",
    chainId: 31337,
    rpcUrl: "http://127.0.0.1:8598",
    deployedAt: new Date().toISOString(),
    contracts: {
      AgentRegistry: { address: agentRegistry.address, blockNumber: agentRegistry.blockNumber, txHash: agentRegistry.transactionHash },
      PermissionManager: { address: permissionManager.address, blockNumber: permissionManager.blockNumber, txHash: permissionManager.transactionHash },
      AttenuationVerifier: { address: attenuationVerifier.address, blockNumber: attenuationVerifier.blockNumber, txHash: attenuationVerifier.transactionHash },
      ActionLedger: { address: actionLedger.address, blockNumber: actionLedger.blockNumber, txHash: actionLedger.transactionHash },
      ConsortiumGovernor: { address: consortiumGovernor.address, blockNumber: consortiumGovernor.blockNumber, txHash: consortiumGovernor.transactionHash },
    },
    consortiumNodes: {
      user: consortiumNodes[0],
      vendor: consortiumNodes[1],
      payment: consortiumNodes[2],
      auditor: consortiumNodes[3],
    },
    agents: {
      RootAgent: { address: rootAgentAcc.address, key: rootAgentKey, type: 0 },
      ShoppingSubAgent: { address: subAgentAcc.address, key: subAgentKey, type: 1 },
      VendorAgentA: { address: vendorAAcc.address, key: vendorAKey, type: 2, name: "TechEquip Hub" },
      VendorAgentB: { address: vendorBAcc.address, key: vendorBKey, type: 2, name: "OmniStore Retail" },
      PaymentAgent: { address: paymentAcc.address, key: paymentKey, type: 3 },
      Auditor: { address: auditorAcc.address, key: auditorKey, type: 4 },
      Admin: { address: adminAcc.address, key: adminKey, type: 99 },
    },
    rootCapability: {
      capabilityId: rootCapId,
      totalBudget: Number(totalBudget),
      maxPerPurchase: Number(maxPerPurchase),
      expiry: Number(expiry30Days),
    },
  };

  const backendManifestPath = path.resolve(__dirname, "../../backend/deployments_isolated.json");
  fs.writeFileSync(backendManifestPath, JSON.stringify(manifest, null, 2));

  console.log("\n==================================================================");
  console.log("ISOLATED EVM DEPLOYMENT COMPLETE!");
  console.log(`Saved deployment manifest to: ${backendManifestPath}`);
  console.log("==================================================================");
}

main().catch((err) => {
  console.error("Deployment failed:", err);
  process.exit(1);
});
