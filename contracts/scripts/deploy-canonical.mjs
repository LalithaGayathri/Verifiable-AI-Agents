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

async function deploy(name, args = []) {
  console.log(`Deploying ${name}...`);
  const artifact = loadArtifact(name);
  const hash = await deployerWallet.deployContract({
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
  console.log("DEPLOYING CANONICAL VERIFIABLE AI AGENT CONTRACTS TO BESU QBFT");
  console.log("Deployer:", deployerAccount.address);
  console.log("==================================================================");

  // 1. Deploy Core Contracts
  const agentRegistry = await deploy("AgentRegistry");
  const permissionManager = await deploy("PermissionManager");
  const attenuationVerifier = await deploy("AttenuationVerifier");
  const actionLedger = await deploy("ActionLedger");

  const consortiumNodes = [
    "0x79b609834e65c356a3e5ac5313b074dde2364935", // User
    "0x8661fbc243649cedbfac202af6d5090b923560ea", // Vendor
    "0xbee07c885782fb1fc67229b0bdbe34a13bae8141", // Payment
    "0xfdd796282b20c6798e4b069e1b856ab1389178ba", // Auditor
  ];
  const consortiumGovernor = await deploy("ConsortiumGovernor", [consortiumNodes]);

  // 2. Establish Canonical Agent Identities
  // Deterministic agent keys for testing/demo reproducibility
  const agentKeyRoot = "0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d";
  const agentKeyShopping = "0x6cbed15c793ce57650b9877cf6fa156fbef513c4e6134f022a85b1ffdd59b2a1";
  const agentKeyVendorA = "0x6370fd033278c143033d34f774165d5f4d5d27b102c4a1ae6019c7386ec2f001";
  const agentKeyVendorB = "0x646f25f400c9eecd547407305037d7b2741f164f91a5defd50c86b30d2c5ffae";
  const agentKeyPayment = "0xae6cb872f5866ec688473b4ae5bc4274779690269add707232b4d21909f808b1";
  const agentKeyAuditor = "0x27883db849aa15ae296a9a65b68278c6e50931e5021300949d44e36177be4504";

  const rootAgentAccount = privateKeyToAccount(agentKeyRoot);
  const shoppingSubAgentAccount = privateKeyToAccount(agentKeyShopping);
  const vendorAAccount = privateKeyToAccount(agentKeyVendorA);
  const vendorBAccount = privateKeyToAccount(agentKeyVendorB);
  const paymentAccount = privateKeyToAccount(agentKeyPayment);
  const auditorAccount = privateKeyToAccount(agentKeyAuditor);

  console.log("\nConfiguring Initial Agent Identities in AgentRegistry...");
  const agentRegistrations = [
    { account: rootAgentAccount, type: 0, label: "RootAgent", hash: "metadata-root-agent" },
    { account: shoppingSubAgentAccount, type: 1, label: "ShoppingSubAgent", hash: "metadata-sub-agent" },
    { account: vendorAAccount, type: 2, label: "VendorAgentA", hash: "metadata-vendor-a" },
    { account: vendorBAccount, type: 2, label: "VendorAgentB", hash: "metadata-vendor-b" },
    { account: paymentAccount, type: 3, label: "PaymentAgent", hash: "metadata-payment-agent" },
    { account: auditorAccount, type: 4, label: "Auditor", hash: "metadata-auditor" },
  ];

  for (const reg of agentRegistrations) {
    const metaHash = keccak256(stringToHex(reg.hash));
    const tx = await deployerWallet.writeContract({
      address: agentRegistry.address,
      abi: agentRegistry.abi,
      functionName: "registerAgent",
      args: [reg.account.address, reg.type, metaHash],
    });
    await publicClient.waitForTransactionReceipt({ hash: tx });
    console.log(`  -> Registered ${reg.label}: ${reg.account.address}`);
  }

  // 3. Fund Root Agent and Shopping Sub-Agent for gas
  console.log("\nFunding agents with gas...");
  for (const reg of [rootAgentAccount, shoppingSubAgentAccount]) {
    const fundTx = await deployerWallet.sendTransaction({
      to: reg.address,
      value: 2000000000000000000n, // 2 ETH
    });
    await publicClient.waitForTransactionReceipt({ hash: fundTx });
    console.log(`  -> Funded ${reg.address} with 2 ETH`);
  }

  // 4. Seed Root Agent Initial Capability (₹10,000 INR, 30 days expiry)
  console.log("\nSeeding initial spending capabilities...");
  const now = Math.floor(Date.now() / 1000);
  const expiry30Days = BigInt(now + 30 * 86400);
  const initialBudget = 10000n; // ₹10,000 INR

  const txCap = await deployerWallet.writeContract({
    address: attenuationVerifier.address,
    abi: attenuationVerifier.abi,
    functionName: "setInitialCapability",
    args: [rootAgentAccount.address, initialBudget, "0x0000000000000000000000000000000000000000", expiry30Days],
  });
  await publicClient.waitForTransactionReceipt({ hash: txCap });
  console.log(`  -> Initial capability granted to Root Agent in AttenuationVerifier (Budget: ₹${initialBudget})`);

  const txPerm = await deployerWallet.writeContract({
    address: permissionManager.address,
    abi: permissionManager.abi,
    functionName: "grantPermission",
    args: [rootAgentAccount.address, initialBudget, "0x0000000000000000000000000000000000000000", expiry30Days],
  });
  await publicClient.waitForTransactionReceipt({ hash: txPerm });
  console.log(`  -> Initial permission recorded in PermissionManager (Budget: ₹${initialBudget})`);

  // 5. Write Deployments Manifest
  const manifest = {
    network: "besu-qbft",
    chainId: 20260,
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
      RootAgent: { address: rootAgentAccount.address, key: agentKeyRoot, type: 0 },
      ShoppingSubAgent: { address: shoppingSubAgentAccount.address, key: agentKeyShopping, type: 1 },
      VendorAgentA: { address: vendorAAccount.address, key: agentKeyVendorA, type: 2, name: "TechEquip Hub" },
      VendorAgentB: { address: vendorBAccount.address, key: agentKeyVendorB, type: 2, name: "OmniStore Retail" },
      PaymentAgent: { address: paymentAccount.address, key: agentKeyPayment, type: 3 },
      Auditor: { address: auditorAccount.address, key: agentKeyAuditor, type: 4 },
    },
  };

  const contractsManifestPath = path.resolve(__dirname, "../deployments.json");
  const backendManifestPath = path.resolve(__dirname, "../../backend/deployments.json");

  fs.writeFileSync(contractsManifestPath, JSON.stringify(manifest, null, 2));
  fs.writeFileSync(backendManifestPath, JSON.stringify(manifest, null, 2));

  console.log("\n==================================================================");
  console.log("CANONICAL DEPLOYMENT COMPLETE!");
  console.log("Saved deployments to:");
  console.log("  - contracts/deployments.json");
  console.log("  - backend/deployments.json");
  console.log("==================================================================");
}

main().catch((err) => {
  console.error("Deployment failed:", err);
  process.exit(1);
});
