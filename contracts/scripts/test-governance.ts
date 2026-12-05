import fs from "node:fs";
import {
  createPublicClient,
  createWalletClient,
  http,
  keccak256,
  stringToHex,
  defineChain,
  getContract,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

const besu = defineChain({
  id: 20260,
  name: "Verifiable AI Agents Besu",
  nativeCurrency: {
    name: "Ether",
    symbol: "ETH",
    decimals: 18,
  },
  rpcUrls: {
    default: {
      http: ["http://127.0.0.1:8545"],
    },
  },
});

const rpcUrl = "http://127.0.0.1:8545";

const governorAddress =
  "0xfc6eab623ccfde5888f276719da6d6feac8d33cb" as const;

const governorAbi = [
  {
    type: "function",
    name: "createProposal",
    stateMutability: "nonpayable",
    inputs: [
      { name: "proposalId", type: "bytes32" },
      { name: "proposalHash", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "approveProposal",
    stateMutability: "nonpayable",
    inputs: [{ name: "proposalId", type: "bytes32" }],
    outputs: [],
  },
  {
    type: "function",
    name: "getApprovalCount",
    stateMutability: "view",
    inputs: [{ name: "proposalId", type: "bytes32" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "isProposalExecuted",
    stateMutability: "view",
    inputs: [{ name: "proposalId", type: "bytes32" }],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

function loadValidatorKey(role: string): `0x${string}` {
  const path = `../besu-network/nodes/${role}/key`;
  const key = fs.readFileSync(path, "utf8").trim();

  if (!/^0x[0-9a-fA-F]{64}$/.test(key)) {
    throw new Error(`Invalid validator key format for ${role}`);
  }

  return key as `0x${string}`;
}

const roles = ["user", "vendor", "payment", "auditor"] as const;

const accounts = roles.map((role) =>
  privateKeyToAccount(loadValidatorKey(role))
);

console.log("Governors loaded:");
for (const account of accounts) {
  console.log(account.address);
}

const publicClient = createPublicClient({
  chain: besu,
  transport: http(rpcUrl),
});

const governor = getContract({
  address: governorAddress,
  abi: governorAbi,
  client: publicClient,
});

const proposalId = keccak256(stringToHex("phase1-governance-test"));
const proposalHash = keccak256(stringToHex("harmless test proposal"));

console.log("\nProposal ID:", proposalId);

console.log("\nCreating proposal with User governor...");

const userWallet = createWalletClient({
  account: accounts[0],
  chain: besu,
  transport: http(rpcUrl),
});

const createTx = await userWallet.writeContract({
  address: governorAddress,
  abi: governorAbi,
  functionName: "createProposal",
  args: [proposalId, proposalHash],
});

await publicClient.waitForTransactionReceipt({
  hash: createTx,
});

console.log("Proposal created:", createTx);

for (let i = 0; i < 3; i++) {
  const wallet = createWalletClient({
    account: accounts[i],
    chain: besu,
    transport: http(rpcUrl),
  });

  console.log(`\nGovernor ${i + 1} approving...`);

  const tx = await wallet.writeContract({
    address: governorAddress,
    abi: governorAbi,
    functionName: "approveProposal",
    args: [proposalId],
  });

  await publicClient.waitForTransactionReceipt({
    hash: tx,
  });

  console.log("Approval transaction:", tx);

  const count = await governor.read.getApprovalCount([proposalId]);
  const executed = await governor.read.isProposalExecuted([proposalId]);

  console.log("Approval count:", count.toString());
  console.log("Executed:", executed);
}