import "dotenv/config";
import fs from "node:fs";
import {
  createPublicClient,
  createWalletClient,
  http,
  defineChain,
  keccak256,
  stringToHex,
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

const governorAddress =
  "0xfc6eab623ccfde5888f276719da6d6feac8d33cb" as const;

const proposalId = keccak256(
  stringToHex("phase1-governance-test")
);

const abi = [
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

// Payment governor's validator key
const paymentKey = fs
  .readFileSync("../besu-network/nodes/payment/key", "utf8")
  .trim() as `0x${string}`;

const paymentAccount = privateKeyToAccount(paymentKey);

const publicClient = createPublicClient({
  chain: besu,
  transport: http(),
});

const walletClient = createWalletClient({
  account: paymentAccount,
  chain: besu,
  transport: http(),
});

const governor = getContract({
  address: governorAddress,
  abi,
  client: publicClient,
});

console.log("Payment governor:", paymentAccount.address);
console.log("Proposal:", proposalId);

console.log("\nCurrent approval count:");

const before = await governor.read.getApprovalCount([proposalId]);
console.log(before.toString());

console.log("\nSubmitting third approval...");

const tx = await walletClient.writeContract({
  address: governorAddress,
  abi,
  functionName: "approveProposal",
  args: [proposalId],
});

console.log("Transaction:", tx);

await publicClient.waitForTransactionReceipt({
  hash: tx,
});

const after = await governor.read.getApprovalCount([proposalId]);
const executed = await governor.read.isProposalExecuted([proposalId]);

console.log("\nFinal approval count:", after.toString());
console.log("Proposal executed:", executed);