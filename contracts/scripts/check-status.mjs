import { createPublicClient, http } from "viem";

console.log("Connecting to Besu...");
try {
  const client = createPublicClient({
    transport: http("http://127.0.0.1:8545"),
  });
  console.log("Requesting block number...");
  const blockNumber = await client.getBlockNumber();
  const chainId = await client.getChainId();
  console.log(`Success! Besu RPC connected! ChainId: ${chainId}, Current BlockNumber: ${blockNumber}`);
} catch (err) {
  console.error("Error connecting to Besu:", err);
}
