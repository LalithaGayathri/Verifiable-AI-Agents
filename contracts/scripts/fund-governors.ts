import "dotenv/config";
import {
  createPublicClient,
  createWalletClient,
  http,
  defineChain,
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

const account = privateKeyToAccount(
  process.env.BESU_PRIVATE_KEY as `0x${string}`
);

console.log("Funding account:", account.address);

const publicClient = createPublicClient({
  chain: besu,
  transport: http(),
});

const walletClient = createWalletClient({
  account,
  chain: besu,
  transport: http(),
});

const paymentTx = await walletClient.sendTransaction({
  to: "0xbee07c885782fb1fc67229b0bdbe34a13bae8141",
  value: 1000000000000000000n,
});

console.log("Payment funding tx:", paymentTx);

await publicClient.waitForTransactionReceipt({
  hash: paymentTx,
});

const auditorTx = await walletClient.sendTransaction({
  to: "0xfdd796282b20c6798e4b069e1b856ab1389178ba",
  value: 1000000000000000000n,
});

console.log("Auditor funding tx:", auditorTx);

await publicClient.waitForTransactionReceipt({
  hash: auditorTx,
});

console.log("Both governors funded successfully.");