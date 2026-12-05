import hardhatToolboxViemPlugin from "@nomicfoundation/hardhat-toolbox-viem";
import { configVariable, defineConfig } from "hardhat/config";
import "dotenv/config";
export default defineConfig({
  plugins: [hardhatToolboxViemPlugin],
  solidity: {
  profiles: {
    default: {
      version: "0.8.24",
      settings: {
        evmVersion: "berlin",
        optimizer: {
          enabled: true,
          runs: 200,
        },
      },
    },
    production: {
      version: "0.8.24",
      settings: {
        evmVersion: "berlin",
        optimizer: {
          enabled: true,
          runs: 200,
        },
      },
    },
  },
},
  networks: {
    hardhatMainnet: {
      type: "edr-simulated",
      chainType: "l1",
    },
    hardhatOp: {
      type: "edr-simulated",
      chainType: "op",
    },
    besu: {
      type: "http",
      chainType: "l1",
      url: "http://127.0.0.1:8545",
      accounts: [configVariable("BESU_PRIVATE_KEY")],
    },
    sepolia: {
      type: "http",
      chainType: "l1",
      url: configVariable("SEPOLIA_RPC_URL"),
      accounts: [configVariable("SEPOLIA_PRIVATE_KEY")],
    },
  },
});
