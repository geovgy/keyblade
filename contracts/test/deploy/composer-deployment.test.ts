import { describe, expect, test } from "bun:test";
import { concatHex, getCreate2Address, keccak256, parseTransaction, recoverTransactionAddress, stringToHex, type Hex, type TransactionSerializedEIP1559 } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  assertFactoryCode, deploymentPlan, factoryRuntime, quotedDeployment, rollupFactory, submitDeployment,
  type FoundryRun, type PendingDeployment,
} from "../../script/deploy/composer-deployment";

const salt = `0x${"12".repeat(32)}` as Hex;
const initcode = "0x600160005260206000f3";
const data = concatHex([salt, initcode]);
const address = getCreate2Address({ from: rollupFactory, salt, bytecodeHash: keccak256(initcode) });
const from = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
const proxy = "0x2222222222222222222222222222222222222222";
function plan(): FoundryRun {
  return { chain: 696991, transactions: [{ transactionType: "CREATE2", contractName: "Library",
    contractAddress: address, transaction: { to: rollupFactory, input: data, chainId: "0xaa29f" } }] };
}

describe("Forge plan to remote CREATE2 calls", () => {
  test("preserves linked library and contract initcode, salts and destination addresses", () => {
    const input = plan();
    const salt2 = `0x${"34".repeat(32)}` as Hex;
    input.transactions.push({ transactionType: "CALL", transaction: {
      to: rollupFactory, input: concatHex([salt2, initcode]), value: "0x0",
    } });
    const result = deploymentPlan(input, 696991);
    expect(result[0]).toEqual({ name: "Library", address, data });
    expect(result[1]?.address).toBe(getCreate2Address({ from: rollupFactory, salt: salt2, bytecodeHash: keccak256(initcode) }));
  });
  test("handles already deployed contracts with an empty plan", () => {
    expect(deploymentPlan({ chain: 696991, transactions: [] }, 696991)).toEqual([]);
  });
  test("rejects the wrong source chain, ordinary CREATE, unrelated targets and nonzero value", () => {
    expect(() => deploymentPlan(plan(), 1)).toThrow("different RollupX chain");
    for (const mutate of [
      (p: FoundryRun) => { p.transactions[0]!.transactionType = "CREATE"; },
      (p: FoundryRun) => { p.transactions[0]!.transaction.to = proxy; },
      (p: FoundryRun) => { p.transactions[0]!.transaction.value = "0x1"; },
      (p: FoundryRun) => { p.transactions[0]!.transaction.chainId = "0x1"; },
    ]) {
      const input = plan(); mutate(input);
      expect(() => deploymentPlan(input, 696991)).toThrow("only zero-value RollupX");
    }
  });
  test("rejects truncated initcode, mismatched linked addresses and duplicate deployments", () => {
    const truncated = plan(); truncated.transactions[0]!.transaction.input = salt;
    expect(() => deploymentPlan(truncated, 696991)).toThrow("salt or initcode");
    const mismatch = plan(); mismatch.transactions[0]!.contractAddress = proxy;
    expect(() => deploymentPlan(mismatch, 696991)).toThrow("library address");
    const duplicate = plan(); duplicate.transactions.push(duplicate.transactions[0]!);
    expect(() => deploymentPlan(duplicate, 696991)).toThrow("Duplicate");
  });
  test("requires the canonical destination factory runtime", () => {
    assertFactoryCode(factoryRuntime);
    expect(() => assertFactoryCode("0x")).toThrow("canonical CREATE2");
    expect(() => assertFactoryCode("0x00")).toThrow("canonical CREATE2");
  });
});

describe("mainnet-only deployment submission", () => {
  // Public test key, used only with in-process mocked IO. No network requests.
  const signer = privateKeyToAccount(`0x${"00".repeat(31)}01`);
  const transaction = () => quotedDeployment(async () => feeQuote(), from, proxy, data, 200_000n);
  test("persists signed mainnet bytes before broadcasting and verifies the acknowledged hash", async () => {
    const events: string[] = [];
    let saved: PendingDeployment | undefined;
    const tx = await transaction();
    await submitDeployment(tx, address, true, 200_000n, {
      nonce: async () => 3, balance: async () => 200_000n,
      sign: tx => signer.signTransaction(tx),
      save: async pending => { events.push("save"); saved = pending; },
      broadcast: async raw => {
        events.push("broadcast");
        expect(saved?.raw).toBe(raw);
        const parsed = parseTransaction(raw);
        expect(parsed.chainId).toBe(1);
        expect(parsed.to?.toLowerCase()).toBe(proxy);
        expect(parsed.data).toBe(data);
        expect(parsed.value ?? 0n).toBe(0n);
        expect(parsed.gas).toBe(tx.gas);
        expect(parsed.nonce).toBe(3);
        expect(parsed.maxFeePerGas).toBe(2n);
        expect(raw.startsWith("0x02")).toBe(true);
        expect((await recoverTransactionAddress({ serializedTransaction: raw as TransactionSerializedEIP1559 })).toLowerCase()).toBe(from);
        return keccak256(raw);
      },
      confirm: async pending => { events.push("confirm"); expect(pending.expected).toBe(address); expect(pending.remote).toBe(true); },
    });
    expect(events).toEqual(["save", "broadcast", "confirm"]);
  });
  test("refuses to sign after a changed nonce, insufficient funds or an exceeded cap", async () => {
    for (const [nonce, balance, cap] of [[4, 200_000n, 200_000n], [3, 199_999n, 200_000n], [3, 200_000n, 199_999n]] as const) {
      let signatures = 0;
      await expect(submitDeployment(await transaction(), address, true, cap, {
        nonce: async () => nonce, balance: async () => balance,
        sign: async tx => { signatures++; return signer.signTransaction(tx); },
        save: async () => {}, broadcast: async raw => keccak256(raw), confirm: async () => {},
      })).rejects.toThrow();
      expect(signatures).toBe(0);
    }
  });
  test("unacknowledged submissions retain signed bytes without retrying or confirming", async () => {
    for (const failure of ["timeout", "wrong hash"]) {
      let saved: PendingDeployment | undefined;
      let attempts = 0;
      let confirmations = 0;
      await expect(submitDeployment(await transaction(), address, true, 200_000n, {
        nonce: async () => 3, balance: async () => 200_000n, sign: tx => signer.signTransaction(tx),
        save: async pending => { saved = pending; },
        broadcast: async () => { attempts++; if (failure === "timeout") throw new Error("timeout"); return `0x${"00".repeat(32)}`; },
        confirm: async () => { confirmations++; },
      })).rejects.toThrow(failure === "timeout" ? "timeout" : "unexpected transaction hash");
      expect(saved?.hash).toBe(keccak256(saved!.raw));
      expect(attempts).toBe(1);
      expect(confirmations).toBe(0);
    }
  });
});

function feeQuote() {
  const gas = "0x186a0";
  const tx = { type: "0x2", chainId: "0x1", from, to: proxy, nonce: "0x3", gas, value: "0x0", data };
  const canonical = JSON.stringify(Object.fromEntries(Object.keys(tx).sort().map(key => [key, tx[key as keyof typeof tx]])));
  return {
    version: 1, chainId: "0x1", nonce: "0x3",
    expiresAt: `0x${(BigInt(Math.floor(Date.now() / 1000)) + 20n).toString(16)}`,
    options: [{ type: "0x2", gas, requestHash: keccak256(stringToHex(canonical)), estimatedFee: "0x186a0",
      maxFeePerGas: "0x2", maxPriorityFeePerGas: "0x1" }],
  };
}

describe("composer deployment fees", () => {
  test("requests an exact bound mainnet quote and preserves its gas, fees and nonce", async () => {
    let calls = 0;
    const tx = await quotedDeployment(async (method, params) => {
      calls++;
      expect(method).toBe("eez_quoteFee");
      expect(params).toEqual([{ type: "0x2", chainId: "0x1", from, to: proxy, data, value: "0x0" }, { transactionTypes: ["0x2"] }]);
      return feeQuote();
    }, from, proxy, data, 200_000n);
    expect(calls).toBe(1);
    expect(tx).toEqual({ chainId: 1, type: "eip1559", to: proxy, data, value: 0n, nonce: 3, gas: 100_000n,
      maxFeePerGas: 2n, maxPriorityFeePerGas: 1n });
  });
  test("rejects an expired quote, a different chain, or altered transaction binding", async () => {
    for (const mutate of [
      (q: ReturnType<typeof feeQuote>) => { q.expiresAt = "0x1"; },
      (q: ReturnType<typeof feeQuote>) => { q.chainId = "0xaa29f"; },
      (q: ReturnType<typeof feeQuote>) => { q.options[0]!.requestHash = `0x${"00".repeat(32)}`; },
    ]) {
      const q = feeQuote(); mutate(q);
      await expect(quotedDeployment(async () => q, from, proxy, data, 200_000n)).rejects.toThrow();
    }
  });
  test("enforces the fee cap and never falls back after composer errors", async () => {
    await expect(quotedDeployment(async () => feeQuote(), from, proxy, data, 199_999n)).rejects.toThrow("app limit");
    let calls = 0;
    await expect(quotedDeployment(async () => { calls++; throw new Error("composer unavailable"); }, from, proxy, data, 200_000n)).rejects.toThrow("composer unavailable");
    expect(calls).toBe(1);
  });
});
