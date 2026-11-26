import { afterEach, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseTransaction,
  toHex,
  type Address,
  type Hash,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  entryPoint08Abi,
  getUserOperationHash,
} from "viem/account-abstraction";
import { Bundler, preVerificationGas } from "../src/bundler.ts";
import { loadConfig, type Config } from "../src/config.ts";
import { ComposerFeeRejection, RpcError } from "../src/errors.ts";
import {
  handleOpsData,
  type Fees,
  type Gateway,
  type RpcReceipt,
} from "../src/gateway.ts";
import { OperationStore } from "../src/store.ts";
import {
  parseUserOperation,
  toRpcUserOperation,
  type UserOperation,
} from "../src/user-operation.ts";

const key = `0x${"11".repeat(32)}` as Hex;
const account = privateKeyToAccount(key);
const config = (): Config =>
  loadConfig({
    PRIVATE_KEY: key,
    L1_RPC_URL: "http://localhost:8545",
    EEZ_COMPOSER_RPC_URL: "http://localhost:8999",
    SIMULATION_ADDRESS: `0x${"33".repeat(20)}`,
  });
const operation = (
  sender = `0x${"22".repeat(20)}` as Address,
): UserOperation => ({
  sender,
  nonce: 0n,
  callData: "0x12345678",
  signature: "0x0102",
  callGasLimit: 100_000n,
  verificationGasLimit: 200_000n,
  preVerificationGas: 100_000n,
  maxFeePerGas: 20n,
  maxPriorityFeePerGas: 3n,
});

class FakeGateway implements Gateway {
  readonly address = account.address;
  signed: { op: UserOperation; nonce: number; gas: bigint; fees: Fees }[] = [];
  submitted: Hex[] = [];
  probes: { op: UserOperation; phase: number }[] = [];
  receipts = new Map<Hash, RpcReceipt>();
  estimateFailure?: RpcError;
  submitFailures = 0;
  rejectComposerFee = false;
  probeUnavailable = false;
  block = 10n;
  async assertReady() {}
  async getBlockNumber() {
    return this.block;
  }
  async getPendingNonce() {
    return 7;
  }
  async getFees() {
    return { maxFeePerGas: 10n, maxPriorityFeePerGas: 2n };
  }
  async quoteAuthorization(_op: UserOperation) {
    return { maxFeePerGas: 30n, maxPriorityFeePerGas: 8n };
  }
  async estimateBundle(_op: UserOperation) {
    if (this.estimateFailure) throw this.estimateFailure;
    return 120_000n;
  }
  async estimateProbe(op: UserOperation, phase: 0 | 1) {
    this.probes.push({ op: { ...op }, phase });
    if (this.probeUnavailable)
      throw new RpcError(-32000, "Composer unavailable");
    if (
      op.verificationGasLimit < 60_000n ||
      (op.paymaster && op.paymasterVerificationGasLimit! < 40_000n) ||
      (phase === 1 && op.callData !== "0x" && op.callGasLimit < 35_000n)
    )
      throw new RpcError(-32500, "simulation reverted");
    return 200_000n;
  }
  async signBundle(op: UserOperation, nonce: number, gas: bigint, fees: Fees) {
    this.signed.push({ op: { ...op }, nonce, gas, fees });
    const rawTransaction = await account.signTransaction({
      chainId: 1,
      type: "eip1559",
      nonce,
      gas,
      ...fees,
      to: config().entryPoint,
      data: handleOpsData(op, this.address),
      value: 0n,
    });
    return { rawTransaction, transactionHash: keccak256(rawTransaction) };
  }
  async submit(raw: Hex) {
    this.submitted.push(raw);
    if (this.submitFailures-- > 0) throw new Error("HTTP timeout");
    if (this.rejectComposerFee) throw new ComposerFeeRejection();
    return keccak256(raw);
  }
  async getReceipt(hash: Hash) {
    return this.receipts.get(hash) ?? null;
  }
}

function receipt(
  hash: Hash,
  tx: Hash,
  success: boolean,
  cfg = config(),
): RpcReceipt {
  const sender = operation().sender;
  const userLog = {
    address: cfg.entryPoint,
    topics: [
      ...encodeEventTopics({
        abi: entryPoint08Abi,
        eventName: "UserOperationEvent",
        args: { userOpHash: hash, sender, paymaster: `0x${"00".repeat(20)}` },
      }),
    ] as Hex[],
    data: encodeAbiParameters(
      [
        { type: "uint256" },
        { type: "bool" },
        { type: "uint256" },
        { type: "uint256" },
      ],
      [0n, success, 70_000n, 60_000n],
    ),
  };
  return {
    transactionHash: tx,
    blockHash: `0x${"44".repeat(32)}`,
    blockNumber: "0xa",
    status: "0x1",
    logs: [userLog],
  };
}

const temporary: string[] = [];
afterEach(async () => {
  for (const path of temporary.splice(0))
    await rm(path, { recursive: true, force: true });
});

describe("EEZ bundler", () => {
  test("returns v0.8 UserOperation hash and sends the unchanged operation in an EOA-signed handleOps", async () => {
    const gateway = new FakeGateway();
    const store = new OperationStore();
    const cfg = config();
    const bundler = new Bundler(cfg, gateway, store);
    await bundler.initialize();
    const op = operation();
    const hash = await bundler.send(op);
    expect(hash).toBe(
      getUserOperationHash({
        userOperation: op,
        entryPointAddress: cfg.entryPoint,
        entryPointVersion: "0.8",
        chainId: 1,
      }),
    );
    expect(hash).not.toBe(keccak256(gateway.submitted[0]!));
    const tx = parseTransaction(gateway.submitted[0]!);
    expect(tx.to?.toLowerCase()).toBe(cfg.entryPoint.toLowerCase());
    expect(tx.data).toBe(handleOpsData(op, account.address));
    expect(tx.nonce).toBe(7);
    expect(tx.maxFeePerGas).toBe(op.maxFeePerGas);
    expect(gateway.probes).toHaveLength(0);
    expect(store.get(hash)?.status).toBe("submitted");
  });

  test("failed real signature validation and underpriced operations never sign or submit", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    gateway.estimateFailure = new RpcError(-32507, "AA24 signature error");
    await expect(bundler.send(operation())).rejects.toMatchObject({
      code: -32507,
    });
    gateway.estimateFailure = undefined;
    await expect(
      bundler.send({
        ...operation(),
        maxFeePerGas: 1n,
        maxPriorityFeePerGas: 0n,
      }),
    ).rejects.toMatchObject({ code: -32500 });
    expect(gateway.signed).toHaveLength(0);
    expect(gateway.submitted).toHaveLength(0);
  });

  test("concurrent requests allocate different EOA nonces even while composer holds earlier transactions", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    await Promise.all([
      bundler.send(operation()),
      bundler.send(operation(`0x${"55".repeat(20)}`)),
    ]);
    expect(gateway.signed.map((tx) => tx.nonce)).toEqual([7, 8]);
  });

  test("ambiguous timeout retry reuses the exact saved bytes and nonce", async () => {
    const gateway = new FakeGateway();
    gateway.submitFailures = 1;
    const bundler = new Bundler(config(), gateway, new OperationStore());
    await expect(bundler.send(operation())).rejects.toMatchObject({
      code: -32000,
    });
    await bundler.send(operation());
    expect(gateway.signed).toHaveLength(1);
    expect(gateway.submitted[0]).toBe(gateway.submitted[1]);
  });

  test("a confirmed fee rejection releases the saved nonce for an operation with fresh caps", async () => {
    const cfg = { ...config(), composerFeeQuotes: true };
    const store = new OperationStore();
    const gateway = new FakeGateway();
    const bundler = new Bundler(cfg, gateway, store);
    const op = operation();
    const quote = await bundler.dispatch("eez_getUserOperationFeeQuote", [
      toRpcUserOperation(op), cfg.entryPoint,
    ]);
    expect(quote).toEqual({ maxFeePerGas: "0x1e", maxPriorityFeePerGas: "0x8" });
    expect(gateway.signed).toHaveLength(0);

    gateway.submitFailures = 1;
    await expect(bundler.send(op)).rejects.toMatchObject({ code: -32000 });
    gateway.rejectComposerFee = true;
    await bundler.recoverPending();
    expect([...store.records.values()][0]?.status).toBe("rejected");
    expect(gateway.submitted[1]).toBe(gateway.submitted[0]);

    await expect(bundler.send(op)).rejects.toMatchObject({
      code: -32003,
      data: { code: "l1_tip_underfunded" },
    });
    gateway.rejectComposerFee = false;
    await bundler.send({ ...op, maxFeePerGas: 30n, maxPriorityFeePerGas: 8n });
    expect(gateway.signed.map((tx) => tx.nonce)).toEqual([7, 7, 7]);
  });

  test("an explicitly retried fee rejection rechecks validation and keeps the signed operation and caps", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    const op = operation();
    gateway.rejectComposerFee = true;
    await expect(bundler.send(op)).rejects.toBeInstanceOf(ComposerFeeRejection);
    gateway.rejectComposerFee = false;
    await bundler.recoverPending();
    expect(gateway.submitted).toHaveLength(1);

    gateway.estimateFailure = new RpcError(-32507, "AA24 signature error");
    await expect(bundler.send(op)).rejects.toThrow("AA24 signature error");
    expect(gateway.submitted).toHaveLength(1);
    gateway.estimateFailure = undefined;
    await bundler.send(op);
    expect(gateway.signed[1]).toEqual(gateway.signed[0]);
    expect(gateway.submitted[1]).toBe(gateway.submitted[0]);
  });

  test("a failed disk write is retried before any identical request can broadcast", async () => {
    class FailingStore extends OperationStore {
      attempts = 0;
      override async save() {
        this.attempts++;
        throw new Error("disk full");
      }
    }
    const gateway = new FakeGateway();
    const store = new FailingStore();
    const bundler = new Bundler(config(), gateway, store);
    await expect(bundler.send(operation())).rejects.toThrow("disk full");
    await expect(bundler.send(operation())).rejects.toThrow("disk full");
    expect(gateway.submitted).toHaveLength(0);
    expect(store.attempts).toBe(2);
  });

  test("restart recovers a saved unacknowledged submission before accepting a successor", async () => {
    const dir = await mkdtemp(join(tmpdir(), "eez-bundler-"));
    temporary.push(dir);
    const file = join(dir, "ops.json");
    const gateway = new FakeGateway();
    gateway.submitFailures = 1;
    const first = new Bundler(config(), gateway, new OperationStore(file));
    await first.initialize();
    await expect(first.send(operation())).rejects.toMatchObject({
      code: -32000,
    });
    const second = new Bundler(config(), gateway, new OperationStore(file));
    await second.initialize();
    expect(gateway.submitted[0]).toBe(gateway.submitted[1]);
    await second.send(operation(`0x${"55".repeat(20)}`));
    expect(gateway.signed.map((tx) => tx.nonce)).toEqual([7, 8]);
  });

  test("rejects altered signatures with the same hash instead of silently replaying a different signature", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    await bundler.send(operation());
    await expect(
      bundler.send({ ...operation(), signature: "0xabcd" }),
    ).rejects.toMatchObject({ code: -32602 });
    expect(gateway.signed).toHaveLength(1);
  });

  test("rejects a second pending operation using the same account nonce", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    await bundler.send(operation());
    await expect(
      bundler.send({ ...operation(), callData: "0x87654321" }),
    ).rejects.toMatchObject({ code: -32500 });
    expect(gateway.signed).toHaveLength(1);
  });

  test("receipt reports operation failure even when the enclosing transaction succeeded", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    const hash = await bundler.send(operation());
    const tx = keccak256(gateway.submitted[0]!);
    expect(await bundler.receipt(hash)).toBeNull();
    gateway.receipts.set(tx, receipt(hash, tx, false));
    expect(await bundler.receipt(hash)).toMatchObject({
      success: false,
      reason: "0x",
      actualGasCost: "0x11170",
      receipt: { status: "0x1" },
    });
    expect(await bundler.byHash(hash)).toMatchObject({
      userOperation: { sender: operation().sender, nonce: "0x0" },
      transactionHash: tx,
      blockNumber: "0xa",
    });
    expect(await bundler.byHash(`0x${"66".repeat(32)}`)).toBeNull();
  });

  test("only trusts matching EntryPoint events and restores pending transactions after a shallow reorg", async () => {
    const gateway = new FakeGateway();
    const store = new OperationStore();
    const bundler = new Bundler(config(), gateway, store);
    const hash = await bundler.send(operation());
    const tx = keccak256(gateway.submitted[0]!);
    const fake = receipt(hash, tx, true);
    fake.logs[0]!.address = operation().sender;
    gateway.receipts.set(tx, fake);
    expect(await bundler.receipt(hash)).toBeNull();
    gateway.receipts.set(tx, receipt(hash, tx, true));
    await bundler.recoverPending();
    expect(store.get(hash)?.status).toBe("included");
    gateway.receipts.delete(tx);
    await bundler.recoverPending();
    expect(store.get(hash)?.status).toBe("submitted");
    expect(gateway.submitted.at(-1)).toBe(gateway.submitted[0]);
  });

  test("estimates with stub signatures, zero default fees, and independently selected gas limits", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    const input = parseUserOperation(
      {
        sender: operation().sender,
        nonce: "0x0",
        callData: "0x1234",
        signature: "0x00",
      },
      { estimation: true },
    );
    const result = await bundler.estimate(input);
    expect(BigInt(result.verificationGasLimit)).toBeGreaterThanOrEqual(60_000n);
    expect(BigInt(result.verificationGasLimit)).toBeLessThan(65_001n);
    expect(BigInt(result.callGasLimit)).toBeGreaterThanOrEqual(35_000n);
    expect(BigInt(result.callGasLimit)).toBeLessThan(40_001n);
    expect(
      gateway.probes.every(
        (p) => p.op.maxFeePerGas === 0n && p.op.signature === "0x00",
      ),
    ).toBe(true);
    expect(gateway.submitted).toHaveLength(0);
  });

  test("unavailable composition and insufficient supplied overhead do not yield fabricated estimates", async () => {
    const gateway = new FakeGateway();
    const bundler = new Bundler(config(), gateway, new OperationStore());
    await expect(
      bundler.estimate({ ...operation(), preVerificationGas: 1n }),
    ).rejects.toMatchObject({ code: -32602 });
    gateway.probeUnavailable = true;
    await expect(bundler.estimate(operation())).rejects.toMatchObject({
      code: -32000,
    });
    expect(gateway.probes).toHaveLength(1);
  });

  test("advertises only configured v0.8 EntryPoint and rejects unsupported APIs/overrides", async () => {
    const cfg = config();
    const bundler = new Bundler(cfg, new FakeGateway(), new OperationStore());
    expect(await bundler.dispatch("eth_chainId", [])).toBe("0x1");
    expect(await bundler.dispatch("eth_supportedEntryPoints", [])).toEqual([
      cfg.entryPoint,
    ]);
    await expect(
      bundler.dispatch("debug_bundler_addUserOps", []),
    ).rejects.toMatchObject({ code: -32601 });
    await expect(
      bundler.dispatch("eth_sendUserOperation", [
        toRpcUserOperation(operation()),
        operation().sender,
      ]),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(
      bundler.dispatch("eth_estimateUserOperationGas", [
        toRpcUserOperation(operation()),
        cfg.entryPoint,
        { [operation().sender]: { balance: "0x1" } },
      ]),
    ).rejects.toMatchObject({ code: -32000 });
  });

  test("calldata overhead accounts for large proof bytes", () => {
    const short = operation();
    const long = { ...short, signature: `0x${"ab".repeat(4000)}` as Hex };
    expect(preVerificationGas(long, account.address)).toBeGreaterThan(
      preVerificationGas(short, account.address),
    );
    expect(toHex(preVerificationGas(short, account.address))).toBe("0x186a0");
  });
});
