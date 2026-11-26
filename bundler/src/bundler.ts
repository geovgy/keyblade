import {
  decodeEventLog,
  isAddress,
  toHex,
  type Address,
  type Hash,
} from "viem";
import {
  entryPoint08Abi,
  getUserOperationHash,
} from "viem/account-abstraction";
import type { Config } from "./config.ts";
import { ComposerFeeRejection, invalidParams, RpcError } from "./errors.ts";
import {
  handleOpsData,
  type Gateway,
  type RpcLog,
  type RpcReceipt,
} from "./gateway.ts";
import { OperationStore, type OperationRecord } from "./store.ts";
import {
  parseUserOperation,
  toRpcUserOperation,
  type UserOperation,
} from "./user-operation.ts";

/** One operation per handleOps transaction keeps gas accounting and receipt ownership explicit. */
export class Bundler {
  private serial: Promise<unknown> = Promise.resolve();
  private estimating = false;

  constructor(
    readonly config: Config,
    readonly gateway: Gateway,
    readonly store: OperationStore,
  ) {}

  async initialize() {
    await this.gateway.assertReady();
    await this.store.load(
      this.config.chainId,
      this.config.entryPoint,
      this.gateway.address,
    );
    await this.recoverPending();
  }

  private save() {
    return this.store.save(
      this.config.chainId,
      this.config.entryPoint,
      this.gateway.address,
    );
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const result = this.serial.then(fn, fn);
    this.serial = result.catch(() => {});
    return result;
  }

  private entryPoint(value: unknown) {
    if (
      typeof value !== "string" ||
      !isAddress(value) ||
      value.toLowerCase() !== this.config.entryPoint.toLowerCase()
    ) {
      throw invalidParams(
        "Unsupported EntryPoint; this bundler supports its configured v0.8 EntryPoint only",
      );
    }
  }

  private hash(value: unknown): Hash {
    if (typeof value !== "string" || !/^0x[0-9a-f]{64}$/i.test(value))
      throw invalidParams("Expected a 32-byte UserOperation hash");
    return value as Hash;
  }

  private checkLimits(op: UserOperation) {
    if (
      op.maxFeePerGas >= 1n << 120n ||
      op.maxPriorityFeePerGas >= 1n << 120n
    ) {
      throw invalidParams("EntryPoint v0.8 fee fields must fit uint120");
    }
    const limits = [
      ["callGasLimit", this.config.maxCallGas],
      ["verificationGasLimit", this.config.maxVerificationGas],
      ["paymasterVerificationGasLimit", this.config.maxVerificationGas],
      ["paymasterPostOpGasLimit", this.config.maxVerificationGas],
      ["preVerificationGas", this.config.maxBundleGas],
    ] as const;
    for (const [field, limit] of limits) {
      const value = op[field] ?? 0n;
      if (value > limit)
        throw invalidParams(`UserOperation ${field} ${value} exceeds configured limit ${limit}`);
    }
    const declared =
      op.callGasLimit +
      op.verificationGasLimit +
      op.preVerificationGas +
      (op.paymasterVerificationGasLimit ?? 0n) +
      (op.paymasterPostOpGasLimit ?? 0n);
    if (declared > this.config.maxBundleGas)
      throw invalidParams("UserOperation exceeds MAX_BUNDLE_GAS");
    if (
      handleOpsData(op, this.gateway.address).length / 2 >
      this.config.maxRequestBytes
    ) {
      throw invalidParams(
        "Encoded UserOperation exceeds the configured size limit",
      );
    }
  }

  async dispatch(method: string, params: unknown[]): Promise<unknown> {
    switch (method) {
      case "eth_chainId":
        this.arity(params, 0);
        return toHex(this.config.chainId);
      case "eth_supportedEntryPoints":
        this.arity(params, 0);
        return [this.config.entryPoint];
      case "eth_sendUserOperation": {
        this.arity(params, 2);
        this.entryPoint(params[1]);
        return this.send(parseUserOperation(params[0]));
      }
      case "eez_getUserOperationFeeQuote": {
        if (!this.config.composerFeeQuotes)
          throw new RpcError(-32601, "Composer fee quotes are disabled");
        this.arity(params, 2);
        this.entryPoint(params[1]);
        const op = parseUserOperation(params[0]);
        this.checkSubmission(op);
        const [market, quote] = await Promise.all([
          this.gateway.getFees(),
          this.gateway.quoteAuthorization(op),
        ]);
        return {
          maxFeePerGas: toHex(max(market.maxFeePerGas, quote.maxFeePerGas)),
          maxPriorityFeePerGas: toHex(max(market.maxPriorityFeePerGas, quote.maxPriorityFeePerGas)),
        };
      }
      case "eth_estimateUserOperationGas": {
        this.arity(params, 2, 3);
        this.entryPoint(params[1]);
        if (
          params.length === 3 &&
          (params[2] === null ||
            typeof params[2] !== "object" ||
            Array.isArray(params[2]))
        ) {
          throw invalidParams("State overrides must be an object");
        }
        if (params[2] && Object.keys(params[2]).length) {
          throw new RpcError(
            -32000,
            "RollupX composer does not support state overrides for cross-chain estimates",
          );
        }
        if (this.estimating)
          throw new RpcError(
            -32000,
            "A gas estimate is already running; retry shortly",
          );
        this.estimating = true;
        try {
          return await this.estimate(
            parseUserOperation(params[0], { estimation: true }),
          );
        } finally {
          this.estimating = false;
        }
      }
      case "eth_getUserOperationByHash":
        this.arity(params, 1);
        return this.byHash(this.hash(params[0]));
      case "eth_getUserOperationReceipt":
        this.arity(params, 1);
        return this.receipt(this.hash(params[0]));
      default:
        throw new RpcError(-32601, "Method not found");
    }
  }

  private arity(params: unknown[], min: number, max = min) {
    if (params.length < min || params.length > max)
      throw invalidParams(
        `Expected ${min === max ? min : `${min}-${max}`} parameters`,
      );
  }

  private checkSubmission(op: UserOperation) {
    this.checkLimits(op);
    if (
      op.verificationGasLimit === 0n ||
      op.preVerificationGas === 0n ||
      op.maxFeePerGas === 0n
    ) {
      throw invalidParams(
        "Submission requires nonzero verificationGasLimit, preVerificationGas and maxFeePerGas",
      );
    }
    if (op.preVerificationGas < preVerificationGas(op, this.gateway.address)) {
      throw invalidParams(
        "preVerificationGas does not cover this operation's calldata and fixed overhead",
      );
    }
  }

  async send(op: UserOperation): Promise<Hash> {
    this.checkSubmission(op);
    const userOpHash = getUserOperationHash({
      chainId: this.config.chainId,
      entryPointAddress: this.config.entryPoint,
      entryPointVersion: "0.8",
      userOperation: op,
    });
    return this.exclusive(async () => {
      await this.refreshPending();
      let record = this.store.get(userOpHash);
      if (
        record &&
        (isPending(record) || record.status === "included") &&
        handleOpsData(
          parseUserOperation(record.userOperation),
          this.gateway.address,
        ).toLowerCase() !==
          handleOpsData(op, this.gateway.address).toLowerCase()
      ) {
        throw invalidParams(
          "This UserOperation hash already has different signature bytes; an identical retry is required",
        );
      }
      if (record?.status === "included") {
        const receipt = await this.gateway.getReceipt(record.transactionHash);
        if (
          receipt &&
          findOperationEvent(receipt, userOpHash, this.config.entryPoint)
        )
          return userOpHash;
        record.status = "submitted";
      }
      if (record && isPending(record)) {
        // Retry exactly the same signed transaction, including after an ambiguous HTTP timeout.
        if (!(await this.submit(record))) throw new ComposerFeeRejection();
        return userOpHash;
      }
      // An admission-rejected operation can be retried explicitly. Check current
      // fees and simulate again before allocating a fresh outer transaction nonce.
      // Repair an earlier unacknowledged submission before allocating its successor's EOA nonce.
      for (const previous of [...this.store.records.values()].filter(isPending).sort(
        (a, b) => a.transactionNonce - b.transactionNonce,
      ))
        await this.submit(previous);
      const pending = [...this.store.records.values()].filter(isPending);
      if (pending.length >= this.config.maxPending)
        throw new RpcError(-32000, "Bundler pending-operation limit reached");
      if (
        pending.some(
          (r) =>
            r.userOperation.sender?.toString().toLowerCase() ===
              op.sender.toLowerCase() &&
            r.userOperation.nonce === toHex(op.nonce),
        )
      ) {
        throw new RpcError(
          -32500,
          "An operation with this sender and nonce is already pending; replacements are not supported",
        );
      }
      if (!record && this.store.records.size >= this.config.maxRecords) {
        throw new RpcError(
          -32000,
          "Bundler history limit reached; archive completed records before accepting more operations",
        );
      }
      const market = await this.gateway.getFees();
      if (
        op.maxFeePerGas < market.maxFeePerGas ||
        op.maxPriorityFeePerGas < market.maxPriorityFeePerGas
      ) {
        throw new RpcError(
          -32500,
          "UserOperation fee caps are below the bundler's current source-chain fee policy",
        );
      }
      // Use the signed operation's caps so its effective reimbursement price covers the EOA's price.
      const fees = {
        maxFeePerGas: op.maxFeePerGas,
        maxPriorityFeePerGas: op.maxPriorityFeePerGas,
      };
      // This executes the real handleOps path with the original signature and all signed fields.
      const estimated = await this.gateway.estimateBundle(op, fees);
      const gas = estimated + estimated / 10n + 10_000n;
      if (gas > this.config.maxBundleGas)
        throw new RpcError(
          -32500,
          "Composed transaction exceeds MAX_BUNDLE_GAS",
        );
      const chainNonce = await this.gateway.getPendingNonce();
      const nonce = pending.reduce(
        (next, r) => Math.max(next, r.transactionNonce + 1),
        chainNonce,
      );
      const signed = await this.gateway.signBundle(op, nonce, gas, fees);
      record = {
        userOpHash,
        userOperation: toRpcUserOperation(op),
        entryPoint: this.config.entryPoint,
        transactionNonce: nonce,
        ...signed,
        status: "prepared",
        createdAt: new Date().toISOString(),
      };
      this.store.set(record);
      await this.save();
      if (!(await this.submit(record))) throw new ComposerFeeRejection();
      return userOpHash;
    });
  }

  private async submit(record: OperationRecord) {
    // A prior failed disk write must never allow an in-memory retry to bypass persistence.
    await this.save();
    try {
      const hash = await this.gateway.submit(record.rawTransaction);
      if (hash.toLowerCase() !== record.transactionHash.toLowerCase())
        throw new Error("Composer returned a different transaction hash");
    } catch (error) {
      // This specific admission response arrives before the composer holds the
      // transaction. Keep the record and release the outer transaction nonce.
      if (error instanceof ComposerFeeRejection) {
        record.status = "rejected";
        await this.save();
        return false;
      }
      if (!alreadyKnown(error)) {
        throw new RpcError(
          -32000,
          "Composer submission was not acknowledged; retry the identical UserOperation to resubmit safely",
          {
            userOpHash: record.userOpHash,
            transactionHash: record.transactionHash,
          },
        );
      }
    }
    record.status = "submitted";
    await this.save();
    return true;
  }

  private async refreshPending() {
    let changed = false;
    const latest = await this.gateway.getBlockNumber();
    for (const record of this.store.records.values()) {
      if (
        record.inclusionBlockNumber &&
        latest >=
          BigInt(record.inclusionBlockNumber) + this.config.confirmationBlocks
      )
        continue;
      const receipt = await this.gateway.getReceipt(record.transactionHash);
      if (receipt) {
        record.status = findOperationEvent(
          receipt,
          record.userOpHash,
          this.config.entryPoint,
        )
          ? "included"
          : "failed";
        record.inclusionBlockNumber = receipt.blockNumber;
        record.inclusionBlockHash = receipt.blockHash;
        changed = true;
      } else if (record.inclusionBlockNumber) {
        record.status = "submitted";
        delete record.inclusionBlockNumber;
        delete record.inclusionBlockHash;
        changed = true;
      }
    }
    if (changed) await this.save();
  }

  async recoverPending() {
    return this.exclusive(async () => {
      await this.refreshPending();
      const pending = [...this.store.records.values()]
        .filter(isPending)
        .sort((a, b) => a.transactionNonce - b.transactionNonce);
      for (const record of pending) await this.submit(record);
    });
  }

  async drain() {
    await this.serial;
  }

  async estimate(input: UserOperation) {
    this.checkLimits(input);
    const op: UserOperation = {
      ...input,
      verificationGasLimit:
        input.verificationGasLimit || this.config.maxVerificationGas,
      callGasLimit: input.callGasLimit || this.config.maxCallGas,
      ...(input.paymaster
        ? {
            paymasterVerificationGasLimit:
              input.paymasterVerificationGasLimit ||
              this.config.maxVerificationGas,
          }
        : {}),
    };
    op.preVerificationGas =
      input.preVerificationGas || preVerificationGas(op, this.gateway.address);
    if (op.preVerificationGas < preVerificationGas(op, this.gateway.address))
      throw invalidParams(
        "preVerificationGas is below the required calldata overhead",
      );
    this.checkLimits(op);
    // Probes always roll back through EntryPoint.delegateAndRevert, and ignore only signature validity.
    // Actual sendUserOperation never invokes the simulation helper.
    await this.gateway.estimateProbe(op, 0);
    op.verificationGasLimit = await this.search(
      op.verificationGasLimit,
      async (gas) => {
        await this.gateway.estimateProbe(
          { ...op, verificationGasLimit: gas },
          0,
        );
      },
    );
    if (op.paymaster) {
      op.paymasterVerificationGasLimit = await this.search(
        op.paymasterVerificationGasLimit!,
        async (gas) => {
          await this.gateway.estimateProbe(
            { ...op, paymasterVerificationGasLimit: gas },
            0,
          );
        },
      );
    }
    await this.gateway.estimateProbe(op, 1);
    this.checkLimits(op);
    op.callGasLimit =
      op.callData === "0x"
        ? 0n
        : await this.search(op.callGasLimit, async (gas) => {
            await this.gateway.estimateProbe({ ...op, callGasLimit: gas }, 1);
          });
    // Recheck all selected limits together; every probe can have a fresh composer context.
    if (!input.preVerificationGas)
      op.preVerificationGas = preVerificationGas(op, this.gateway.address);
    this.checkLimits(op);
    await this.gateway.estimateProbe(op, 1);
    return {
      preVerificationGas: toHex(op.preVerificationGas),
      verificationGasLimit: toHex(op.verificationGasLimit),
      callGasLimit: toHex(op.callGasLimit),
      ...(op.paymaster
        ? {
            paymasterVerificationGasLimit: toHex(
              op.paymasterVerificationGasLimit!,
            ),
          }
        : {}),
    };
  }

  private async search(upper: bigint, probe: (gas: bigint) => Promise<void>) {
    let low = 0n;
    let high = upper;
    while (high - low > this.config.gasSearchPrecision) {
      const middle = (high + low) / 2n;
      try {
        await probe(middle);
        high = middle;
      } catch (error) {
        // An unavailable composer is not evidence that a larger gas limit is needed.
        if (!(error instanceof RpcError) || error.code === -32000) throw error;
        low = middle;
      }
    }
    return high;
  }

  async byHash(hash: Hash) {
    const record = this.store.get(hash);
    if (!record || record.status === "rejected") return null;
    const receipt = await this.gateway.getReceipt(record.transactionHash);
    const event =
      receipt && findOperationEvent(receipt, hash, this.config.entryPoint);
    if (receipt && !event) return null;
    return {
      userOperation: record.userOperation,
      entryPoint: record.entryPoint,
      blockNumber: receipt?.blockNumber ?? null,
      blockHash: receipt?.blockHash ?? null,
      transactionHash: receipt?.transactionHash ?? null,
    };
  }

  async receipt(hash: Hash) {
    const record = this.store.get(hash);
    if (!record) return null;
    const receipt = await this.gateway.getReceipt(record.transactionHash);
    if (!receipt) return null;
    const match = findOperationEvent(receipt, hash, this.config.entryPoint);
    if (!match) return null;
    let reason: string | undefined;
    for (const log of receipt.logs) {
      const event = decodeEntryPointLog(log, this.config.entryPoint);
      if (
        (event?.eventName === "UserOperationRevertReason" ||
          event?.eventName === "PostOpRevertReason") &&
        event.args.userOpHash.toLowerCase() === hash.toLowerCase()
      )
        reason = event.args.revertReason;
    }
    return {
      userOpHash: hash,
      entryPoint: this.config.entryPoint,
      sender: match.args.sender,
      nonce: toHex(match.args.nonce),
      paymaster: match.args.paymaster,
      actualGasCost: toHex(match.args.actualGasCost),
      actualGasUsed: toHex(match.args.actualGasUsed),
      success: match.args.success,
      ...(!match.args.success ? { reason: reason ?? "0x" } : {}),
      // One op per bundle: include its validation/execution logs through its completion event.
      logs: receipt.logs
        .slice(0, match.index + 1)
        .filter(
          (log) =>
            decodeEntryPointLog(log, this.config.entryPoint)?.eventName !==
            "BeforeExecution",
        ),
      receipt,
    };
  }
}

export function preVerificationGas(
  op: UserOperation,
  beneficiary: Address,
): bigint {
  let overhead = op.preVerificationGas;
  for (let pass = 0; pass < 4; pass++) {
    const data = handleOpsData(
      { ...op, preVerificationGas: overhead },
      beneficiary,
    ).slice(2);
    let standard = 21_000n + 18_300n + 4n * BigInt(Math.ceil(data.length / 64));
    let floor = 21_000n;
    for (let index = 0; index < data.length; index += 2) {
      const zero = data.slice(index, index + 2) === "00";
      standard += zero ? 4n : 16n;
      floor += zero ? 10n : 40n; // EIP-7623 transaction calldata floor, conservative single-op allocation.
    }
    const next = (standard > floor ? standard : floor) + 1_000n;
    if (next <= overhead) return overhead;
    overhead = next;
  }
  return overhead;
}

const isPending = (r: OperationRecord) =>
  r.status === "prepared" || r.status === "submitted";

const max = (a: bigint, b: bigint) => a > b ? a : b;

function alreadyKnown(error: unknown): boolean {
  const visited = new Set<object>();
  function visit(value: unknown): boolean {
    if (typeof value !== "object" || !value || visited.has(value)) return false;
    visited.add(value);
    const e = value as Record<string, unknown>;
    return (
      [e.message, e.details].some(
        (s) =>
          typeof s === "string" && /already known|known transaction/i.test(s),
      ) || visit(e.cause)
    );
  }
  return visit(error);
}

export function decodeEntryPointLog(log: RpcLog, entryPoint: Address) {
  if (log.address.toLowerCase() !== entryPoint.toLowerCase()) return undefined;
  try {
    return decodeEventLog({
      abi: entryPoint08Abi,
      data: log.data,
      topics: log.topics as [Hash, ...Hash[]],
    });
  } catch {
    return undefined;
  }
}

export function findOperationEvent(
  receipt: RpcReceipt,
  hash: Hash,
  entryPoint: Address,
) {
  for (const [index, log] of receipt.logs.entries()) {
    const event = decodeEntryPointLog(log, entryPoint);
    if (
      event?.eventName === "UserOperationEvent" &&
      event.args.userOpHash.toLowerCase() === hash.toLowerCase()
    )
      return { ...event, index };
  }
}
