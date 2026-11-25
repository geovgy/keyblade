import { useCallback, useMemo, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useWalletClient, useSwitchChain } from "wagmi";
import {
  createPublicClient,
  decodeFunctionData,
  http,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { UserOperationReceiptNotFoundError } from "viem/account-abstraction";
import { config } from "../lib/config";
import { executionChain } from "../lib/wallet";
import { credentialForSigner } from "../lib/passkey";
import { provePasskey } from "../lib/webauthn";
import { Prover } from "../lib/prover";
import { accountAbi, entryPointAbi } from "../lib/abi";
import {
  createAAService,
  restorePending,
  UserOperationExecutionError,
  type ExecuteRequest,
  type PendingOperation,
} from "../lib/aa";
import {
  prepareAuthorization,
  loadRegistry,
  registryRoot,
  type RegistrySnapshot,
} from "../lib/registry";
import {
  hash,
  type KeystoreIdentity,
  type KeystoreLeafRecord,
} from "../lib/keystore";
import {
  readRecovery,
  saveRecovery,
  saveStealthAccount,
  type RecoveryScope,
  type SavedStealthAccount,
} from "../lib/storage";

type ExecutionInput = {
  record: SavedStealthAccount;
  leaf: KeystoreLeafRecord;
  target: Address;
  value: bigint;
  data: Hex;
  permission: Hex;
  sponsor: boolean;
  authMode?: "ecdsa" | "passkey";
};

export function useAccounts(
  scope: RecoveryScope,
  identity: KeystoreIdentity,
  snapshot?: RegistrySnapshot,
) {
  const queryClient = useQueryClient();
  const [stage, setStage] = useState("");
  const [revision, setRevision] = useState(0);
  const preloaded = useRef<{ mode: "ecdsa" | "passkey"; prover: Prover }>();
  const preload = useCallback((mode: "ecdsa" | "passkey") => {
    const preparation = {
      mode,
      prover: new Prover(mode === "passkey" ? "passkey_auth" : "stealth_account_w_role_signature"),
    };
    preloaded.current = preparation;
    void preparation.prover.preload().catch(() => {
      if (preloaded.current === preparation) {
        preloaded.current = undefined;
        void preparation.prover.destroy();
      }
    });
    return () => {
      // A claimed prover belongs to the transaction until its finally block.
      if (preloaded.current === preparation) {
        preloaded.current = undefined;
        void preparation.prover.destroy();
      }
    };
  }, []);
  const { data: wallet } = useWalletClient();
  const { switchChainAsync } = useSwitchChain();
  const service = useMemo(
    () =>
      config.executionRpc &&
      config.bundlerUrl &&
      config.pimlicoUrl &&
      config.entryPoint &&
      config.factory &&
      config.implementation &&
      config.registryProxy &&
      config.verifier
        ? createAAService({
            chain: executionChain,
            rpcUrl: config.executionRpc,
            bundlerUrl: config.bundlerUrl,
            pimlicoUrl: config.pimlicoUrl,
            entryPoint: config.entryPoint,
            registryProxy: config.registryProxy,
            sourceChainId: BigInt(scope.chainId),
            factory: config.factory,
            implementation: config.implementation,
            verifier: config.verifier,
            verificationGasFloor: config.verificationGasFloor,
            transferVerificationGasLimit: config.transferVerificationGasLimit,
            composerFeeQuotes: config.composerFeeQuotes,
          })
        : undefined,
    [scope.chainId],
  );

  const readPending = (): PendingOperation[] =>
    readRecovery(scope)
      .operations.filter(
        (o) =>
          o.factory.toLowerCase() === config.factory?.toLowerCase() &&
          o.implementation.toLowerCase() ===
            config.implementation?.toLowerCase() &&
          o.pending.chainId === config.executionChainId &&
          o.pending.entryPoint.toLowerCase() ===
            config.entryPoint?.toLowerCase(),
      )
      .map((o) => o.pending);
  const persist = async (pending: PendingOperation) => {
    if (!config.factory || !config.implementation)
      throw new Error("Deployment configuration missing");
    const data = readRecovery(scope);
    data.operations = data.operations.filter(
      (o) =>
        o.pending.userOpHash !== pending.userOpHash ||
        o.pending.signatureHash !== pending.signatureHash,
    );
    data.operations.push({
      pending,
      factory: config.factory,
      implementation: config.implementation,
    });
    saveRecovery(data);
    setRevision((x) => x + 1);
  };
  // A confirmed nonce settles every saved proof attempt for that same operation slot.
  function clearNonce(pending: PendingOperation) {
    const data = readRecovery(scope);
    data.operations = data.operations.filter(
      ({ pending: p }) =>
        p.chainId !== pending.chainId ||
        p.entryPoint.toLowerCase() !== pending.entryPoint.toLowerCase() ||
        p.operation.sender.toLowerCase() !==
          pending.operation.sender.toLowerCase() ||
        BigInt(p.operation.nonce) !== BigInt(pending.operation.nonce),
    );
    saveRecovery(data);
    setRevision((x) => x + 1);
    void queryClient.invalidateQueries({ queryKey: ["account-balance", pending.chainId, config.executionRpc, pending.operation.sender.toLowerCase()] });
  }
  async function request(input: ExecutionInput): Promise<ExecuteRequest> {
    if (!service || !snapshot || !config.executionChainId)
      throw new Error("Account service or snapshot unavailable");
    const passkeyMode = (input.authMode ?? (input.leaf.keystore.signer.ecdsa_enabled ? "ecdsa" : "passkey")) === "passkey";
    const credential = passkeyMode ? credentialForSigner(readRecovery(scope).passkeys, input.leaf.keystore.signer, window.location.hostname) : undefined;
    if (passkeyMode && !credential) throw new Error("Restore the selected passkey’s credential metadata from recovery");
    if (!passkeyMode && (!wallet || !input.leaf.keystore.signer.ecdsa_enabled ||
      BigInt(input.leaf.keystore.signer.address) !==
      BigInt(wallet.account.address)
    ))
      throw new Error("Connect the wallet for the selected ECDSA signer");
    if (!passkeyMode) await switchChainAsync({ chainId: config.executionChainId });
    const fresh = await loadRegistry(
      createPublicClient({ transport: http(config.rollupRpc) }),
      {
        address: scope.registry as Address,
        fromBlock: config.deploymentStartBlock!,
      },
    );
    if (fresh.chainId !== scope.chainId)
      throw new Error("RollupX RPC chain mismatch");
    const trees = fresh.state.epoch(input.leaf.epoch);
    const rootsHash = hash([
      input.leaf.epoch,
      registryRoot(trees.registry),
      trees.nullifiers.root,
    ]);
    return {
      ...input,
      ownerLeaf: input.leaf,
      rootsHash,
      authorize: async (context) => {
        const mode = credential ? "passkey" : "ecdsa";
        const prepared = preloaded.current;
        const prover = prepared?.mode === mode ? prepared.prover :
          new Prover(credential ? "passkey_auth" : "stealth_account_w_role_signature");
        if (prepared?.mode === mode) preloaded.current = undefined;
        prover.setProgress(setStage);
        try {
          setStage("Preparing transaction…");
          // Finish public setup before requesting the one transaction signature.
          // No private witness or proof is generated during this preparation.
          await prover.preload();
          const label = "Authorize transaction";
          setStage(label);
          const auth = credential ? { authProof: await provePasskey(credential, context.userOpHash, step => setStage(`${label} · ${step}`), prover) } : { signature: await wallet!.signTypedData({
            ...context.typedData,
            account: wallet!.account,
          }) };
          setStage("Proving account authorization…");
          const proof = await prepareAuthorization({
            snapshot: fresh,
            leaf: input.leaf,
            secret: identity.nullifyingSecret,
            blinding: input.record.blinding,
            digest: context.userOpHash,
            onProgress: setStage,
            ...auth,
          }, credential ? undefined : prover);
          return {
            proof: toHex(proof.proof),
            isOwner: input.leaf.keystore.signer.is_owner,
            nullifier: toHex(BigInt(proof.publicInputs[2]), { size: 32 }),
            rootsHash: BigInt(proof.publicInputs[0]),
            permission: input.permission,
          };
        } finally {
          await prover.destroy();
        }
      },
    };
  }
  async function submit(
    prepared: Awaited<ReturnType<NonNullable<typeof service>["prepare"]>>,
  ) {
    if (!service) throw new Error("Execution configuration missing");
    setStage("Submitting signed operation");
    let saved: PendingOperation | undefined;
    try {
      const receipt = await service.send(prepared, async (pending) => {
        await persist(pending);
        saved = pending;
      });
      if (saved) clearNonce(saved);
      setStage(`Operation confirmed: ${receipt.receipt.transactionHash}`);
      return receipt;
    } catch (error) {
      if (error instanceof UserOperationExecutionError && saved) {
        clearNonce(saved);
        setStage(`Execution failed: ${error.receipt.receipt.transactionHash}`);
      }
      throw error;
    }
  }
  async function resolve(pending: PendingOperation) {
    if (
      !service ||
      !config.executionChainId ||
      !config.entryPoint ||
      !config.executionRpc
    )
      throw new Error("Execution configuration missing");
    const restored = restorePending(
      pending,
      config.executionChainId,
      config.entryPoint,
    );
    try {
      const receipt = await service.receipt(restored);
      clearNonce(pending);
      setStage(`Operation confirmed: ${receipt.receipt.transactionHash}`);
      return true;
    } catch (error) {
      if (error instanceof UserOperationExecutionError) {
        clearNonce(pending);
        setStage(`Execution failed: ${error.receipt.receipt.transactionHash}`);
      }
      if (!(error instanceof UserOperationReceiptNotFoundError)) throw error;
    }
    const client = createPublicClient({
      chain: executionChain,
      transport: http(config.executionRpc),
    });
    if ((await client.getChainId()) !== config.executionChainId)
      throw new Error("Execution chain mismatch");
    const nonce = await client.readContract({
      address: config.entryPoint,
      abi: entryPointAbi,
      functionName: "getNonce",
      args: [restored.operation.sender, 0n],
    });
    if (nonce > restored.operation.nonce) {
      clearNonce(pending);
      setStage(
        "This account nonce has already been consumed. Check its chain history for the transaction outcome.",
      );
      return true;
    }
    if (nonce !== restored.operation.nonce)
      throw new Error("Pending operation nonce does not match EntryPoint");
    return false;
  }
  const create = useMutation({
    mutationFn: async () => {
      if (!service || !config.executionChainId)
        throw new Error("Execution configuration missing");
      const record = await service.createRecord(identity.accountAddress);
      saveStealthAccount(scope, {
        ...record,
        executionChainId: config.executionChainId,
      });
      setRevision((x) => x + 1);
      return record;
    },
  });
  const execute = useMutation({
    mutationFn: async (input: ExecutionInput) => {
      if (!service) throw new Error("Execution configuration missing");
      if (
        readPending().some(
          (p) =>
            p.operation.sender.toLowerCase() ===
            input.record.aaAddress.toLowerCase(),
        )
      )
        throw new Error(
          "Resolve this account’s pending operation before preparing another.",
        );
      const execution = await request(input);
      setStage("Estimating gas…");
      return submit(await service.prepare(execution));
    },
  });
  const retry = useMutation({
    mutationFn: async (pending: PendingOperation) => {
      if (await resolve(pending)) return;
      return submit(
        restorePending(pending, config.executionChainId!, config.entryPoint!),
      );
    },
  });
  const refresh = useMutation({
    mutationFn: async ({
      pending,
      leaf,
      sponsor,
      permission,
      authMode,
    }: {
      pending: PendingOperation;
      leaf: KeystoreLeafRecord;
      sponsor: boolean;
      permission: Hex;
      authMode?: "ecdsa" | "passkey";
    }) => {
      if (!service || !config.executionChainId || !config.entryPoint)
        throw new Error("Execution configuration missing");
      if (await resolve(pending)) return;
      const restored = restorePending(
        pending,
        config.executionChainId,
        config.entryPoint,
      );
      const record = readRecovery(scope).accounts.find(
        (a) =>
          a.executionChainId === pending.chainId &&
          a.aaAddress.toLowerCase() ===
            restored.operation.sender.toLowerCase() &&
          a.factory.toLowerCase() === config.factory?.toLowerCase() &&
          a.implementation.toLowerCase() ===
            config.implementation?.toLowerCase(),
      );
      if (!record)
        throw new Error(
          "Restore this account’s blinding from a recovery file first",
        );
      const call = decodeFunctionData({
        abi: accountAbi,
        data: restored.operation.callData,
      });
      if (call.functionName !== "execute")
        throw new Error(
          "Pending operation is not a supported account execution",
        );
      const [target, value, data] = call.args;
      const input = await request({
        record,
        leaf,
        target,
        value,
        data,
        permission,
        sponsor,
        authMode,
      });
      setStage("Estimating gas…");
      return submit(await service.reprepare(restored, input));
    },
  });
  return {
    preload,
    create,
    execute,
    retry,
    refresh,
    stage,
    revision,
    accounts: readRecovery(scope).accounts.filter(
      (a) =>
        a.executionChainId === config.executionChainId &&
        a.factory.toLowerCase() === config.factory?.toLowerCase() &&
        a.implementation.toLowerCase() === config.implementation?.toLowerCase(),
    ),
    pending: readPending(),
  };
}
