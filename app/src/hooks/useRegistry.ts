import { confirmedRegistryLeaf, savedReplacement } from "./registryRecovery";
import { useState, useEffect } from "react";
import { encodeFunctionData, TransactionReceiptNotFoundError, type Address, type TransactionReceipt } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useWalletClient, useSwitchChain } from "wagmi";
import { config } from "../lib/config";
import { refreshRegistryThrough, registryClient as client, registryQueryOptions } from "./registryQuery";
import { credentialForSigner, type PasskeyCredential } from "../lib/passkey";
import { provePasskey } from "../lib/webauthn";
import {
  nextNonce,
  prepareRegistryChange,
  registryAbi,
  configTypedData,
} from "../lib/registry";
import {
  nonceNullifier,
  registryLeaf,
  type KeystoreIdentity,
  type KeystoreLeafRecord,
  type SignerConfig,
} from "../lib/keystore";
import {
  appendConfirmedLeaf,
  discardSetupWalletKey,
  readRecovery,
  readSetupWalletKey,
  saveRecovery,
  savePendingWrite,
  type RecoveryData,
  type RecoveryScope,
  type PendingWrite,
} from "../lib/storage";
export function useRegistry(scope?: RecoveryScope, recovery?: RecoveryData) {
  const queryClient = useQueryClient();
  const [phase, setPhase] = useState("");
  const [startedAt, setStartedAt] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const [submittedHash, setSubmittedHash] = useState<`0x${string}`>();
  const { data: wallet } = useWalletClient();
  const { switchChainAsync } = useSwitchChain();
  const options = registryQueryOptions(scope);
  const { queryKey } = options;
  const query = useQuery(options);
  const snapshot = query.data;
  const identity = recovery?.identity;
  const initialNonce = useQuery({
    queryKey: ["registry-initial-nonce", scope?.chainId, scope?.registry.toLowerCase(), scope?.wallet.toLowerCase(), snapshot?.blockHash],
    enabled: !!snapshot && !!scope && !!identity && (!recovery.leaves.length || !!readSetupWalletKey(scope)),
    queryFn: async () => {
      if (!snapshot || !scope || !identity) throw new Error("Registry or recovery unavailable");
      const [epoch, index] = await client.readContract({
        address: snapshot.address,
        abi: registryAbi,
        functionName: "nonceNullifierLeaves",
        args: [nonceNullifier(identity.nullifyingSecret, identity.ethAddress, "0")],
        blockNumber: snapshot.blockNumber,
      });
      if ((await client.getBlock({ blockNumber: snapshot.blockNumber })).hash !== snapshot.blockHash)
        throw new Error("Registry block reorganized; refresh");
      return epoch !== 0n || index !== 0n;
    },
    staleTime: Infinity,
    refetchOnWindowFocus: false,
  });
  useEffect(() => {
    if (scope && identity?.generatedWallet && initialNonce.data) discardSetupWalletKey(scope);
  }, [scope, identity, initialNonce.data]);

  async function syncConfirmedBlock(block: Pick<TransactionReceipt, "blockNumber" | "blockHash">) {
    const snapshot = await refreshRegistryThrough(queryClient, options, block.blockNumber);
    const canonical = await client.getBlock({ blockNumber: block.blockNumber });
    if (canonical.hash !== block.blockHash)
      throw new Error("Registry transaction block reorganized; check the receipt again");
    return snapshot;
  }

  async function recordConfirmedReceipt(recoveryScope: RecoveryScope, signerIdentity: KeystoreIdentity, pending: PendingWrite, receipt: TransactionReceipt) {
    // Keep the pending write recoverable until the registry can verify it.
    const { record, update } = confirmedRegistryLeaf(recoveryScope, signerIdentity, pending, receipt);
    const snapshot = await syncConfirmedBlock(receipt);
    // Check membership, even if a later write has already revoked this configuration.
    snapshot.state.isActive(record, signerIdentity.nullifyingSecret);
    appendConfirmedLeaf(recoveryScope, record, pending.id, update);
  }

  const change = useMutation({
    mutationFn: async (input: {
      identity: KeystoreIdentity;
      signer: SignerConfig;
      owner?: KeystoreLeafRecord;
      previous?: KeystoreLeafRecord;
      passkey?: PasskeyCredential;
      permission?: `0x${string}`;
    }) => {
      if (!scope || config.deploymentStartBlock === undefined)
        throw new Error("Configure registry and recover identity");
      if ((await client.getChainId()) !== scope.chainId)
        throw new Error("RollupX RPC chain mismatch");
      const setupKey = !input.owner && input.identity.generatedWallet ? readSetupWalletKey(scope) : undefined;
      const setupAccount = setupKey ? privateKeyToAccount(setupKey) : undefined;
      if (setupAccount && setupAccount.address.toLowerCase() !== scope.wallet.toLowerCase())
        throw new Error("The saved setup key does not match this identity wallet");
      if (input.passkey) {
        if (!input.owner || !credentialForSigner([input.passkey], input.owner.keystore.signer, window.location.hostname))
          throw new Error("Passkey does not match the selected owner");
      } else if (!setupAccount && (!wallet || (
        input.owner
          ? BigInt(input.owner.keystore.signer.address) !==
            BigInt(wallet.account.address)
          : wallet.account.address.toLowerCase() !== scope.wallet.toLowerCase()
      )))
        throw new Error("Connect the selected active owner wallet");
      const relayResponse = await fetch("/api/registry");
      const relay = await relayResponse.json();
      if (!relayResponse.ok)
        throw new Error(relay.error ?? "Registry submission is unavailable");
      if (relay.chainId !== scope.chainId ||
          relay.registry?.toLowerCase() !== scope.registry.toLowerCase())
        throw new Error("App and registry submission server configuration differ");
      if (!input.passkey && !setupAccount) {
        setPhase("Switching wallet network…");
        await switchChainAsync({ chainId: scope.chainId });
      }
      setPhase("Checking registry…");
      const snapshot = await queryClient.fetchQuery(options);
      const recovery = readRecovery(scope);
      if (recovery.pending.length)
        throw new Error(
          "Resolve pending registry writes before making another change",
        );
      const prepared = await prepareRegistryChange({
        ...input,
        snapshot,
        nonce: nextNonce(recovery.leaves),
        onProgress: setPhase,
        ...(input.passkey ? { signAuthProof: (digest: `0x${string}`) => provePasskey(input.passkey!, digest, setPhase) } : { signTypedData: async (data: ReturnType<typeof configTypedData>) => {
          if (setupAccount) return setupAccount.signTypedData(data);
          setPhase("Approve signer configuration in your wallet…");
          return wallet!.signTypedData({ ...data, account: wallet!.account });
        } }),
      });
      const id = crypto.randomUUID();
      const draft: KeystoreLeafRecord = {
        keystore: prepared.keystore,
        epoch: String(snapshot.currentEpoch),
        leafIndex: String(
          snapshot.state.epoch(snapshot.currentEpoch).registry.size,
        ),
        nonce: prepared.nonce,
        registryLeaf: String(registryLeaf(prepared.keystore)),
      };
      savePendingWrite(scope, { id, record: draft }, input.permission);
      setPhase("Submitting proof through the app…");
      const response = await fetch("/api/registry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          registry: prepared.write.address,
          data: encodeFunctionData(prepared.write),
        }),
      });
      const result = await response.json();
      if (!response.ok)
        throw new Error(result.error ?? "Registry submission failed");
      if (typeof result.hash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(result.hash))
        throw new Error("Registry submission returned an invalid transaction hash");
      const txHash = result.hash as `0x${string}`;
      savePendingWrite(scope, { id, record: draft, txHash });
      setSubmittedHash(txHash);
      setPhase("Waiting for transaction confirmation…");
      const receipt = await client.waitForTransactionReceipt({
        hash: txHash,
        timeout: 120_000,
      });
      if (receipt.status !== "success")
        throw new Error(
          "Registry transaction reverted; pending recovery retained",
        );
      await recordConfirmedReceipt(scope, input.identity, { id, record: draft, txHash }, receipt);
      return txHash;
    },
    onMutate: () => {
      setPhase("Checking registry…");
      setStartedAt(Date.now());
      setElapsed(0);
      setSubmittedHash(undefined);
    },
  });
  useEffect(() => {
    if (!change.isPending) return;
    const timer = setInterval(
      () => setElapsed(Math.floor((Date.now() - startedAt) / 1000)),
      1000,
    );
    return () => clearInterval(timer);
  }, [change.isPending, startedAt]);
  useQuery({
    queryKey: ["registry-receipts", scope?.chainId, scope?.registry.toLowerCase(), scope?.wallet.toLowerCase()],
    enabled: !!scope && !!identity && !change.isPending && !!recovery?.pending.some(write => write.txHash),
    queryFn: async () => {
      if (!scope || !identity) throw new Error("Recovery unavailable");
      if ((await client.getChainId()) !== scope.chainId) throw new Error("RollupX RPC chain mismatch");
      for (const pending of readRecovery(scope).pending) {
        if (!pending.txHash) continue;
        try {
          const receipt = await client.getTransactionReceipt({ hash: pending.txHash });
          if (receipt.status === "reverted") {
            const latest = readRecovery(scope);
            latest.pending = latest.pending.filter(write => write.id !== pending.id);
            saveRecovery(latest);
          } else {
            await recordConfirmedReceipt(scope, identity, pending, receipt);
          }
        } catch (error) {
          if (!(error instanceof TransactionReceiptNotFoundError)) throw error;
        }
      }
      return null;
    },
    refetchInterval: 5_000,
    refetchOnWindowFocus: false,
  });
  const resolve = useMutation({
    mutationFn: async () => {
      if (!scope || config.deploymentStartBlock === undefined)
        throw new Error("Registry configuration missing");
      if ((await client.getChainId()) !== scope.chainId)
        throw new Error("RollupX RPC chain mismatch");
      const data = readRecovery(scope);
      if (!data.identity) throw new Error("Recover identity first");
      for (const pending of [...data.pending, ...data.drafts]) {
        const expected = nonceNullifier(
          data.identity.nullifyingSecret,
          scope.wallet as Address,
          pending.record.nonce,
        );
        if (pending.txHash) {
          const receipt = await client.getTransactionReceipt({
            hash: pending.txHash,
          });
          if (receipt.status === "reverted") {
            const latest = readRecovery(scope);
            latest.pending = latest.pending.filter((p) => p.id !== pending.id);
            saveRecovery(latest);
            continue;
          }
          await recordConfirmedReceipt(scope, data.identity, pending, receipt);
        } else {
          const end = await client.getBlockNumber();
          let found = false;
          let superseded = false;
          for (
            let start = config.deploymentStartBlock;
            start <= end;
            start += 2000n
          ) {
            const logs = await client.getLogs({
              address: scope.registry as Address,
              event: registryAbi[0],
              fromBlock: start,
              toBlock: start + 1999n < end ? start + 1999n : end,
              strict: true,
            });
            if (
              logs.some(
                (e) =>
                  e.args.nonceNullifier === expected &&
                  savedReplacement(pending, readRecovery(scope).leaves, e.args),
              )
            )
              superseded = true;
            const event = logs.find(
              (e) =>
                e.args.nonceNullifier === expected &&
                e.args.registryLeaf === BigInt(pending.record.registryLeaf),
            );
            if (event) {
              if (event.blockNumber === null || event.blockHash === null)
                throw new Error("Registry event has no confirmed block");
              const record = {
                ...pending.record,
                epoch: String(event.args.epoch),
                leafIndex: String(event.args.registryIndex),
                txHash: event.transactionHash,
              };
              const snapshot = await syncConfirmedBlock({ blockNumber: event.blockNumber, blockHash: event.blockHash });
              snapshot.state.isActive(record, data.identity.nullifyingSecret);
              appendConfirmedLeaf(
                scope,
                record,
                pending.id,
                event.args,
              );
              found = true;
              break;
            }
          }
          if (!found) {
            const nonce = await client.readContract({
              address: scope.registry as Address,
              abi: registryAbi,
              functionName: "nonceNullifierLeaves",
              args: [expected],
            });
            if ((nonce[0] !== 0n || nonce[1] !== 0n) && !superseded)
              throw new Error(
                "Nonce is consumed without a matching configuration event; restore the complete recovery history",
              );
            const latest = readRecovery(scope);
            latest.pending = latest.pending.filter((p) => p.id !== pending.id);
            if (!latest.drafts.some((p) => p.id === pending.id))
              latest.drafts.push(pending);
            saveRecovery(latest);
          }
        }
      }
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey }),
  });
  return {
    ...query,
    refetch: async () => {
      const refreshed = await query.refetch();
      if (initialNonce.isError && refreshed.data?.blockHash === snapshot?.blockHash) await initialNonce.refetch();
    },
    error: query.error ?? (recovery?.leaves.length === 0 ? initialNonce.error : null),
    initialNonceUsed: initialNonce.data,
    change, resolve, phase, elapsed, submittedHash,
  };
}
