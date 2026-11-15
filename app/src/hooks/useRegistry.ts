import { savedReplacement } from "./registryRecovery";
import { useMemo, useState, useEffect } from "react";
import { createPublicClient, encodeFunctionData, http, parseEventLogs, type Address } from "viem";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useWalletClient, useSwitchChain } from "wagmi";
import { config } from "../lib/config";
import {
  loadRegistry,
  nextNonce,
  prepareRegistryChange,
  registryAbi,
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
  readRecovery,
  saveRecovery,
  savePendingWrite,
  type RecoveryScope,
} from "../lib/storage";
export const registryQueryKey = (scope?: RecoveryScope) => [
  "registry",
  scope?.chainId,
  scope?.registry.toLowerCase(),
  scope?.wallet.toLowerCase(),
];
export function useRegistry(scope?: RecoveryScope) {
  const client = useMemo(
    () => createPublicClient({ transport: http(config.rollupRpc) }),
    [],
  );
  const queryClient = useQueryClient();
  const [phase, setPhase] = useState("");
  const [startedAt, setStartedAt] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const [submittedHash, setSubmittedHash] = useState<`0x${string}`>();
  const { data: wallet } = useWalletClient();
  const { switchChainAsync } = useSwitchChain();
  const queryKey = registryQueryKey(scope);
  const query = useQuery({
    queryKey,
    enabled:
      !!scope &&
      !!config.rollupRpc &&
      config.deploymentStartBlock !== undefined,
    queryFn: async () => {
      if (!scope || config.deploymentStartBlock === undefined)
        throw new Error("Registry configuration missing");
      if ((await client.getChainId()) !== scope.chainId)
        throw new Error("RollupX RPC chain mismatch");
      const snapshot = await loadRegistry(client, {
        address: scope.registry as Address,
        fromBlock: config.deploymentStartBlock,
      });
      if (snapshot.chainId !== scope.chainId)
        throw new Error("RollupX RPC chain mismatch");
      const recovery = readRecovery(scope);
      const nonceUsed = recovery.identity
        ? await client.readContract({
            address: scope.registry as Address,
            abi: [
              {
                type: "function",
                name: "nonceNullifierLeaves",
                stateMutability: "view",
                inputs: [{ name: "nullifier", type: "uint256" }],
                outputs: [{ type: "uint256" }, { type: "uint256" }],
              },
            ],
            functionName: "nonceNullifierLeaves",
            args: [
              nonceNullifier(
                recovery.identity.nullifyingSecret,
                scope.wallet as Address,
                "0",
              ),
            ],
            blockNumber: snapshot.blockNumber,
          })
        : undefined;
      return {
        snapshot,
        recovery,
        initialNonceUsed: nonceUsed ? nonceUsed[1] !== 0n : undefined,
      };
    },
    refetchOnWindowFocus: false,
  });
  const change = useMutation({
    mutationFn: async (input: {
      identity: KeystoreIdentity;
      signer: SignerConfig;
      owner?: KeystoreLeafRecord;
      previous?: KeystoreLeafRecord;
    }) => {
      if (!scope || !wallet || config.deploymentStartBlock === undefined)
        throw new Error("Connect wallet and configure registry");
      if ((await client.getChainId()) !== scope.chainId)
        throw new Error("RollupX RPC chain mismatch");
      if (
        input.owner
          ? BigInt(input.owner.keystore.signer.address) !==
            BigInt(wallet.account.address)
          : wallet.account.address.toLowerCase() !== scope.wallet.toLowerCase()
      )
        throw new Error("Connect the selected active owner wallet");
      const relayResponse = await fetch("/api/registry");
      const relay = await relayResponse.json();
      if (!relayResponse.ok)
        throw new Error(relay.error ?? "Registry submission is unavailable");
      if (relay.chainId !== scope.chainId ||
          relay.registry?.toLowerCase() !== scope.registry.toLowerCase())
        throw new Error("App and registry submission server configuration differ");
      setPhase("Switching wallet network…");
      await switchChainAsync({ chainId: scope.chainId });
      setPhase("Checking registry…");
      const snapshot = await loadRegistry(client, {
        address: scope.registry as Address,
        fromBlock: config.deploymentStartBlock,
      });
      if (snapshot.chainId !== scope.chainId)
        throw new Error("RollupX RPC chain mismatch");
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
        signTypedData: async (data) => {
          setPhase("Approve signer configuration in your wallet…");
          return wallet.signTypedData({ ...data, account: wallet.account });
        },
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
      savePendingWrite(scope, { id, record: draft });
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
      const events = parseEventLogs({
        abi: registryAbi,
        logs: receipt.logs,
        eventName: "AccountSet",
      });
      const event = events.find(
        (e) =>
          e.address.toLowerCase() === scope.registry.toLowerCase() &&
          e.args.registryLeaf === prepared.entry.registryLeaf &&
          e.args.nonceNullifier === prepared.entry.nonceNullifier,
      );
      if (!event)
        throw new Error("Registry event missing; pending recovery retained");
      appendConfirmedLeaf(
        scope,
        {
          ...draft,
          epoch: String(event.args.epoch),
          leafIndex: String(event.args.registryIndex),
          txHash,
        },
        id,
      );
      return txHash;
    },
    onMutate: () => {
      setPhase("Checking registry…");
      setStartedAt(Date.now());
      setElapsed(0);
      setSubmittedHash(undefined);
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey }),
  });
  useEffect(() => {
    if (!change.isPending) return;
    const timer = setInterval(
      () => setElapsed(Math.floor((Date.now() - startedAt) / 1000)),
      1000,
    );
    return () => clearInterval(timer);
  }, [change.isPending, startedAt]);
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
          const event = parseEventLogs({
            abi: registryAbi,
            logs: receipt.logs,
            eventName: "AccountSet",
          }).find(
            (e) =>
              e.address.toLowerCase() === scope.registry.toLowerCase() &&
              e.args.nonceNullifier === expected &&
              e.args.registryLeaf === BigInt(pending.record.registryLeaf),
          );
          if (!event)
            throw new Error(
              "Confirmed receipt does not contain the expected registry write",
            );
          appendConfirmedLeaf(
            scope,
            {
              ...pending.record,
              epoch: String(event.args.epoch),
              leafIndex: String(event.args.registryIndex),
              txHash: pending.txHash,
            },
            pending.id,
          );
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
              appendConfirmedLeaf(
                scope,
                {
                  ...pending.record,
                  epoch: String(event.args.epoch),
                  leafIndex: String(event.args.registryIndex),
                  txHash: event.transactionHash,
                },
                pending.id,
              );
              found = true;
              break;
            }
          }
          if (!found) {
            const nonce = await client.readContract({
              address: scope.registry as Address,
              abi: [
                {
                  type: "function",
                  name: "nonceNullifierLeaves",
                  stateMutability: "view",
                  inputs: [{ type: "uint256" }],
                  outputs: [{ type: "uint256" }, { type: "uint256" }],
                },
              ],
              functionName: "nonceNullifierLeaves",
              args: [expected],
            });
            if (nonce[1] !== 0n && !superseded)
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
  return { ...query, change, resolve, phase, elapsed, submittedHash };
}
