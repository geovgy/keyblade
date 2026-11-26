import { expect, test } from "bun:test";
import { QueryClient } from "@tanstack/react-query";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import {
  createPublicClient,
  custom,
  domainSeparator,
  toHex,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import registryArtifact from "../../circuits/circuits/main/registry_set/target/registry_set.json";
import authorizationArtifact from "../../circuits/circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json";
import {
  FIELD,
  hash,
  nonceNullifier,
  type KeystoreIdentity,
  type KeystoreLeafRecord,
  type SignerConfig,
} from "../src/lib/keystore";
import {
  buildAuthorizationInputs,
  buildRegistryChangeInputs,
  loadRegistry,
  registryRoot,
  nextNonce,
  RegistryState,
  type AccountSetLog,
  type RegistryChangeOptions,
  type RegistrySnapshot,
} from "../src/lib/registry";
import { PASSKEY_VK_HASH } from "../src/lib/passkey";
import { createRegistrySynchronizer } from "../src/lib/registry-sync";
import { refreshRegistryThrough, registryQueryOptions } from "../src/hooks/registryQuery";

const registryCircuit = registryArtifact as CompiledCircuit;
const authorizationCircuit = authorizationArtifact as CompiledCircuit;
const wallet = privateKeyToAccount(`0x${"01".repeat(32)}`);
const other = privateKeyToAccount(`0x${"02".repeat(32)}`);
const third = privateKeyToAccount(`0x${"03".repeat(32)}`);
const registryAddress = `0x${"11".repeat(20)}` as Address;
const digest = `0x${"ab".repeat(32)}` as Hex;
const identity: KeystoreIdentity = {
  ethAddress: wallet.address,
  nullifyingSecret: "42",
  accountAddress: String(hash([wallet.address, hash([42n])])),
};
const signer = (address = wallet.address, isOwner = true): SignerConfig => ({
  address,
  isOwner,
  ecdsaEnabled: true,
  authProofVkHash: "0x00",
  permissionHash: "0x00",
});
function snapshot(): RegistrySnapshot {
  return {
    state: new RegistryState(),
    currentEpoch: 0n,
    chainId: 31337,
    address: registryAddress,
    blockNumber: 100n,
    blockHash: `0x${"22".repeat(32)}`,
  };
}
const signTypedData: RegistryChangeOptions["signTypedData"] = (data) =>
  wallet.signTypedData(data);
async function change(
  s: RegistrySnapshot,
  nonce: bigint,
  config: SignerConfig,
  owner?: KeystoreLeafRecord,
  previous?: KeystoreLeafRecord,
) {
  return buildRegistryChangeInputs(
    {
      snapshot: s,
      identity,
      nonce,
      signer: config,
      owner,
      previous,
      signTypedData,
    },
    registryCircuit,
  );
}
type Built = Awaited<ReturnType<typeof change>>;
function append(s: RegistrySnapshot, built: Built, epoch = s.currentEpoch) {
  const index = s.state.epoch(epoch).registry.size;
  const p = built.expectedPublicInputs;
  s.state.apply({
    epoch,
    registryIndex: BigInt(index),
    registryLeaf: p[6],
    previousTreeEpoch: p[2],
    nonceNullifier: p[7],
    updateNullifier: p[8],
  });
  return {
    keystore: built.keystore,
    epoch: String(epoch),
    leafIndex: String(index),
    nonce: built.nonce,
    registryLeaf: String(p[6]),
  } satisfies KeystoreLeafRecord;
}
async function executeRegistry(built: Built) {
  const result = await new Noir(registryCircuit).execute(built.inputs);
  const output = result.returnValue as Record<string, string>;
  expect(
    [
      "auth_roots_hash",
      "previous_roots_hash",
      "nonce_roots_hash",
      "registry_leaf",
      "nonce_nullifier",
      "update_nullifier",
      "eip712_domain_hi",
      "eip712_domain_lo",
    ].map((key) => BigInt(output[key])),
  ).toEqual(built.expectedPublicInputs.slice(3));
}

test("a browser-created identity authorizes bootstrap with its wallet and registers a passkey owner", async () => {
  const options = { snapshot: snapshot(), identity: { ...identity, generatedWallet: true as const }, nonce: 0n, signTypedData };
  await expect(buildRegistryChangeInputs({ ...options, signer: signer() }, registryCircuit))
    .rejects.toThrow("reserved for account setup");
  await expect(buildRegistryChangeInputs({ ...options, signer: signer(other.address) }, registryCircuit))
    .rejects.toThrow("Register a passkey as the first owner");
  const built = await buildRegistryChangeInputs({
    ...options,
    signer: { ...signer(other.address), ecdsaEnabled: false, authProofVkHash: PASSKEY_VK_HASH },
  }, registryCircuit);
  expect(built.keystore.signer.address).toBe(other.address);
  expect(built.inputs.signature).toEqual(expect.objectContaining({ _is_some: true }));
  await executeRegistry(built);
});

test("app builders execute genuine Noir bootstrap, add, update, delete, and authorization witnesses", async () => {
  const s = snapshot(),
    history: KeystoreLeafRecord[] = [];
  const bootstrap = await change(s, 0n, signer());
  expect(bootstrap.inputs.owner).toEqual(
    expect.objectContaining({ leaf_index: "0" }),
  );
  expect(bootstrap.inputs.previous_nonce_proof).toEqual(
    expect.objectContaining({
      leafIdx: "0",
      leafKey: "0",
      siblings: Array(64).fill("0"),
    }),
  );
  await executeRegistry(bootstrap);
  const owner = append(s, bootstrap);
  history.push(owner);
  const addition = await change(
    s,
    nextNonce(history),
    signer(other.address),
    owner,
  );
  await executeRegistry(addition);
  const target = append(s, addition);
  history.push(target);
  const numericTarget = {
    ...target,
    keystore: {
      ...target.keystore,
      eth_address: BigInt(target.keystore.eth_address).toString(),
      signer: {
        ...target.keystore.signer,
        address: BigInt(target.keystore.signer.address).toString(),
      },
    },
  };
  const auth = await buildAuthorizationInputs(
    {
      snapshot: s,
      leaf: numericTarget,
      secret: "42",
      blinding: "17",
      digest,
      signature: await other.sign({ hash: digest }),
    },
    authorizationCircuit,
  );
  const authorized = (await new Noir(authorizationCircuit).execute(auth))
    .returnValue as Record<string, string | boolean>;
  expect(BigInt(authorized.account_address as string)).toBe(
    hash([identity.accountAddress, 17n]),
  );
  expect(BigInt(authorized.authorization_nullifier as string)).toBe(
    hash([
      "42",
      identity.accountAddress,
      17n,
      BigInt(`0x${digest.slice(2, 34)}`),
      BigInt(`0x${digest.slice(34)}`),
    ]),
  );
  expect(authorized.is_owner).toBe(true);
  const tamperedAuthorization = structuredClone(auth);
  tamperedAuthorization.hashed_message[0] ^= 1;
  await expect(
    new Noir(authorizationCircuit).execute(tamperedAuthorization),
  ).rejects.toThrow();
  const modified = { ...signer(other.address), permissionHash: "0x123" as Hex };
  const update = await change(s, nextNonce(history), modified, owner, target);
  await executeRegistry(update);
  const replacement = append(s, update);
  history.push(replacement);
  expect(() => s.state.witness(target, "42")).toThrow("revoked");
  const promoted = await buildAuthorizationInputs(
    { snapshot: s, leaf: replacement, secret: "42", blinding: "17", digest,
      signature: await other.sign({ hash: digest }) }, authorizationCircuit,
  );
  await new Noir(authorizationCircuit).execute(promoted);
  // Growing the tree preserves the same physical index and revocation key.
  const fourth = await change(
    s,
    nextNonce(history),
    signer(third.address, false),
    owner,
  );
  await executeRegistry(fourth);
  history.push(append(s, fourth));
  const active = await buildAuthorizationInputs(
    {
      snapshot: s,
      leaf: replacement,
      secret: "42",
      blinding: "17",
      digest,
      signature: await other.sign({ hash: digest }),
    },
    authorizationCircuit,
  );
  const activeOutput = (await new Noir(authorizationCircuit).execute(active))
    .returnValue as Record<string, string>;
  expect(BigInt(activeOutput.permission_hash)).toBe(0x123n);
  const deletion = await change(
    s,
    nextNonce(history),
    {
      address: `0x${"00".repeat(20)}`,
      isOwner: false,
      ecdsaEnabled: false,
      authProofVkHash: "0x00",
      permissionHash: "0x00",
    },
    owner,
    replacement,
  );
  await executeRegistry(deletion);
  const tombstone = append(s, deletion);
  history.push(tombstone);
  expect(tombstone.keystore.signer).toEqual({
    address: `0x${"00".repeat(20)}`,
    is_owner: false,
    ecdsa_enabled: false,
    auth_proof_vk_hash: "0",
    permission_hash: "0",
  });
  expect(() => s.state.witness(replacement, "42")).toThrow("revoked");
  await expect(
    buildAuthorizationInputs(
      {
        snapshot: s,
        leaf: tombstone,
        secret: "42",
        blinding: "17",
        digest,
        signature: await other.sign({ hash: digest }),
      },
      authorizationCircuit,
    ),
  ).rejects.toThrow("does not allow ECDSA");
  expect(history.map((leaf) => leaf.nonce)).toEqual(["0", "1", "2", "3", "4"]);
  expect(nextNonce(history)).toBe(5n);
}, 60_000);

test("owner, previous target, and preceding nonce may be in different epochs", async () => {
  const s = snapshot();
  const first = await change(s, 0n, signer());
  const owner = append(s, first);
  s.currentEpoch = 1n;
  const added = await change(s, 1n, signer(other.address), owner);
  await executeRegistry(added);
  const target = append(s, added);
  const update = await change(
    s,
    2n,
    { ...signer(other.address), permissionHash: "0x321" },
    owner,
    target,
  );
  expect(update.inputs.auth_tree_epoch).toBe("0");
  expect(update.inputs.previous_tree_epoch).toBe("1");
  expect(update.inputs.nonce_tree_epoch).toBe("1");
  await executeRegistry(update);
  append(s, update);
  expect(() => s.state.witness(target, "42")).toThrow("revoked");
  expect(s.state.witness(owner, "42").leaf_index).toBe("0");
}, 30_000);

test("typed signatures bind the exact domain, full account, nonce and desired configuration", async () => {
  const s = snapshot();
  const built = await change(s, 0n, signer());
  const domain = domainSeparator({
    domain: {
      name: "AccountRegistry",
      version: "1",
      chainId: s.chainId,
      verifyingContract: s.address,
    },
  });
  expect(built.inputs.eip712_domain).toEqual([
    ...Buffer.from(domain.slice(2), "hex"),
  ]);
  expect(built.expectedPublicInputs[9]).toBe(
    BigInt(`0x${domain.slice(2, 34)}`),
  );
  expect(BigInt(identity.accountAddress)).toBeGreaterThan(2n ** 160n);
  const changed = structuredClone(built.inputs);
  changed.new_keystore.signer.permission_hash = "1";
  await expect(new Noir(registryCircuit).execute(changed)).rejects.toThrow();
  const wrongDomain = structuredClone(built.inputs);
  wrongDomain.eip712_domain[0] ^= 1;
  await expect(
    new Noir(registryCircuit).execute(wrongDomain),
  ).rejects.toThrow();
  const wrongNonce = structuredClone(built.inputs);
  wrongNonce.nonce = "1";
  await expect(new Noir(registryCircuit).execute(wrongNonce)).rejects.toThrow();
}, 30_000);

test("invalid owners, identities, fields and nonce progression fail before wallet signing", async () => {
  const s = snapshot();
  const owner = append(s, await change(s, 0n, signer()));
  let signs = 0;
  const options: RegistryChangeOptions = {
    snapshot: s,
    identity,
    nonce: 1n,
    signer: signer(),
    owner,
    signTypedData: async (data) => {
      signs++;
      return signTypedData(data);
    },
  };
  await expect(
    buildRegistryChangeInputs({ ...options, nonce: 0n }, registryCircuit),
  ).rejects.toThrow("already used");
  await expect(
    buildRegistryChangeInputs({ ...options, nonce: 2n }, registryCircuit),
  ).rejects.toThrow("Previous nonce missing");
  await expect(
    buildRegistryChangeInputs(
      {
        ...options,
        owner: {
          ...owner,
          keystore: {
            ...owner.keystore,
            signer: { ...owner.keystore.signer, is_owner: false },
          },
        },
      },
      registryCircuit,
    ),
  ).rejects.toThrow("must be an owner");
  await expect(
    buildRegistryChangeInputs(
      { ...options, identity: { ...identity, accountAddress: "1" } },
      registryCircuit,
    ),
  ).rejects.toThrow("does not match");
  await expect(
    buildRegistryChangeInputs(
      { ...options, signer: { ...signer(), permissionHash: toHex(FIELD) } },
      registryCircuit,
    ),
  ).rejects.toThrow("FIELD");
  await expect(
    buildRegistryChangeInputs({ ...options, nonce: FIELD }, registryCircuit),
  ).rejects.toThrow("FIELD");
  expect(() => s.state.witness(owner, "43")).toThrow("does not match");
  expect(signs).toBe(0);
  expect(() => nextNonce([{ ...owner, nonce: String(FIELD - 1n) }])).toThrow(
    "FIELD",
  );
});

function loaderFixture(
  mode:
    "normal" | "missing" | "roots" | "reorg" | "chain" | "removed" = "normal",
) {
  const state = new RegistryState();
  const events: AccountSetLog[] = [0n, 1n].map((i) => ({
    epoch: 0n,
    registryIndex: i,
    registryLeaf: 100n + i,
    previousTreeEpoch: 0n,
    nonceNullifier: 1000n + i,
    updateNullifier: 2000n + i,
  }));
  for (const event of events) state.apply(event);
  const root = state.epoch(0n);
  let blocks = 0;
  const ranges: { fromBlock: bigint; toBlock: bigint }[] = [];
  const reads: bigint[] = [];
  const client = {
    chain: { id: 31337 },
    getChainId: async () => (mode === "chain" ? 1 : 31337),
    getBlockNumber: async () => 4005n,
    getBlock: async ({ blockNumber }: { blockNumber: bigint }) => {
      reads.push(blockNumber);
      return {
        hash: toHex(mode === "reorg" && blocks++ > 0 ? 2n : 1n, { size: 32 }),
      };
    },
    getLogs: async (range: { fromBlock: bigint; toBlock: bigint }) => {
      ranges.push(range);
      return range.fromBlock === 0n
        ? [...events]
            .reverse()
            .filter((event) => mode !== "missing" || event.registryIndex !== 0n)
            .map((event) => ({
              args: event,
              blockNumber: 100n,
              logIndex: Number(event.registryIndex),
              removed: mode === "removed",
            }))
        : [];
    },
    readContract: async ({
      functionName,
      blockNumber,
    }: {
      functionName: string;
      blockNumber: bigint;
    }) => {
      reads.push(blockNumber);
      return functionName === "currentEpoch"
        ? 0n
        : [registryRoot(root.registry), mode === "roots" ? 1n : root.nullifiers.root];
    },
  } as unknown as PublicClient;
  return { client, ranges, reads, state };
}
test("loader sorts complete logs and pins all reads while paging provider ranges", async () => {
  const fixture = loaderFixture();
  const loaded = await loadRegistry(fixture.client, {
    address: registryAddress,
    fromBlock: 0n,
  });
  expect(loaded.state.epoch(0n).registry.leaves).toEqual([100n, 101n]);
  expect(loaded.state.epoch(0n).nullifiers.root).toBe(
    fixture.state.epoch(0n).nullifiers.root,
  );
  expect(fixture.ranges.map((r) => [r.fromBlock, r.toBlock])).toEqual([
    [0n, 1999n],
    [2000n, 3999n],
    [4000n, 4005n],
  ]);
  expect(fixture.reads.every((block) => block === 4005n)).toBe(true);
  expect(loaded.blockHash).toBe(toHex(1n, { size: 32 }));
});
test("loader includes a newly confirmed block even when the RPC client has cached an older head", async () => {
  let head = 4004n;
  const live = createPublicClient({ cacheTime: 60_000, transport: custom({ request: async () => toHex(head) }) });
  expect(await live.getBlockNumber()).toBe(4004n);
  head = 4005n;
  expect(await live.getBlockNumber()).toBe(4004n);
  const fixture = loaderFixture();
  fixture.client.getBlockNumber = live.getBlockNumber;
  const loaded = await loadRegistry(fixture.client, { address: registryAddress, fromBlock: 0n });
  expect(loaded.blockNumber).toBe(4005n);
  expect(fixture.ranges.at(-1)?.toBlock).toBe(4005n);
});
for (const [mode, message] of [
  ["missing", "unordered"],
  ["roots", "roots differ"],
  ["reorg", "reorganized"],
  ["chain", "configured chain"],
  ["removed", "log position"],
] as const) {
  test(`loader rejects ${mode} evidence`, async () => {
    await expect(
      loadRegistry(loaderFixture(mode).client, {
        address: registryAddress,
        fromBlock: 0n,
      }),
    ).rejects.toThrow(message);
  });
}

function checkpointFixture() {
  let head = 10n;
  let fork = 0n;
  let omitSuffix = false;
  let pauseNextLogs: (() => Promise<void>) | undefined;
  let events = [{
    blockNumber: 7n, logIndex: 0, removed: false,
    args: { epoch: 0n, registryIndex: 0n, registryLeaf: 100n, previousTreeEpoch: 0n, nonceNullifier: 1000n, updateNullifier: 2000n },
  }];
  const ranges: [bigint, bigint][] = [];
  const client = {
    chain: { id: 31337 },
    getChainId: async () => 31337,
    getBlockNumber: async () => head,
    getBlock: async ({ blockNumber }: { blockNumber: bigint }) => ({ hash: toHex(blockNumber + fork, { size: 32 }) }),
    getLogs: async ({ fromBlock, toBlock }: { fromBlock: bigint; toBlock: bigint }) => {
      ranges.push([fromBlock, toBlock]);
      const pause = pauseNextLogs;
      pauseNextLogs = undefined;
      if (pause) await pause();
      return events.filter(event => fromBlock <= event.blockNumber && event.blockNumber <= toBlock && (!omitSuffix || event.blockNumber <= 10n));
    },
    readContract: async ({ blockNumber, functionName, args }: { blockNumber: bigint; functionName: string; args?: [bigint] }) => {
      const state = new RegistryState();
      const prefix = events.filter(event => event.blockNumber <= blockNumber);
      for (const event of prefix) state.apply(event.args);
      if (functionName === "currentEpoch") return prefix.at(-1)?.args.epoch ?? 0n;
      const epoch = state.epoch(args![0]);
      return [registryRoot(epoch.registry), epoch.nullifiers.root];
    },
  } as unknown as PublicClient;
  const storage = new Map<string, string>();
  const sync = () => createRegistrySynchronizer(client, { address: registryAddress, chainId: 31337, fromBlock: 5n }, () => ({
    getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => { storage.set(key, value); },
  }));
  return {
    ranges, storage, sync,
    holdLogs: () => {
      let pinned!: () => void;
      let release!: () => void;
      const started = new Promise<void>(resolve => { pinned = resolve; });
      const hold = new Promise<void>(resolve => { release = resolve; });
      pauseNextLogs = () => { pinned(); return hold; };
      return { started, release };
    },
    append: () => {
      head = 12n;
      events.push({
        blockNumber: 11n, logIndex: 0, removed: false,
        args: { epoch: 1n, registryIndex: 0n, registryLeaf: 101n, previousTreeEpoch: 0n, nonceNullifier: 1001n, updateNullifier: 2001n },
      });
    },
    dropSuffix: (drop: boolean) => { omitSuffix = drop; },
    reorganize: (height: bigint) => {
      head = height;
      fork += 100n;
      events = [{ ...events[0], args: { ...events[0].args, registryLeaf: 202n } }];
    },
  };
}

test("refresh and browser reload at an unchanged registry head make zero log requests", async () => {
  const fixture = checkpointFixture();
  const refresh = fixture.sync();
  const [first, unchanged] = await Promise.all([refresh(), refresh()]);
  expect(unchanged).toBe(first);
  expect(fixture.ranges).toEqual([[5n, 10n]]);
  fixture.ranges.length = 0;
  const restored = await fixture.sync()();
  expect(restored.blockHash).toBe(first.blockHash);
  expect(restored.state.exportCheckpoint()).toEqual(first.state.exportCheckpoint());
  expect(fixture.ranges).toEqual([]);
});

test("an advancing checkpoint applies only the suffix and keeps prior roots intact after a failed verification", async () => {
  const fixture = checkpointFixture();
  const refresh = fixture.sync();
  const original = await refresh();
  const originalTrees = original.state.exportCheckpoint();
  fixture.append();
  fixture.ranges.length = 0;
  fixture.dropSuffix(true);
  await expect(refresh()).rejects.toThrow("Incomplete registry epoch history");
  expect(original.state.exportCheckpoint()).toEqual(originalTrees);
  fixture.dropSuffix(false);
  const extended = await refresh();
  expect(fixture.ranges).toEqual([[11n, 12n], [11n, 12n]]);
  expect(extended.currentEpoch).toBe(1n);
  expect(extended.state.epoch(1n).registry.leaves).toEqual([101n]);
  expect(extended.state.epoch(0n).nullifiers.root).not.toBe(original.state.epoch(0n).nullifiers.root);
  expect(original.state.exportCheckpoint()).toEqual(originalTrees);
});

test.each([10n, 13n])("a reorganized checkpoint rebuilds from deployment at head %s", async height => {
  const fixture = checkpointFixture();
  const refresh = fixture.sync();
  const original = await refresh();
  fixture.reorganize(height);
  fixture.ranges.length = 0;
  const replacement = await refresh();
  expect(fixture.ranges).toEqual([[5n, height]]);
  expect(replacement.blockHash).not.toBe(original.blockHash);
  expect(replacement.state.epoch(0n).registry.leaves).toEqual([202n]);
});

test("a corrupted stored tree rebuilds even when the checkpoint block hash matches", async () => {
  const fixture = checkpointFixture();
  await fixture.sync()();
  const [key, value] = [...fixture.storage][0];
  const corrupt = JSON.parse(value);
  corrupt.epochs[0].leaves[0] = "1";
  fixture.storage.set(key, JSON.stringify(corrupt));
  fixture.ranges.length = 0;
  const rebuilt = await fixture.sync()();
  expect(fixture.ranges).toEqual([[5n, 10n]]);
  expect(rebuilt.state.epoch(0n).registry.leaves).toEqual([100n]);
});

test("an older in-flight refresh cannot overwrite a checkpoint published by another tab", async () => {
  const fixture = checkpointFixture();
  const { started, release } = fixture.holdLogs();
  const older = fixture.sync()();
  await started;
  try {
    fixture.append();
    expect((await fixture.sync()()).blockNumber).toBe(12n);
  } finally {
    release();
  }
  expect((await older).blockNumber).toBe(10n);
  const saved = JSON.parse([...fixture.storage.values()][0]);
  expect(saved.blockNumber).toBe("12");
});

test("receipt recovery refetches after joining an older in-flight registry query", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  let finishInitial!: () => void;
  const hold = new Promise<void>(resolve => { finishInitial = resolve; });
  const heights: bigint[] = [];
  let head = 10n;
  const options = {
    ...registryQueryOptions({ chainId: 31337, registry: registryAddress }),
    queryFn: async () => {
      const blockNumber = head;
      heights.push(blockNumber);
      await hold;
      return { ...snapshot(), blockNumber };
    },
  };
  const initial = client.fetchQuery(options);
  head = 11n;
  const recovery = refreshRegistryThrough(client, options, head);
  finishInitial();
  expect((await initial).blockNumber).toBe(10n);
  expect((await recovery).blockNumber).toBe(11n);
  expect(client.getQueryData(options.queryKey)?.blockNumber).toBe(11n);
  expect(heights).toEqual([10n, 11n]);

  await expect(refreshRegistryThrough(client, options, 12n)).rejects.toThrow("has not reached the confirmed transaction block");
  expect(client.getQueryData(options.queryKey)?.blockNumber).toBe(11n);
  client.clear();
});

test("event reconstruction rejects duplicates without inserting a partial registry leaf", () => {
  const s = snapshot();
  const first = {
    epoch: 0n,
    registryIndex: 0n,
    registryLeaf: 1n,
    previousTreeEpoch: 0n,
    nonceNullifier: 2n,
    updateNullifier: 3n,
  };
  s.state.apply(first);
  expect(() => s.state.apply({ ...first, registryIndex: 1n })).toThrow(
    "duplicate",
  );
  expect(s.state.epoch(0n).registry.leaves).toEqual([1n]);
  expect(
    s.state.findNullifier(nonceNullifier("42", wallet.address, "0")),
  ).toBeUndefined();
});
