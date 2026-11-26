import { LeanIMT } from "@zk-kit/lean-imt";
import { IndexedMerkleTree, type IMTNode, type IMTProof } from "indexed-merkle-tree";
import {
  BlockNotFoundError,
  domainSeparator,
  hashTypedData,
  hexToBytes,
  isAddress,
  parseAbi,
  toHex,
  type PublicClient,
  type Address,
  type Hex,
} from "viem";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import {
  accountAddress,
  accountConfigTypes,
  assertDigest,
  assertIdentity,
  field,
  hash,
  makeKeystore,
  nonceNullifier,
  registryLeaf,
  signatureWitness,
  updateNullifier,
  type Keystore,
  type KeystoreIdentity,
  type KeystoreLeafRecord,
  type SignerConfig,
} from "./keystore";
import { Prover, emptyInput } from "./prover";
import { PASSKEY_VK_HASH, isPasskeySigner, type RecursiveAuthProof } from "./passkey";

export type AccountSetLog = {
  epoch: bigint;
  registryIndex: bigint;
  registryLeaf: bigint;
  previousTreeEpoch: bigint;
  updateNullifier: bigint;
  nonceNullifier: bigint;
};
export function formatIMTProof(p: IMTProof) {
  if (p.siblings.length > 64)
    throw new Error("Nullifier tree exceeds circuit depth");
  return {
    leafIdx: p.leafIdx,
    leafKey: String(p.leaf.key),
    leafNextIdx: p.leaf.nextIdx,
    leafNextKey: String(p.leaf.nextKey),
    leafValue: String(p.leaf.value),
    root: String(p.root),
    siblings: p.siblings
      .map(String)
      .concat(Array(64 - p.siblings.length).fill("0")),
  };
}
export function registryRoot(tree: LeanIMT<bigint>) {
  return tree.root ?? 0n;
}
const hashPair = (a: bigint, b: bigint) => hash([a, b]);

type RegistryTrees = { registry: LeanIMT<bigint>; nullifiers: IndexedMerkleTree };
type StoredEpoch = { epoch: string; leaves: string[]; nullifiers: { key: string; nextIdx: number; nextKey: string; value: string }[] };
class RegistryHistoryError extends Error {}

export class RegistryState {
  private epochs = new Map<string, RegistryTrees>();
  private lastEpoch = 0n;

  epochNumbers() {
    return [...this.epochs.keys()].map(BigInt);
  }

  clone() {
    const copy = new RegistryState();
    copy.lastEpoch = this.lastEpoch;
    for (const [epoch, trees] of this.epochs) {
      const nullifiers = new IndexedMerkleTree(hash);
      nullifiers.nodes = trees.nullifiers.nodes.map(node => ({ ...node }));
      nullifiers.root = trees.nullifiers.root;
      copy.epochs.set(epoch, { registry: LeanIMT.import(hashPair, trees.registry.export()), nullifiers });
    }
    return copy;
  }

  exportCheckpoint(): StoredEpoch[] {
    return [...this.epochs].map(([epoch, { registry, nullifiers }]) => ({
      epoch,
      leaves: registry.leaves.map(String),
      nullifiers: nullifiers.nodes.map(({ key, nextIdx, nextKey, value }) => ({ key: String(key), nextIdx, nextKey: String(nextKey), value: String(value) })),
    }));
  }

  static restoreCheckpoint(epochs: StoredEpoch[]) {
    const state = new RegistryState();
    for (const { epoch, leaves, nullifiers: saved } of epochs) {
      const epochNumber = field(epoch, "Epoch");
      if (state.epochs.has(String(epochNumber))) throw new Error("Duplicate checkpoint epoch");
      const registry = new LeanIMT(hashPair, leaves.map(leaf => field(leaf, "Registry leaf")));
      const nullifiers = new IndexedMerkleTree(hash);
      nullifiers.nodes = saved.map(({ key, nextIdx, nextKey, value }): IMTNode => {
        if (!Number.isSafeInteger(nextIdx) || nextIdx < 0 || nextIdx >= saved.length)
          throw new Error("Invalid checkpoint nullifier index");
        return { key: field(key), nextIdx, nextKey: field(nextKey), value: field(value) };
      });
      if (nullifiers.nodes[0]?.key !== 0n) throw new Error("Invalid checkpoint nullifier sentinel");
      nullifiers.root = nullifiers.generateProof(0n).root;
      state.epochs.set(String(epochNumber), { registry, nullifiers });
      if (epochNumber > state.lastEpoch) state.lastEpoch = epochNumber;
    }
    return state;
  }

  epoch(epoch: string | bigint) {
    const key = String(field(epoch, "Epoch"));
    if (!this.epochs.has(key))
      this.epochs.set(key, {
        registry: new LeanIMT(hashPair),
        nullifiers: new IndexedMerkleTree(hash),
      });
    return this.epochs.get(key)!;
  }
  apply(log: AccountSetLog) {
    for (const [name, value] of Object.entries(log)) field(value, name);
    if (log.epoch < this.lastEpoch || log.previousTreeEpoch > log.epoch)
      throw new RegistryHistoryError("Incomplete or unordered AccountSet history");
    const current = this.epoch(log.epoch),
      previous = this.epoch(log.previousTreeEpoch);
    if (
      log.registryIndex >= 2n ** 32n ||
      BigInt(current.registry.size) !== log.registryIndex
    )
      throw new RegistryHistoryError("Incomplete or unordered AccountSet history");
    if (
      log.nonceNullifier === 0n ||
      log.updateNullifier === 0n ||
      this.findNullifier(log.nonceNullifier) ||
      previous.nullifiers.nodes.some(
        (node) => node.key === log.updateNullifier,
      ) ||
      (current === previous && log.nonceNullifier === log.updateNullifier)
    )
      throw new RegistryHistoryError("Invalid or duplicate registry nullifier");
    current.registry.insert(log.registryLeaf);
    // Match AccountRegistry._setAccount insertion order, including rollover.
    current.nullifiers.insert(log.nonceNullifier, log.nonceNullifier);
    previous.nullifiers.insert(log.updateNullifier, log.updateNullifier);
    this.lastEpoch = log.epoch;
  }
  assertRoots(epoch: bigint, registryRoot: bigint, nullifierRoot: bigint) {
    const tree = this.epoch(epoch);
    if (
      (tree.registry.root ?? 0n) !== registryRoot ||
      tree.nullifiers.root !== nullifierRoot
    )
      throw new RegistryHistoryError("Reconstructed roots differ from pinned chain roots");
  }
  findNullifier(key: bigint) {
    field(key, "Nullifier");
    for (const [epoch, tree] of this.epochs) {
      if (tree.nullifiers.nodes.some((node) => node.key === key))
        return {
          epoch: BigInt(epoch),
          proof: tree.nullifiers.generateProof(key),
        };
    }
    return undefined;
  }
  private activeLeaf(record: KeystoreLeafRecord, secret: string) {
    field(secret, "Nullifying secret");
    if (hash([secret]) !== field(record.keystore.nullifying_public_key))
      throw new Error("Nullifying secret does not match saved leaf");
    const tree = this.epochs.get(String(field(record.epoch, "Epoch")));
    const index = Number(field(record.leafIndex, "Leaf index"));
    const leaf = registryLeaf(record.keystore);
    if (
      !tree ||
      !Number.isSafeInteger(index) ||
      index >= 2 ** 32 ||
      field(record.registryLeaf) !== leaf ||
      tree.registry.leaves[index] !== leaf
    )
      throw new Error("Saved leaf does not match registry history");
    if (tree.registry.depth > 32)
      throw new Error("Registry tree exceeds circuit depth");
    const key = updateNullifier(secret, record.leafIndex);
    if (tree.nullifiers.nodes.some((node) => node.key === key)) return undefined;
    return { tree, index, key };
  }
  isActive(record: KeystoreLeafRecord, secret: string) {
    return !!this.activeLeaf(record, secret);
  }
  witness(record: KeystoreLeafRecord, secret: string) {
    const active = this.activeLeaf(record, secret);
    if (!active) throw new Error("Leaf has been revoked");
    const { tree, index, key } = active;
    const proof = tree.registry.generateProof(index);
    // Restore absent siblings at their actual levels. LeanIMT.generateProof
    // compresses these levels and its index is not the registry event index.
    const siblings: string[] = [];
    let cursor = 0;
    let position = index;
    let width = tree.registry.size;
    for (let level = 0; level < 32; level++) {
      const sibling = position % 2 === 0 ? position + 1 : position - 1;
      siblings.push(sibling < width ? String(proof.siblings[cursor++]) : "0");
      position = Math.floor(position / 2);
      width = Math.ceil(width / 2);
    }
    if (cursor !== proof.siblings.length) throw new Error("Invalid registry proof shape");
    const exclusion = tree.nullifiers.generateExclusionProof(key);
    if (!exclusion) throw new Error("Unable to prove leaf is active");
    return {
      keystore: record.keystore,
      leaf_index: record.leafIndex,
      registry_size: String(tree.registry.size),
      registry_siblings: siblings,
      nullifier_proof: formatIMTProof(exclusion),
    };
  }
}
export const registryAbi = parseAbi([
  "event AccountSet(uint256 indexed epoch,uint256 indexed registryIndex,uint256 indexed registryLeaf,uint256 previousTreeEpoch,uint256 updateNullifier,uint256 nonceNullifier)",
  "function currentEpoch() view returns (uint256)",
  "function roots(uint256) view returns (uint256 registryRoot,uint256 nullifierRoot)",
  "function nonceNullifierLeaves(uint256 nullifier) view returns (uint256 epoch,uint256 leafIndex)",
  "function setAccount((uint256 authTreeEpoch,uint256 previousTreeEpoch,uint256 authRootsHash,uint256 previousRootsHash,uint256 nonceRootsHash,uint256 registryLeaf,uint256 nonceNullifier,uint256 updateNullifier) entry,bytes proof)",
]);
export type RegistrySnapshot = {
  state: RegistryState;
  currentEpoch: bigint;
  chainId: number;
  address: Address;
  blockNumber: bigint;
  blockHash: Hex;
};
type RegistrySource = { address: Address; fromBlock: bigint; blockNumber?: bigint; chainId?: number };
type Checkpoint = { snapshot: RegistrySnapshot; restored?: true };

async function verifyRegistryRoots(client: PublicClient, address: Address, blockNumber: bigint, state: RegistryState, base?: RegistryState) {
  const currentEpoch = await client.readContract({ address, abi: registryAbi, functionName: "currentEpoch", blockNumber });
  field(currentEpoch, "Current epoch");
  const known = state.epochNumbers();
  if (state === base && !known.includes(currentEpoch)) throw new RegistryHistoryError("Incomplete registry epoch history");
  const epochs = [...new Set([0n, ...known, currentEpoch])].sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
  if (epochs.some((epoch, index) => epoch !== BigInt(index)) || epochs.at(-1) !== currentEpoch)
    throw new RegistryHistoryError("Incomplete registry epoch history");
  for (const epoch of epochs) {
    const roots = await client.readContract({ address, abi: registryAbi, functionName: "roots", args: [epoch], blockNumber });
    state.assertRoots(epoch, ...roots);
  }
  return currentEpoch;
}

export async function loadRegistry(
  client: PublicClient,
  config: RegistrySource,
  checkpoint?: Checkpoint,
): Promise<RegistrySnapshot> {
  if (!isAddress(config.address, { strict: false }) || config.fromBlock < 0n)
    throw new Error("Invalid registry configuration");
  // A receipt may have arrived since the client's last cached head. Include it
  // when rebuilding active signers immediately after a registry transaction.
  const blockNumber = config.blockNumber ?? (await client.getBlockNumber({ cacheTime: 0 }));
  if (blockNumber < config.fromBlock)
    throw new Error("Registry deployment block is after the pinned block");
  const chainId = await client.getChainId();
  if (
    !Number.isSafeInteger(chainId) ||
    chainId <= 0 ||
    (config.chainId !== undefined && config.chainId !== chainId) ||
    (client.chain && client.chain.id !== chainId)
  )
    throw new Error("Registry RPC chain differs from the configured chain");
  const before = await client.getBlock({ blockNumber });
  if (!before.hash) throw new Error("Missing pinned registry block hash");
  let base = checkpoint?.snapshot;
  if (base && (base.chainId !== chainId || base.address.toLowerCase() !== config.address.toLowerCase() ||
      base.blockNumber < config.fromBlock || base.blockNumber > blockNumber)) base = undefined;
  if (base) {
    let anchor = before.hash;
    if (base.blockNumber !== blockNumber) {
      try {
        anchor = (await client.getBlock({ blockNumber: base.blockNumber })).hash ?? "0x";
      } catch (error) {
        if (!(error instanceof BlockNotFoundError)) throw error;
        anchor = "0x";
      }
    }
    if (anchor !== base.blockHash) base = undefined;
  }
  if (base?.blockNumber === blockNumber && !checkpoint?.restored) return base;

  async function reconcile(ancestor?: RegistrySnapshot): Promise<RegistrySnapshot> {
    let state = ancestor?.state ?? new RegistryState();
    // Page provider log ranges and apply the canonical block and log order.
    for (let start = ancestor ? ancestor.blockNumber + 1n : config.fromBlock; start <= blockNumber; start += 2000n) {
      const end = start + 1999n < blockNumber ? start + 1999n : blockNumber;
      const logs = await client.getLogs({
        address: config.address,
        event: registryAbi[0],
        fromBlock: start,
        toBlock: end,
        strict: true,
      });
      for (const log of logs)
        if (log.removed || log.blockNumber === null || log.logIndex === null || log.blockNumber < start || log.blockNumber > end)
          throw new Error("Invalid registry log position; retry");
      logs.sort((a, b) => a.blockNumber! < b.blockNumber! ? -1 : a.blockNumber! > b.blockNumber! ? 1 : a.logIndex! - b.logIndex!);
      if (logs.length && state === ancestor?.state) state = state.clone();
      for (const log of logs) state.apply(log.args);
    }
    const currentEpoch = await verifyRegistryRoots(client, config.address, blockNumber, state, ancestor?.state);
    if (pinnedHash !== (await client.getBlock({ blockNumber })).hash)
      throw new Error("Registry block reorganized; retry");
    if (ancestor && ancestor.blockNumber < blockNumber && (await client.getBlock({ blockNumber: ancestor.blockNumber })).hash !== ancestor.blockHash)
      throw new Error("Registry checkpoint reorganized; retry");
    return { state, currentEpoch, chainId, address: config.address, blockNumber, blockHash: pinnedHash };
  }

  // A restored checkpoint is untrusted until its trees agree with the pinned roots.
  // Check at the target head so an archive node is unnecessary after a long gap.
  const pinnedHash = before.hash;
  try {
    return await reconcile(base);
  } catch (error) {
    if (!base || !checkpoint?.restored || !(error instanceof RegistryHistoryError)) throw error;
    return reconcile();
  }
}
export function nextNonce(history: KeystoreLeafRecord[]): bigint {
  const next = history.reduce(
    (next, leaf) =>
      field(leaf.nonce, "Saved nonce") >= next ? BigInt(leaf.nonce) + 1n : next,
    0n,
  );
  return field(next, "Next nonce");
}
function assertSnapshot(snapshot: RegistrySnapshot) {
  if (
    !Number.isSafeInteger(snapshot.chainId) ||
    snapshot.chainId <= 0 ||
    !isAddress(snapshot.address, { strict: false })
  )
    throw new Error("Invalid registry snapshot chain or address");
  field(snapshot.currentEpoch, "Current epoch");
}
function assertSigningLeaf(leaf: KeystoreLeafRecord, account?: bigint, passkey = false) {
  if (passkey ? !isPasskeySigner(leaf.keystore.signer) : !leaf.keystore.signer.ecdsa_enabled)
    throw new Error(passkey ? "This signer does not allow passkey authorization" : "This signer does not allow ECDSA authorization");
  if (account !== undefined && accountAddress(leaf.keystore) !== account)
    throw new Error("Signer belongs to another keystore account");
}
export type AuthorizationOptions = {
  onProgress?: (stage: string) => void;
  snapshot: RegistrySnapshot;
  leaf: KeystoreLeafRecord;
  secret: string;
  blinding: string;
  digest: Hex;
  signature?: Hex;
  authProof?: RecursiveAuthProof;
};
async function signingInputs(circuit: CompiledCircuit, digest: Hex, signer: string, signature?: Hex, authProof?: RecursiveAuthProof) {
  if (!!signature === !!authProof) throw new Error("Provide exactly one signature or passkey proof");
  if (authProof && (BigInt(authProof.vk_hash) !== BigInt(PASSKEY_VK_HASH) || authProof.vk.length !== 115 || authProof.proof.length !== 458))
    throw new Error("Invalid passkey authorization proof");
  return {
    signature: signature ? await signatureWitness(digest, signature, toHex(BigInt(signer), { size: 20 })) : emptyInput(circuit, "signature"),
    auth_proof: authProof ? { _is_some: true, _value: authProof } : emptyInput(circuit, "auth_proof"),
  };
}
export async function buildAuthorizationInputs(
  options: AuthorizationOptions,
  circuit: CompiledCircuit,
) {
  const { snapshot, leaf, secret, blinding, digest, signature, authProof } = options;
  assertSnapshot(snapshot);
  assertDigest(digest);
  field(blinding, "Blinding");
  assertSigningLeaf(leaf, undefined, !!authProof);
  const authorization = snapshot.state.witness(leaf, secret);
  const trees = snapshot.state.epoch(leaf.epoch);
  return {
    auth_tree_epoch: leaf.epoch,
    auth_registry_root: String(registryRoot(trees.registry)),
    auth_nullifier_root: String(trees.nullifiers.root),
    hashed_message: [...hexToBytes(digest)],
    blinding,
    nullifying_secret: secret,
    authorization,
    ...await signingInputs(circuit, digest, leaf.keystore.signer.address, signature, authProof),
  };
}
export async function prepareAuthorization(options: AuthorizationOptions, preparedProver?: Prover) {
  const prover = preparedProver ?? new Prover("stealth_account_w_role_signature");
  prover.setProgress(options.onProgress);
  try {
    await prover.init();
    return await prover.prove(
      await buildAuthorizationInputs(options, prover.circuit),
    );
  } finally {
    if (!preparedProver) await prover.destroy();
  }
}
export type RegistryChangeOptions = {
  onProgress?: (stage: string) => void;
  snapshot: RegistrySnapshot;
  identity: KeystoreIdentity;
  signer: SignerConfig;
  nonce: bigint;
  owner?: KeystoreLeafRecord;
  previous?: KeystoreLeafRecord;
  signTypedData?: (data: ReturnType<typeof configTypedData>) => Promise<Hex>;
  signAuthProof?: (digest: Hex) => Promise<RecursiveAuthProof>;
};
export async function buildRegistryChangeInputs(
  options: RegistryChangeOptions,
  circuit: CompiledCircuit,
) {
  const { snapshot, identity, signer, nonce, owner, previous } = options;
  assertSnapshot(snapshot);
  assertIdentity(identity);
  field(nonce, "Nonce");
  if (nonce > 0n && !owner)
    throw new Error("An active owner is required after bootstrap");
  if (nonce === 0n && previous)
    throw new Error("Updates require a previous nonce");
  const keystore = makeKeystore(identity, signer);
  if (nonce === 0n && identity.generatedWallet &&
    (!signer.isOwner || signer.ecdsaEnabled || !isPasskeySigner(keystore.signer)))
    throw new Error("Register a passkey as the first owner of a browser-created account");
  const account = accountAddress(keystore);
  if (
    snapshot.state.findNullifier(
      nonceNullifier(
        identity.nullifyingSecret,
        identity.ethAddress,
        String(nonce),
      ),
    )
  )
    throw new Error(
      "Nonce is already used; refresh the complete saved history",
    );
  if (owner) {
    if (!owner.keystore.signer.is_owner)
      throw new Error("Signer must be an owner");
    assertSigningLeaf(owner, account, !!options.signAuthProof);
  }
  if (previous && accountAddress(previous.keystore) !== account)
    throw new Error("Previous leaf belongs to another keystore account");
  const authEpoch = BigInt(owner?.epoch ?? snapshot.currentEpoch);
  const previousEpoch = BigInt(previous?.epoch ?? snapshot.currentEpoch);
  if (
    authEpoch > snapshot.currentEpoch ||
    previousEpoch > snapshot.currentEpoch
  )
    throw new Error("Saved leaf epoch exceeds pinned registry epoch");
  const auth = snapshot.state.epoch(authEpoch),
    prior = snapshot.state.epoch(previousEpoch);
  let nonceEpoch = snapshot.currentEpoch;
  let previousNonceProof: ReturnType<typeof formatIMTProof> | undefined;
  if (nonce > 0n) {
    const key = nonceNullifier(
      identity.nullifyingSecret,
      identity.ethAddress,
      String(nonce - 1n),
    );
    const found = snapshot.state.findNullifier(key);
    if (!found || found.proof.leaf.value !== key)
      throw new Error("Previous nonce missing from pinned registry history");
    previousNonceProof = formatIMTProof(found.proof);
    nonceEpoch = found.epoch;
  }
  const nonceTrees = snapshot.state.epoch(nonceEpoch);
  // Validate membership and revocation before asking the wallet to sign.
  const ownerInput = owner
    ? snapshot.state.witness(owner, identity.nullifyingSecret)
    : emptyInput(circuit, "owner") as ReturnType<RegistryState["witness"]>;
  const previousInput = previous
    ? snapshot.state.witness(previous, identity.nullifyingSecret)
    : emptyInput(circuit, "previous") as ReturnType<RegistryState["witness"]>;
  const data = configTypedData(
    snapshot,
    keystore,
    nonce,
    previousEpoch,
    previous,
  );
  const digest = hashTypedData(data),
    domain = domainSeparator({ domain: data.domain });
  if (nonce === 0n && options.signAuthProof) throw new Error("Bootstrap requires the identity wallet");
  if (!!options.signTypedData === !!options.signAuthProof) throw new Error("Select one owner authorization method");
  const signature = options.signTypedData ? await options.signTypedData(data) : undefined;
  const authProof = options.signAuthProof ? await options.signAuthProof(digest) : undefined;
  const inputs = {
    chain_id: String(snapshot.chainId),
    auth_tree_epoch: String(authEpoch),
    previous_tree_epoch: String(previousEpoch),
    auth_registry_root: String(registryRoot(auth.registry)),
    auth_nullifier_root: String(auth.nullifiers.root),
    previous_registry_root: String(registryRoot(prior.registry)),
    previous_nullifier_root: String(prior.nullifiers.root),
    nonce_tree_epoch: String(nonceEpoch),
    nonce_registry_root: String(registryRoot(nonceTrees.registry)),
    nonce_nullifier_root: String(nonceTrees.nullifiers.root),
    eip712_domain: [...hexToBytes(domain)],
    is_registering: !previous,
    new_keystore: keystore,
    nullifying_secret: identity.nullifyingSecret,
    nonce: String(nonce),
    owner: { ...ownerInput, registry_size: String(auth.registry.size) },
    previous: { ...previousInput, registry_size: String(prior.registry.size) },
    previous_nonce_proof:
      previousNonceProof ?? emptyInput(circuit, "previous_nonce_proof"),
    ...await signingInputs(circuit, digest, nonce === 0n ? identity.ethAddress : owner!.keystore.signer.address, signature, authProof),
  };
  const expectedPublicInputs = [
    BigInt(snapshot.chainId),
    authEpoch,
    previousEpoch,
    hash([authEpoch, registryRoot(auth.registry), auth.nullifiers.root]),
    hash([previousEpoch, registryRoot(prior.registry), prior.nullifiers.root]),
    hash([
      nonceEpoch,
      registryRoot(nonceTrees.registry),
      nonceTrees.nullifiers.root,
    ]),
    registryLeaf(keystore),
    nonceNullifier(
      identity.nullifyingSecret,
      identity.ethAddress,
      String(nonce),
    ),
    previous
      ? updateNullifier(identity.nullifyingSecret, previous.leafIndex)
      : hash([
          identity.nullifyingSecret,
          hash([identity.ethAddress, nonce]),
          0,
        ]),
    BigInt(`0x${domain.slice(2, 34)}`),
    BigInt(`0x${domain.slice(34)}`),
  ];
  return { inputs, keystore, nonce: String(nonce), expectedPublicInputs };
}
export async function prepareRegistryChange(options: RegistryChangeOptions) {
  const prover = new Prover("registry_set", undefined, options.onProgress);
  try {
    await prover.init();
    const built = await buildRegistryChangeInputs(options, prover.circuit);
    const result = await prover.prove(built.inputs);
    const p = result.publicInputs.map(BigInt);
    if (
      p.length !== built.expectedPublicInputs.length ||
      p.some((value, index) => value !== built.expectedPublicInputs[index])
    )
      throw new Error(
        "Registry proof public inputs differ from requested change",
      );
    const entry = {
      authTreeEpoch: p[1],
      previousTreeEpoch: p[2],
      authRootsHash: p[3],
      previousRootsHash: p[4],
      nonceRootsHash: p[5],
      registryLeaf: p[6],
      nonceNullifier: p[7],
      updateNullifier: p[8],
    };
    return {
      entry,
      proof: result,
      keystore: built.keystore,
      nonce: built.nonce,
      write: {
        address: options.snapshot.address,
        abi: registryAbi,
        functionName: "setAccount" as const,
        args: [entry, toHex(result.proof)] as const,
      },
    };
  } finally {
    await prover.destroy();
  }
}
export function configTypedData(
  snapshot: RegistrySnapshot,
  keystore: Keystore,
  nonce: bigint,
  previousEpoch: bigint,
  previous?: KeystoreLeafRecord,
) {
  assertSnapshot(snapshot);
  field(nonce, "Nonce");
  field(previousEpoch, "Previous epoch");
  return {
    domain: {
      name: "AccountRegistry",
      version: "1",
      chainId: snapshot.chainId,
      verifyingContract: snapshot.address,
    },
    types: accountConfigTypes,
    primaryType: "AccountConfig" as const,
    message: {
      chainId: BigInt(snapshot.chainId),
      account: accountAddress(keystore),
      keystoreLeaf: registryLeaf(keystore),
      nonce,
      previousTreeEpoch: previousEpoch,
      previousLeafIndex: field(previous?.leafIndex ?? 0, "Previous leaf index"),
      isRegistering: !previous,
    },
  };
}
