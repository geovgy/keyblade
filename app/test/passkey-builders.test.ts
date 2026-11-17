import { expect, test } from "bun:test";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { zeroHash, type Hex } from "viem";
import registryArtifact from "../../circuits/circuits/main/registry_set/target/registry_set.json";
import authorizationArtifact from "../../circuits/circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json";
import { Prover } from "../../circuits/src/prover";
import { passkeyFixture } from "../../circuits/test/passkey-fixture";
import { hash, makeKeystore, nonceNullifier, registryLeaf, type KeystoreIdentity, type KeystoreLeafRecord } from "../src/lib/keystore";
import { PASSKEY_VK_HASH, type RecursiveAuthProof } from "../src/lib/passkey";
import { buildAuthorizationInputs, buildRegistryChangeInputs, RegistryState, type RegistrySnapshot } from "../src/lib/registry";

test("registry and account builders execute genuine Noir witnesses with a real passkey proof and no ECDSA signature", async () => {
  const { inputs: key } = passkeyFixture();
  const identity: KeystoreIdentity = { ethAddress: "0x1111111111111111111111111111111111111111", nullifyingSecret: "42", accountAddress: String(hash(["0x1111111111111111111111111111111111111111", hash([42])])) };
  const signer = { address: key.signer_address, isOwner: true, ecdsaEnabled: false, authProofVkHash: PASSKEY_VK_HASH, permissionHash: zeroHash };
  const keystore = makeKeystore(identity, signer);
  const owner: KeystoreLeafRecord = { keystore, epoch: "0", leafIndex: "0", nonce: "0", registryLeaf: String(registryLeaf(keystore)) };
  const snapshot: RegistrySnapshot = { chainId: 31337, address: "0x2222222222222222222222222222222222222222", blockNumber: 1n, blockHash: zeroHash, currentEpoch: 0n, state: new RegistryState() };
  snapshot.state.apply({ epoch: 0n, registryIndex: 0n, registryLeaf: registryLeaf(keystore), previousTreeEpoch: 0n, nonceNullifier: nonceNullifier("42", identity.ethAddress, "0"), updateNullifier: 201n });
  let authProof: RecursiveAuthProof | undefined, message: Hex | undefined;
  const inner = new Prover("passkey_auth");
  try {
    const built = await buildRegistryChangeInputs({
      snapshot, identity, owner, nonce: 1n, signer,
      signAuthProof: async digest => {
        message = digest;
        const proof = await inner.prove(passkeyFixture({ challenge: digest }).inputs);
        expect(await inner.verify(proof)).toBe(true);
        authProof = await inner.recursiveProof(proof);
        return authProof;
      },
    }, registryArtifact as CompiledCircuit);
    expect(built.inputs.signature).toEqual(expect.objectContaining({ _is_some: false }));
    const registry = await new Noir(registryArtifact as CompiledCircuit).execute(built.inputs);
    expect(BigInt((registry.returnValue as { registry_leaf: string }).registry_leaf)).toBe(registryLeaf(built.keystore));
    const options = { snapshot, leaf: owner, secret: "42", blinding: "0", digest: message!, authProof: authProof! };
    const accountInputs = await buildAuthorizationInputs(options, authorizationArtifact as CompiledCircuit);
    const account = await new Noir(authorizationArtifact as CompiledCircuit).execute(accountInputs);
    expect(BigInt((account.returnValue as { account_address: string }).account_address)).toBe(BigInt(identity.accountAddress));
    await expect(buildAuthorizationInputs({ ...options, authProof: { ...authProof!, vk_hash: "1" } }, authorizationArtifact as CompiledCircuit)).rejects.toThrow("Invalid passkey authorization proof");
    const wrongLeaf = structuredClone(owner); wrongLeaf.keystore.signer.auth_proof_vk_hash = "1";
    await expect(buildAuthorizationInputs({ ...options, leaf: wrongLeaf }, authorizationArtifact as CompiledCircuit)).rejects.toThrow("does not allow passkey");
  } finally { await inner.destroy(); }
}, 180_000);
