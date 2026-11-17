import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { Barretenberg } from "@aztec-foundation/bb.js";
import {
  EVM_PROOF_SETTINGS,
  PROOF_BACKEND_VERSION,
  type PrecomputedVerificationKey,
} from "../src/lib/proof-settings";

const sha256 = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
async function accountVerificationKey(bytecode: string): Promise<PrecomputedVerificationKey> {
  const bytecodeHash = sha256(bytecode);
  const cache = new URL("../../.cache/stealth-account-vk.json", import.meta.url);
  const verifier = await readFile(new URL("../../contracts/src/verifiers/AccountSignatureHonkVerifier.sol", import.meta.url), "utf8");
  const expectedHash = verifier.match(/uint256 constant VK_HASH = (0x[\da-f]+);/i)?.[1];
  if (!expectedHash) throw new Error("Missing account verifier VK hash");
  try {
    const saved: PrecomputedVerificationKey = JSON.parse(await readFile(cache, "utf8"));
    if (saved.backendVersion === PROOF_BACKEND_VERSION && saved.verifierTarget === "evm" &&
        saved.bytecodeHash === bytecodeHash && BigInt(saved.vkHash) === BigInt(expectedHash) &&
        sha256(Buffer.from(saved.key, "base64")) === saved.keyHash)
      return saved;
  } catch { /* A missing or outdated public VK is regenerated below. */ }
  console.info("Precomputing the account verification key for browser proving…");
  const api = await Barretenberg.new({ threads: 2, srsSize: 2 ** 20 });
  try {
    const vk = await api.circuitComputeVk({
      circuit: { name: "stealth_account_w_role_signature", bytecode: gunzipSync(Buffer.from(bytecode, "base64")) },
      settings: EVM_PROOF_SETTINGS,
    });
    const vkHash = `0x${Buffer.from(vk.hash).toString("hex")}`;
    if (BigInt(vkHash) !== BigInt(expectedHash))
      throw new Error("Account circuit/VK differs from the deployed Solidity verifier");
    const prepared: PrecomputedVerificationKey = {
      backendVersion: PROOF_BACKEND_VERSION,
      verifierTarget: "evm",
      bytecodeHash,
      key: Buffer.from(vk.bytes).toString("base64"),
      keyHash: sha256(vk.bytes),
      vkHash,
    };
    await mkdir(new URL("../../.cache/", import.meta.url), { recursive: true });
    await writeFile(cache, JSON.stringify(prepared));
    return prepared;
  } finally {
    await api.destroy();
  }
}
const names = ["registry_set", "stealth_account_w_role_signature", "passkey_auth"];
const passkey = JSON.parse(await readFile(new URL("../src/lib/passkey-vk.json", import.meta.url), "utf8"));
const destination = new URL("../public/circuits/", import.meta.url);
await mkdir(destination, { recursive: true });
const manifest: Record<string, string> = {};
for (const name of names) {
  const bytes = await readFile(
    new URL(
      `../../circuits/circuits/main/${name}/target/${name}.json`,
      import.meta.url,
    ),
  );
  const artifact = JSON.parse(bytes.toString());
  if (!artifact.bytecode || !artifact.abi)
    throw new Error(`Invalid circuit ${name}`);
  if (name === "passkey_auth" && createHash("sha256").update(artifact.bytecode).digest("hex") !== passkey.bytecodeHash)
    throw new Error("Passkey circuit/VK mismatch. Run bun run --cwd circuits passkey-vk after compiling.");
  if (name === "stealth_account_w_role_signature")
    artifact.precomputedVerificationKey = await accountVerificationKey(artifact.bytecode);
  const prepared = name === "stealth_account_w_role_signature" ? JSON.stringify(artifact) : bytes;
  manifest[name] = sha256(prepared);
  await writeFile(new URL(`${name}.json`, destination), prepared);
}
await writeFile(
  new URL("manifest.json", destination),
  JSON.stringify(manifest, null, 2),
);
