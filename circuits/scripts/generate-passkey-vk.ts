import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { Prover } from "../src/prover";

const prover = new Prover("passkey_auth");
try {
  await prover.init();
  const { vkHash } = await prover.backend.generateRecursiveProofArtifacts(new Uint8Array(), 3, { verifierTarget: "noir-recursive" });
  const artifact = JSON.parse(await readFile(new URL("../circuits/main/passkey_auth/target/passkey_auth.json", import.meta.url), "utf8"));
  const metadata = {
    circuit: "passkey_auth",
    noirVersion: "1.0.0",
    backendVersion: "6.0.0",
    verifierTarget: "noir-recursive",
    bytecodeHash: createHash("sha256").update(artifact.bytecode).digest("hex"),
    vkHash,
  };
  await writeFile(new URL("../../app/src/lib/passkey-vk.json", import.meta.url), JSON.stringify(metadata, null, 2) + "\n");
  console.log(`Passkey recursive VK hash: ${vkHash}`);
} finally {
  await prover.destroy();
}
