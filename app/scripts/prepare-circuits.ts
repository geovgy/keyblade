import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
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
  manifest[name] = createHash("sha256").update(bytes).digest("hex");
  if (name === "passkey_auth" && createHash("sha256").update(artifact.bytecode).digest("hex") !== passkey.bytecodeHash)
    throw new Error("Passkey circuit/VK mismatch. Run bun run --cwd circuits passkey-vk after compiling.");
  await writeFile(new URL(`${name}.json`, destination), bytes);
}
await writeFile(
  new URL("manifest.json", destination),
  JSON.stringify(manifest, null, 2),
);
