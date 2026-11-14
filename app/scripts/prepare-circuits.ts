import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
const names = ["registry_set", "stealth_account_w_role_signature"];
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
  await writeFile(new URL(`${name}.json`, destination), bytes);
}
await writeFile(
  new URL("manifest.json", destination),
  JSON.stringify(manifest, null, 2),
);
