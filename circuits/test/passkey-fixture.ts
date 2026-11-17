import { createECDH, createHash, createPrivateKey, sign } from "node:crypto";
import { toHex, type Hex } from "viem";
import { passkeyAuthInputs } from "../../app/src/lib/passkey";

export const PASSKEY_MESSAGE = "0x9d447d956f18f06efc4e1fa2b715e6a46fe680d3d35e1ebe90b9d56ad1eddca1" as const;

export function passkeyFixture(options: {
  challenge?: Hex;
  type?: string;
  flags?: number;
  scalar?: number;
  extraClientData?: boolean;
} = {}) {
  const privateBytes = Buffer.alloc(32);
  privateBytes[31] = options.scalar ?? 1;
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(privateBytes);
  const key = ecdh.getPublicKey(undefined, "uncompressed");
  const privateKey = createPrivateKey({ format: "jwk", key: {
    kty: "EC", crv: "P-256", d: privateBytes.toString("base64url"),
    x: key.subarray(1, 33).toString("base64url"), y: key.subarray(33).toString("base64url"),
  } });
  const challenge = options.challenge ?? PASSKEY_MESSAGE;
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: options.type ?? "webauthn.get",
    challenge: Buffer.from(challenge.slice(2), "hex").toString("base64url"),
    origin: "https://keyblade.exe.xyz",
    crossOrigin: false,
    ...(options.extraClientData ? { other_keys_can_be_added_here: "do not compare clientDataJSON against a template. See https://goo.gl/yabPex" } : {}),
  }));
  const authenticatorData = Buffer.concat([
    createHash("sha256").update("keyblade.exe.xyz").digest(),
    Buffer.from([options.flags ?? 5, 0, 0, 0, 1]),
  ]);
  const signature = sign("sha256", Buffer.concat([
    authenticatorData, createHash("sha256").update(clientDataJSON).digest(),
  ]), { key: privateKey, dsaEncoding: "ieee-p1363" });
  const assertion = { publicKey: toHex(key), signature: toHex(signature), challenge, clientDataJSON, authenticatorData };
  return { assertion, inputs: passkeyAuthInputs(assertion) };
}
