import { test, expect } from "bun:test";
import { privateKeyToAccount } from "viem/accounts";
import {
  createIdentity,
  field,
  FIELD,
  makeKeystore,
  signatureSecret,
  signatureWitness,
  hash,
} from "../src/lib/keystore";
const account = privateKeyToAccount(`0x${"01".repeat(32)}`);
test("signature secret ignores recovery byte and matches two field hashes", async () => {
  const digest = `0x${"ab".repeat(32)}` as const;
  const signature = await account.sign({ hash: digest });
  expect(signatureSecret(signature)).toBe(
    hash([
      BigInt(signature.slice(0, 66)) %
        21888242871839275222246405745257275088548364400416034343698204186575808495617n,
      BigInt(`0x${signature.slice(66, 130)}`) %
        21888242871839275222246405745257275088548364400416034343698204186575808495617n,
    ]).toString(),
  );
  expect(
    (await signatureWitness(digest, signature, account.address))._value
      .signature,
  ).toHaveLength(64);
  const recovery = Number.parseInt(signature.slice(-2), 16);
  const alternateV =
    `${signature.slice(0, -2)}${recovery === 27 ? "1c" : "1b"}` as typeof signature;
  expect(signatureSecret(alternateV)).toBe(signatureSecret(signature));
  const parityV =
    `${signature.slice(0, -2)}0${recovery - 27}` as typeof signature;
  expect(await signatureWitness(digest, parityV, account.address)).toEqual(
    await signatureWitness(digest, signature, account.address),
  );
  await expect(
    signatureWitness(`0x${"cd".repeat(32)}`, signature, account.address),
  ).rejects.toThrow();
});

test("identity and field inputs reject values Noir would reduce or truncate", async () => {
  expect(() => field(FIELD)).toThrow("FIELD");
  expect(() => field(-1n)).toThrow("FIELD");
  expect(() => hash([Number.MAX_SAFE_INTEGER + 1])).toThrow("canonical");
  expect(() => field("")).toThrow("canonical");
  const signature = await account.signMessage({
    message: "EEZ local deterministic recovery test",
  });
  const identity = createIdentity(account.address, signature);
  expect(createIdentity(account.address, signature)).toEqual(identity);
  const signer = {
    address: account.address,
    isOwner: true,
    ecdsaEnabled: true,
    authProofVkHash: "0x00",
    permissionHash: "0x00",
  } as const;
  expect(makeKeystore(identity, signer).nullifying_public_key).toBe(
    String(hash([identity.nullifyingSecret])),
  );
  expect(() =>
    makeKeystore({ ...identity, accountAddress: "1" }, signer),
  ).toThrow("does not match");
  expect(() =>
    makeKeystore(identity, {
      ...signer,
      permissionHash: `0x${FIELD.toString(16)}`,
    }),
  ).toThrow("FIELD");
  await expect(
    signatureWitness("0x01", signature, account.address),
  ).rejects.toThrow("32 byte digest");
});
