# Passkey authorization

`passkey_auth` verifies a P-256 WebAuthn assertion as a keystore signer's recursive authorization proof. It adapts [olehmisar/noir_webauthn v0.37.2](https://github.com/olehmisar/noir_webauthn/tree/3ffb5d24602714dd0dbfdcb6d3fb4a2d2085e882), listed in [Awesome Noir](https://github.com/numtel/awesome-noir). The adapted library and its Apache-2.0 license are in `../../lib/webauthn`. Changes replace obsolete nodash/base64 dependencies, bind the signed challenge position, and require user presence and verification.

Dependencies use Noir's P-256 standard-library verifier and the official `noir-lang/sha256` v0.3.0, `noir-lang/noir_base64` v0.5.1 and `noir-lang/keccak256` v0.1.3 libraries. The toolchain is Noir 1.0.0 and Barretenberg 6.0.0.

The three public inputs, in order, are the high and low 128-bit halves of the **full 32-byte message**, followed by the signer address. The address is the low 160 bits of `keccak256(public_key_x || public_key_y)`, using two 32-byte big-endian coordinates. Binding that address prevents another credential from using the same circuit-wide VK to impersonate a registered signer. Existing custom auth circuits must adopt this three-input ABI.

The message is the raw WebAuthn challenge, without Ethereum message prefixes. The circuit requires the browser's canonical `{"type":"webauthn.get","challenge":"` prefix, its 43-byte unpadded base64url challenge, and the closing quote/comma inside the signed client data. Client data is bounded to 512 bytes and authenticator data to 128 bytes, with a 37-byte minimum and both UP and UV flags set. It verifies `ECDSA_P256(SHA256(authenticatorData || SHA256(clientDataJSON)))`.

This circuit treats the passkey as a P-256 signing credential. Origin and RP ID bytes are signed, but their values, signature counter and extensions are not subject to an application policy. Applications needing a pinned RP/origin policy need a circuit that enforces it. It is not a full WebAuthn enrollment implementation.

`app/src/lib/passkey.ts` derives the signer address and converts assertion bytes into witness inputs. It accepts a raw 64-byte `r || s` signature; `app/src/lib/webauthn.ts` enrolls credentials, validates assertions, decodes DER and proves them. The input helper normalizes high-s signatures for Noir. `Prover("passkey_auth")` uses the ZK `noir-recursive` target; `recursiveProof(proof)` supplies the fields for `Option::some(auth_proof)`. Outer registry/account proofs use `evm`. Signers using this circuit disable ECDSA and register the generated passkey VK hash.

After changing the circuit:

```sh
bun run --cwd circuits build
bun run --cwd circuits passkey-vk
bun run --cwd circuits export-contracts
bun run --cwd circuits scripts/refresh-auth-fixtures.ts
UPDATE_AUTH_FIXTURES=1 bun test circuits/test/passkey-recursion.test.ts
bun run build:app
```

The tracked `app/src/lib/passkey-vk.json` records the real recursive VK hash and a stable bytecode digest. App preparation checks that digest before copying the compiled artifact into `public/circuits`. Rebuild matching verifiers whenever the parent signer ABI changes.

The regression tests cover genuine signatures and reject altered signatures, challenge halves, signer addresses, credential keys, ceremony types, UP/UV flags and unsigned-padding challenges. The recursive test generates and verifies an inner proof and an outer keystore proof, then attempts signer substitution. It can refresh the `passkey-owner` contract fixture with `UPDATE_AUTH_FIXTURES=1`.

A November 2026 library search found no dedicated passkey package under `noir-lang`. The newer independent [credential-proofs/passkey_auth](https://github.com/iAmMichaelConnor/credential-proofs/tree/main/noir/passkey_auth), adapted from [aztec-labs-eng/zkmoney-public](https://github.com/aztec-labs-eng/zkmoney-public), adds RP/origin policies. Its `Field` challenge API does not directly preserve this keystore's arbitrary 256-bit message. This implementation retains the requested Awesome Noir source and updates its dependencies to the official Noir packages.
