import { derivePublicKey, deriveSecretScalar, signMessage as signEdDSAMessage } from "@zk-kit/eddsa-poseidon";
import { poseidon2, poseidon3 } from "poseidon-lite";
import { bytesToBigInt, concat, hexToBigInt, keccak256, padBytes, parseSignature, toBytes, toHex, type Address, type Hex } from "viem";
import { privateKeyToAccount, sign, signMessage as signECDSAMessage } from "viem/accounts";
import { SNARK_SCALAR_FIELD } from "./utils/constants";
import { poseidon2Hash } from "@zkpassport/poseidon2";

export enum SignerScheme {
  EDDSA_POSEIDON = 0,
  ECDSA_SECP256K1 = 1,
}

export interface SignerParams {
  pubkey_x: bigint,
  pubkey_y: bigint,
  scheme: SignerScheme,
  role: Hex,
}

export interface Signature {
  s: Uint8Array,
  r_or_r8x: Uint8Array,
  v_or_r8y: Uint8Array,
}

export class Signer {
  private _address?: Address;
  public pubkey_x: bigint;
  public pubkey_y: bigint;
  public scheme: SignerScheme;
  public role: Hex;

  constructor(signer: SignerParams) {
    this.pubkey_x = signer.pubkey_x;
    this.pubkey_y = signer.pubkey_y;
    this.scheme = signer.scheme;
    this.role = signer.role;
  }

  get address(): Address {
    if (this._address) return this._address;
    this._address = this.getAddress();
    return this._address;
  }

  toKeystoreLeaf(): bigint {
    const address = this.address;
    return poseidon2Hash([hexToBigInt(address), BigInt(this.scheme), hexToBigInt(this.role)]);
  }

  private getAddress(): Address {
    if (this.scheme === SignerScheme.EDDSA_POSEIDON) {
      return toHex(poseidon2Hash([this.pubkey_x, this.pubkey_y]) % SNARK_SCALAR_FIELD);
    }
    if (this.scheme === SignerScheme.ECDSA_SECP256K1) {
      const pubkey = concat([toBytes(this.pubkey_x), toBytes(this.pubkey_y)]);
      console.log("pubkey", pubkey, pubkey.length)
      const hashedPubkey = keccak256(pubkey, 'bytes');
      console.log("hashedPubkey", hashedPubkey, hashedPubkey.length)
      let address = 0n;
      for (let i = 0; i < 20; i++) {
        address = (address * 256n) + BigInt(hashedPubkey[i + 12]);
      }
      console.log("expected address", "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
      console.log("address", toHex(address))
      return toHex(address);
    }
    throw new Error("Invalid signer scheme");
  }
}

export class SignerFromPrivateKey {
  private _signer?: Signer;
  private _pubkey_x?: bigint;
  private _pubkey_y?: bigint;
  private _privateKey: Hex;
  private _scheme: SignerScheme;
  private _role: Hex;

  constructor(params: {
    privateKey: Hex, 
    scheme: SignerScheme, 
    role?: Hex,
  }) {
    this._privateKey = params.privateKey;
    this._scheme = params.scheme;
    this._role = params.role ?? '0x00';
  }

  get publicKey(): bigint[] {
    if (this._pubkey_x && this._pubkey_y) return [this._pubkey_x, this._pubkey_y];
    if (this._scheme === SignerScheme.EDDSA_POSEIDON) {
      const publicKey = derivePublicKey(this._privateKey);
      this._pubkey_x = publicKey[0];
      this._pubkey_y = publicKey[1];
      return publicKey;
    }
    if (this._scheme === SignerScheme.ECDSA_SECP256K1) {
      const account = privateKeyToAccount(this._privateKey);
      this._pubkey_x = hexToBigInt(`0x${account.publicKey.slice(4, 68)}`);
      this._pubkey_y = hexToBigInt(`0x${account.publicKey.slice(68)}`);
      return [this._pubkey_x, this._pubkey_y];
    }
    throw new Error("Invalid signer scheme");
  }

  get signer(): Signer {
    if (this._signer) return this._signer;
    const signer = new Signer({
      pubkey_x: this.publicKey[0],
      pubkey_y: this.publicKey[1],
      scheme: this._scheme,
      role: this._role,
    });
    this._signer = signer;
    return signer;
  }

  async signMessage(message: Hex): Promise<Signature> {
    if (this._scheme === SignerScheme.EDDSA_POSEIDON) {
      const signature = signEdDSAMessage(this._privateKey, message);
      return {
        s: toBytes(signature.S, { size: 32 }),
        r_or_r8x: toBytes(signature.R8[0], { size: 32 }),
        v_or_r8y: toBytes(signature.R8[1], { size: 32 }),
      };
    }
    if (this._scheme === SignerScheme.ECDSA_SECP256K1) {
      const signature = await sign({ hash: message, privateKey: this._privateKey });
      return {
        s: toBytes(signature.s, { size: 32 }),
        r_or_r8x: toBytes(signature.r, { size: 32 }),
        v_or_r8y: toBytes(signature.v ?? 0n, { size: 32 }),
      };
    }
    throw new Error("Invalid signer scheme");
  }
}

export function formatSignature(signature: Signature, type: 'hex' | 'bytes' = 'hex'): Hex | Uint8Array {
  if (type === 'hex') {
    return toHex(concat([signature.s, signature.r_or_r8x, signature.v_or_r8y])) as Hex;
  }
  return concat([signature.s, signature.r_or_r8x, signature.v_or_r8y]) as Uint8Array;
}