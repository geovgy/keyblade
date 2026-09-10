import { Noir, type InputMap, type CompiledCircuit } from "@noir-lang/noir_js";
import { Barretenberg, ProofData, UltraHonkBackend } from "@aztec/bb.js";

// Note:
// Please ensure you are using the correct versions for nargo and the proving backend.
// CLI versions:
// nargo: 1.0.0-beta.18
// noirc: 1.0.0-beta.18+99bb8b5cf33d7669adbdef096b12d80f30b4c0c9
// bb: 3.0.0-nightly.20260102

export class Prover {
  circuit: CompiledCircuit
  noir: Noir
  backend: UltraHonkBackend

  private _initialized = false

  constructor(circuit: CompiledCircuit) {
    this.circuit = circuit
    this.noir = new Noir(circuit)
  }

  async init() {
    if (this._initialized) return
    const api = await Barretenberg.new()
    this.backend = new UltraHonkBackend(this.circuit.bytecode, api)
    this._initialized = true
  }

  async prove(inputs: InputMap, options: { keccak: boolean } = { keccak: false }) {
    await this.init()
    const { witness } = await this.noir.execute(inputs)
    return await this.backend.generateProof(witness, options)
  }

  async verify(proof: ProofData, options: { keccak: boolean } = { keccak: false }) {
    await this.init()
    return await this.backend.verifyProof(proof, options)
  }

  async getVerificationKey(options: { keccak: boolean } = { keccak: false }) {
    await this.init()
    return await this.backend.getVerificationKey(options)
  }

  async getSolidityVerifier(options: { keccak: boolean } = { keccak: false }, vk?: Uint8Array) {
    await this.init()
    vk = vk ?? await this.getVerificationKey(options)
    return await this.backend.getSolidityVerifier(vk, options)
  }
}
