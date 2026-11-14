import { Prover, type CircuitType } from "../src/prover"
import { writeFileSync } from "fs"
import path from "path"

const CIRCUITS: CircuitType[] = ["registry_set", "stealth_account_w_role_signature"]

function getVerifierFileName(circuit: CircuitType): string {
  if (circuit === "stealth_account_w_role_signature") {
    return "AccountSignatureHonkVerifier.sol"
  }
  return "RegistrySetHonkVerifier.sol"
}

async function generateAndWriteSolidityVerifierFor(circuit: CircuitType) {
  const prover = new Prover(circuit)
  const solidityVerifier = await prover.getSolidityVerifier({ keccak: true })
  const verifierPath = path.join(__dirname, "../circuits/main/", circuit, "target", getVerifierFileName(circuit))
  writeFileSync(verifierPath, solidityVerifier)
}

async function main() {
  console.log(`Generating solidity verifiers for ${CIRCUITS.length} circuits:`)
  for (const circuit of CIRCUITS) {
    console.log(`- ${circuit}`)
    await generateAndWriteSolidityVerifierFor(circuit)
  }
  console.log("Done")
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error)
    process.exit(1)
  })