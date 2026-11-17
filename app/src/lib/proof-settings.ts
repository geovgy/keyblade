// Match the installed bb.js version and the deployed ZK Keccak Honk verifier.
export const PROOF_BACKEND_VERSION = "6.0.0";
export const EVM_PROOF_SETTINGS = {
  ipaAccumulation: false,
  oracleHashType: "keccak",
  disableZk: false,
  optimizedSolidityVerifier: false,
} as const;

export type PrecomputedVerificationKey = {
  backendVersion: string;
  verifierTarget: "evm";
  bytecodeHash: string;
  key: string;
  keyHash: string;
  vkHash: string;
};
