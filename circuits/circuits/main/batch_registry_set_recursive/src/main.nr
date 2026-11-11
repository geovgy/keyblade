use bb_proof_verification::{UltraHonkVerificationKey, UltraHonkZKProof, verify_honk_proof};

global B: u32 = 2; // batch size

fn main(
    chain_id: pub Field, // pub
    proofs: [UltraHonkZKProof; B],
    public_inputs: pub [[Field; 10]; B], // registry_set public inputs excluding chain_id and eip712_domain_hi/lo
    verification_key: UltraHonkVerificationKey,
    key_hash: Field,
    eip712_domain_hi: pub Field,
    eip712_domain_lo: pub Field,
) {
    for i in 0..B {
        let inputs =
            [chain_id].concat(public_inputs[i]).concat([eip712_domain_hi, eip712_domain_lo]);
        verify_honk_proof(verification_key, proofs[i], inputs, key_hash);
    }
}
