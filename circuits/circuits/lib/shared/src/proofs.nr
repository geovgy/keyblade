use bb::{UltraHonkVerificationKey, UltraHonkZKProof, verify_honk_proof};

pub struct RecursiveInnerProof {
    pub vk: UltraHonkVerificationKey,
    pub proof: UltraHonkZKProof,
    pub vk_hash: Field,
}

impl RecursiveInnerProof {
    pub fn verify<let P: u32>(self, public_inputs: [Field; P]) {
        verify_honk_proof(self.vk, self.proof, public_inputs, self.vk_hash);
    }
}
