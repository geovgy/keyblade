use ecrecover::ecrecover;
use shared::{proofs::RecursiveInnerProof, split_hashed_message, types::EthereumAddress};

mod tests;

pub struct ECRecoverSig {
    pub pub_key_x: [u8; 32],
    pub pub_key_y: [u8; 32],
    pub signature: [u8; 64],
}

impl ECRecoverSig {
    pub fn verify_signature(self, address: EthereumAddress, hashed_message: [u8; 32]) {
        let signer = ecrecover(
            self.pub_key_x,
            self.pub_key_y,
            self.signature,
            hashed_message,
        );
        assert(signer == address, "ecrecover signer is different address");
    }
}

pub struct Signer {
    pub address: EthereumAddress,
    pub is_owner: bool,
    pub ecdsa_enabled: bool,
    pub auth_proof_vk_hash: Field,
    pub permission_hash: Field,
}

impl Signer {
    pub fn new(
        address: EthereumAddress,
        is_owner: bool,
        ecdsa_enabled: bool,
        auth_proof_vk_hash: Field,
        permission_hash: Field,
    ) -> Self {
        Self { address, is_owner, ecdsa_enabled, auth_proof_vk_hash, permission_hash }
    }

    pub fn verify_auth(
        self,
        message: [u8; 32],
        signature: Option<ECRecoverSig>,
        proof: Option<RecursiveInnerProof>,
    ) -> (Field, Field) {
        let (hashed_msg_hi, hashed_msg_lo) = split_hashed_message(message);
        if signature.is_some() {
            assert(self.ecdsa_enabled, "ecrecover is disabled");
            signature.unwrap().verify_signature(self.address, message);
        } else {
            assert(proof.is_some(), "auth proof does not exist");
            let p = proof.unwrap();
            assert(
                p.vk_hash == self.auth_proof_vk_hash,
                "auth proof verification key hash mismatch",
            );
            p.verify([hashed_msg_hi, hashed_msg_lo, self.address]);
        }
        (hashed_msg_hi, hashed_msg_lo)
    }
}
