use poseidon::poseidon2::Poseidon2;
mod secp256k1;
pub mod eddsa_poseidon_signer;
mod ecdsa_secp256k1_signer;

pub struct Signer {
    pubkey_x: [u8; 32],
    pubkey_y: [u8; 32],
    scheme: u8, // 0: EDDSA_POSEIDON, 1: ECDSA_SECP256K1
    role: Field,
}

impl Signer {
    pub fn new(pubkey_x: [u8; 32], pubkey_y: [u8; 32], scheme: u8, role: Field) -> Self {
        // assert(scheme == 0, "Invalid scheme"); // <- Only EDDSA_POSEIDON for now. ECDSA_SECP256K1 is too slow to be supported yet.
        Self { pubkey_x, pubkey_y, scheme, role }
    }

    pub fn get_address(self) -> Field {
        // let eddsa_poseidon_signer = eddsa_poseidon_signer::EddsaPoseidonSigner::new(self.pubkey_x, self.pubkey_y);
        // eddsa_poseidon_signer.get_address()
        if self.scheme == 0 {
            // EDDSA_POSEIDON
            let eddsa_poseidon_signer = eddsa_poseidon_signer::EddsaPoseidonSigner::new(self.pubkey_x, self.pubkey_y);
            eddsa_poseidon_signer.get_address()
        } else {
            // ECDSA_SECP256K1
            assert(self.scheme == 1, "Invalid scheme");
            let ecdsa_secp256k1_signer = ecdsa_secp256k1_signer::EcdsaSecp256k1Signer::new(self.pubkey_x, self.pubkey_y);
            ecdsa_secp256k1_signer.get_address()
        }
    }

    pub fn to_keystore_leaf(self) -> Field {
        let address = self.get_address();
        Poseidon2::hash([address, self.scheme as Field, self.role], 3)
    }

    pub fn verify_signature(self, signature: [u8; 96], message: Field) -> bool {
        // let eddsa_poseidon_signer = eddsa_poseidon_signer::EddsaPoseidonSigner::new(self.pubkey_x, self.pubkey_y);
        // eddsa_poseidon_signer.verify_signature(signature, message)
        if self.scheme == 0 {
            // EDDSA_POSEIDON
            let eddsa_poseidon_signer = eddsa_poseidon_signer::EddsaPoseidonSigner::new(self.pubkey_x, self.pubkey_y);
            eddsa_poseidon_signer.verify_signature(signature, message)
        } else if self.scheme == 1 {
            // ECDSA_SECP256K1
            let ecdsa_secp256k1_signer = ecdsa_secp256k1_signer::EcdsaSecp256k1Signer::new(self.pubkey_x, self.pubkey_y);
            ecdsa_secp256k1_signer.verify_signature(signature, message)
        } else {
            false
        }
    }
}