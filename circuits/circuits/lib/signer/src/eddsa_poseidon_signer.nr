use std;
use eddsa;
use poseidon::poseidon2::Poseidon2;
use poseidon::poseidon::PoseidonHasher;

pub struct EddsaPoseidonSigner {
    pubkey_x: Field,
    pubkey_y: Field,
}

impl EddsaPoseidonSigner {
    pub fn new(pubkey_x: [u8; 32], pubkey_y: [u8; 32]) -> Self {
        let pubkey_x_field = std::field::bytes32_to_field(pubkey_x);
        let pubkey_y_field = std::field::bytes32_to_field(pubkey_y);
        Self { pubkey_x: pubkey_x_field, pubkey_y: pubkey_y_field }
    }

    pub fn from(pubkey_x: Field, pubkey_y: Field) -> Self {
        Self { pubkey_x, pubkey_y }
    }

    pub fn from_secret(secret: Field) -> Self {
        let pubkey = eddsa::eddsa_to_pub(secret);
        Self::from(pubkey.0, pubkey.1)
    }

    pub fn get_address(self) -> Field {
        Poseidon2::hash([self.pubkey_x, self.pubkey_y], 2)
    }

    pub fn verify_signature(self, signature: [u8; 96], message: Field) -> bool {
        // let message_field = std::field::bytes32_to_field(message);
        let mut signature_s = [0; 32];
        let mut signature_r8_x = [0; 32];
        let mut signature_r8_y = [0; 32];
        for i in 0..32 {
            signature_s[i] = signature[i];
            signature_r8_x[i] = signature[i + 32];
            signature_r8_y[i] = signature[i + 64];
        }
        eddsa::eddsa_verify::<PoseidonHasher>(
            self.pubkey_x,
            self.pubkey_y,
            std::field::bytes32_to_field(signature_s),
            std::field::bytes32_to_field(signature_r8_x),
            std::field::bytes32_to_field(signature_r8_y),
            message,
        )
    }
}