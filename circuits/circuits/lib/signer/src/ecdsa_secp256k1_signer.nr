use dep::std;
use crate::secp256k1;

pub struct EcdsaSecp256k1Signer {
    pubkey_x: [u8; 32],
    pubkey_y: [u8; 32],
}

impl EcdsaSecp256k1Signer {
    pub fn new(pubkey_x: [u8; 32], pubkey_y: [u8; 32]) -> Self {
        Self { pubkey_x, pubkey_y }
    }

    pub fn get_address(self) -> Field {
        let pubkey = secp256k1::PubKey::from_xy(self.pubkey_x, self.pubkey_y);
        pubkey.to_eth_address()
    }

    pub fn verify_signature(self, signature: [u8; 96], message: Field) -> bool {
        let message_bytes: [u8; 32] = message.to_be_bytes();
        let mut signature_bytes_array = [0; 64];
        for i in 0..64 {
            signature_bytes_array[i] = signature[i]; // s
        }
        std::ecdsa_secp256k1::verify_signature(
            self.pubkey_x, 
            self.pubkey_y, 
            signature_bytes_array, 
            message_bytes
        )
    }
}