use poseidon::poseidon2::Poseidon2;
use ecrecover::secp256k1::PubKey;

pub struct Signer {
    pubkey: PubKey,
    scheme: u8, // 0: EDDSA_POSEIDON, 1: ECDSA_SECP256K1
    role: Field,
}

impl Signer {
    pub fn new(pubkey_x: [u8; 32], pubkey_y: [u8; 32], scheme: u8, role: Field) -> Self {
        assert(scheme == 1, "Invalid scheme"); // <- Only ECDSA_SECP256K1 is supported for now
        let pubkey = PubKey::from_xy(pubkey_x, pubkey_y);
        Self { pubkey, scheme, role }
    }

    pub fn get_address(self) -> Field {
        self.pubkey.to_eth_address()
    }

    pub fn to_keystore_leaf(self) -> Field {
        let address = self.get_address();
        Poseidon2::hash([address, self.scheme as Field, self.role], 3)
    }

    pub fn verify_signature(self, signature: [u8; 64], message: [u8; 32]) -> bool {
        self.pubkey.verify_sig(signature, message)
    }
}