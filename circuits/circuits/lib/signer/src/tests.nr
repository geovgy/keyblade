use crate::{ECRecoverSig, Signer};
use shared::{proofs::RecursiveInnerProof, types::EthereumAddress};

global SPENDER: EthereumAddress = 123;
global VK_HASH: Field = 22;

#[test(should_fail_with = "ecrecover is disabled")]
fn rejects_disabled_ecdsa() {
    let signer = Signer::new(SPENDER, false, false, VK_HASH, 0);
    let signature: ECRecoverSig = std::mem::zeroed();
    let _ = signer.verify_auth([0; 32], Option::some(signature), Option::none());
}

#[test(should_fail_with = "auth proof does not exist")]
fn rejects_missing_recursive_proof() {
    let signer = Signer::new(SPENDER, false, false, VK_HASH, 0);
    let _ = signer.verify_auth([0; 32], Option::none(), Option::none());
}

#[test(should_fail_with = "auth proof verification key hash mismatch")]
fn rejects_unregistered_recursive_verification_key() {
    let signer = Signer::new(SPENDER, false, false, VK_HASH, 0);
    let mut auth_proof: RecursiveInnerProof = std::mem::zeroed();
    auth_proof.vk_hash = VK_HASH + 1;
    let _ = signer.verify_auth([0; 32], Option::none(), Option::some(auth_proof));
}

// Valid secp256k1 fixture from the ecrecover dependency's test_ecrecover.
fn signature_fixture() -> (EthereumAddress, ECRecoverSig, [u8; 32]) {
    let signature = ECRecoverSig {
        pub_key_x: [
            131, 24, 83, 91, 84, 16, 93, 74, 122, 174, 96, 192, 143, 196, 95, 150, 135, 24, 27, 79,
            223, 198, 37, 189, 26, 117, 63, 167, 57, 127, 237, 117,
        ],
        pub_key_y: [
            53, 71, 241, 28, 168, 105, 102, 70, 242, 243, 172, 176, 142, 49, 1, 106, 250, 194, 62,
            99, 12, 93, 17, 245, 159, 97, 254, 245, 123, 13, 42, 165,
        ],
        signature: [
            57, 17, 112, 239, 241, 30, 64, 157, 170, 50, 85, 145, 156, 69, 226, 85, 147, 164, 10,
            82, 71, 93, 42, 132, 200, 220, 161, 255, 95, 241, 211, 141, 81, 7, 150, 25, 25, 27, 162,
            213, 80, 61, 12, 170, 50, 4, 154, 203, 252, 229, 119, 29, 202, 153, 50, 25, 126, 145,
            245, 23, 136, 75, 29, 177,
        ],
    };
    let message = [
        13, 82, 120, 60, 76, 186, 215, 235, 175, 126, 185, 67, 252, 100, 143, 82, 130, 165, 32, 112,
        68, 47, 193, 141, 141, 209, 109, 219, 47, 203, 175, 102,
    ];
    let spender: EthereumAddress = 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266;
    (spender, signature, message)
}

#[test]
fn authorize_registered_ecdsa() {
    let (spender, signature, message) = signature_fixture();
    let signer = Signer::new(spender, false, true, VK_HASH, 0);
    let result = signer.verify_auth(message, Option::some(signature), Option::none());
    assert(result == (0x0d52783c4cbad7ebaf7eb943fc648f52, 0x82a52070442fc18d8dd16ddb2fcbaf66));
}
