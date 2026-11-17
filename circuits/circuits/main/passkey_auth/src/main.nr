fn main(
    message_hi: pub Field,
    message_lo: pub Field,
    signer_address: pub Field,
    public_key_x: [u8; 32],
    public_key_y: [u8; 32],
    signature: [u8; 64],
    challenge: [u8; 32],
    client_data: [u8; 512],
    client_data_len: u32,
    authenticator_data: [u8; 128],
    authenticator_data_len: u32,
) {
    let (hi, lo) = shared::split_hashed_message(challenge);
    assert((hi == message_hi) & (lo == message_lo), "message mismatch");
    let mut key = [0; 64];
    for i in 0..32 {
        key[i] = public_key_x[i];
        key[i + 32] = public_key_y[i];
    }
    let digest = keccak256::keccak256(key, 64);
    let mut address = [0; 20];
    for i in 0..20 {
        address[i] = digest[i + 12];
    }
    assert(signer_address == Field::from_be_bytes(address), "signer mismatch");
    webauthn::verify_signature(
        public_key_x,
        public_key_y,
        signature,
        client_data,
        client_data_len,
        authenticator_data,
        authenticator_data_len,
        challenge,
    );
}
