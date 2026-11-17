// Adapted from olehmisar/noir_webauthn v0.37.2 (Apache-2.0).
// Modified for Noir 1.0.0 and current noir-lang SHA256/base64 libraries.
// Adds signed-prefix/challenge bounds and requires user presence/verification.
pub fn verify_signature(
    x: [u8; 32],
    y: [u8; 32],
    signature: [u8; 64],
    client: [u8; 512],
    client_len: u32,
    auth: [u8; 128],
    auth_len: u32,
    challenge: [u8; 32],
) {
    assert((client_len >= 81) & (client_len <= 512), "client length");
    assert((auth_len >= 37) & (auth_len <= 128), "authenticator length");
    let prefix = "{\"type\":\"webauthn.get\",\"challenge\":\"".as_bytes();
    for i in 0..36 {
        assert(client[i] == prefix[i], "client prefix");
    }
    let encoded: [u8; 43] = base64::BASE64_URL_ENCODER::encode(challenge);
    for i in 0..43 {
        assert(client[36 + i] == encoded[i], "challenge mismatch");
    }
    assert((client[79] == 34) & (client[80] == 44), "challenge delimiter");
    assert((auth[32] & 5) == 5, "UP and UV required");
    let client_hash = sha256::sha256_var(client, client_len);
    let mut signed = [0; 160];
    for i in 0..128 {
        if i < auth_len {
            signed[i] = auth[i];
        }
    }
    for i in 0..32 {
        signed[auth_len + i] = client_hash[i];
    }
    let digest = sha256::sha256_var(signed, auth_len + 32);
    assert(std::ecdsa_secp256r1::verify_signature(x, y, signature, digest), "invalid signature");
}
