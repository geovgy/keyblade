use trees::merkle::MerkleTree;
use trees::types::{MembershipProver,MT_Creator};
use signer::Signer;
use imt::IndexedMerkleTree;

pub struct Keystore {
    address: Field,
    signers: MerkleTree<Field>,
    registry: MerkleTree<Field>,
    nullifier_root: Field,
    hasher: fn([Field; 2]) -> Field,
    nullifier_hasher: fn([Field; 4]) -> Field,
}

impl Keystore {
    pub fn new(
        address: Field, 
        account_root: Field, 
        registry_root: Field, 
        nullifier_root: Field, 
        hasher: fn([Field; 2]) -> Field,
        nullifier_hasher: fn([Field; 4]) -> Field
    ) -> Self {
        Self {
            address,
            signers: MerkleTree::from(account_root, hasher),
            registry: MerkleTree::from(registry_root, hasher),
            nullifier_root,
            hasher,
            nullifier_hasher,
        }
    }

    pub fn get_registry_leaf(self) -> Field {
        (self.hasher)([self.address, self.signers.root])
    }

    pub fn get_nullifier(self, registry_index: Field) -> Field {
        let leaf = self.get_registry_leaf();
        (self.nullifier_hasher)([self.address, self.signers.root, registry_index, leaf])
    }

    pub fn verify_signer_in_account<let N: u32>(
        self,
        signer: Signer,
        account_index: Field,
        account_siblings: [Field; N]
    ) {
        self.signers.membership(signer.to_keystore_leaf(), account_index, account_siblings);
    }

    pub fn verify_account_in_registry<let N: u32>(
        self,
        registry_index: Field,
        registry_siblings: [Field; N]
    ) {
        let leaf = self.get_registry_leaf();
        self.registry.membership(leaf, registry_index, registry_siblings);
    }

    pub fn verify_exclusion_from_nullifier_tree<let N: u32>(
        self,
        registry_index: Field,
        nullifier_low_idx: u32,
        nullifier_low_value: Field,
        nullifier_next_idx: u32,
        nullifier_next_value: Field,
        nullifier_siblings: [Field; N]
    ) {
        let nullifier = self.get_nullifier(registry_index);
        let nullifier_tree = IndexedMerkleTree::new(self.hasher, self.nullifier_hasher);
        nullifier_tree.verify_exclusion_proof(nullifier_low_idx, nullifier_low_value, nullifier_next_idx, nullifier_next_value, nullifier_low_value, self.nullifier_root, nullifier_siblings, nullifier);
    }

    pub fn verify_signature<let A: u32, let R: u32, let N: u32>(
        self,
        signer: Signer,
        signature: [u8; 96],
        message: Field,
        account_index: Field,
        account_siblings: [Field; A],
        registry_index: Field,
        registry_siblings: [Field; R],
        nullifier_low_idx: u32,
        nullifier_low_value: Field,
        nullifier_next_idx: u32,
        nullifier_next_value: Field,
        nullifier_siblings: [Field; N]
    ) {
        self.verify_signer_in_account(signer, account_index, account_siblings);
        self.verify_account_in_registry(registry_index, registry_siblings);
        self.verify_exclusion_from_nullifier_tree(registry_index, nullifier_low_idx, nullifier_low_value, nullifier_next_idx, nullifier_next_value, nullifier_siblings);
        let valid = signer.verify_signature(signature, message);
        assert(valid, "Invalid signature");
    }
}
