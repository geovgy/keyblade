pub type EthereumAddress = Field;

pub type AccountAddress = Field;

pub type NullifyingPublicKey = Field;

pub type NullifyingSecret = Field;

pub type Bytes4 = [u8; 4];

pub type Bytes20 = [u8; 20];

pub type Bytes32 = [u8; 32];

pub fn from_eth_address_to_bytes(eth_address: EthereumAddress) -> Bytes20 {
    let bytes: Bytes20 = Field::to_be_bytes(eth_address);
    bytes
}

pub fn from_bytes_to_eth_address(value: Bytes20) -> EthereumAddress {
    Field::from_be_bytes(value)
}
