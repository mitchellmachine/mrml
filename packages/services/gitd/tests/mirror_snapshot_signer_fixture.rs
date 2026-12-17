//! Existing deterministic snapshot publisher for disposable fixtures only.

use mrml_openpgp::{MAX_OPENPGP_PUBLIC_KEY_BYTES, SigningKeyV6};

pub(super) fn synthetic_publisher() -> SigningKeyV6 {
    SigningKeyV6::from_seed([7; 32], 1_700_000_000).unwrap()
}

pub(super) fn publisher_public_key() -> Vec<u8> {
    let mut public = vec![0; MAX_OPENPGP_PUBLIC_KEY_BYTES];
    let length = synthetic_publisher().public_key().encode_ascii(&mut public).unwrap();
    public.truncate(length);
    public
}
