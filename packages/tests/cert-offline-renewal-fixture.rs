//! Writes synthetic records used by the Certd offline renewal runbook.

use std::{
    env, fs,
    io::{self, Write},
    path::Path,
};

// MRMLADM1 v1 account rollover, request generation 11 and policy generation 7.
const ACCOUNT_REQUEST: &str = concat!(
    "4d524d4c41444d310001010000000004000000000000000b0000000000000007",
    "00000000000000000000000000000000a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
    "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5e3fe149a5f3202846855a4f504aa1230",
    "62439f41c9ff869d743e698d0e99189800000016000000000000000000000000",
    "73796e7468657469632d6163636f756e742d706c616e",
);

// MRMLCST1 v1 active generation 3, saved warning, deadline 90, expiry 100.
const DEFERRED_SNAPSHOT: &str = concat!(
    "4d524d4c4353543100010003000000e92a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
    "0000000000000007000000000000000312121212121212121212121212121212",
    "1212121212121212121212121212121213131313131313131313131313131313",
    "1313131313131313131313131313131314141414141414141414141414141414",
    "14141414141414141414141414141414000000000000000a0000000000000064",
    "000000000000000507636c61737369630101000b6769742e6578616d706c6500",
    "000000000000030541512e416701020000000000000000005a00000000000000",
    "3c0000000000000064",
);

// The same active descriptor, with the saved schedule flag clear.
const UNSCHEDULED_SNAPSHOT: &str = concat!(
    "4d524d4c4353543100010001000000bf2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
    "0000000000000007000000000000000312121212121212121212121212121212",
    "1212121212121212121212121212121213131313131313131313131313131313",
    "1313131313131313131313131313131314141414141414141414141414141414",
    "14141414141414141414141414141414000000000000000a0000000000000064",
    "000000000000000507636c61737369630101000b6769742e6578616d706c65",
);

fn write_fixture(path: &Path, hex: &str) -> io::Result<()> {
    assert!(
        hex.len().is_multiple_of(2),
        "fixture hex must contain whole bytes"
    );
    let bytes: Vec<_> = hex
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("fixture hex must be ASCII");
            u8::from_str_radix(pair, 16).expect("fixture hex must contain only hexadecimal digits")
        })
        .collect();
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?
        .write_all(&bytes)
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [directory] = args.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: cert-offline-renewal-fixture NEW_DIRECTORY",
        ));
    };
    let directory = Path::new(directory);
    fs::create_dir(directory)?;
    write_fixture(&directory.join("account-only.request"), ACCOUNT_REQUEST)?;
    write_fixture(&directory.join("deferred.snapshot"), DEFERRED_SNAPSHOT)?;
    write_fixture(&directory.join("unscheduled.snapshot"), UNSCHEDULED_SNAPSHOT)
}
