#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "../../../tools/git/tests/socket-free-admitted-fetch.rs"]
mod fixture;

#[test]
#[ignore = "run with the socket-free fixture setup and its private scratch parent"]
fn joined_readback() {
    use std::{env, path::PathBuf};

    let input = |name| PathBuf::from(env::var_os(name).expect("use the socket-free fixture setup"));
    let transcript = input("MRML_TOR_READBACK_TRANSCRIPT");
    let tls = input("MRML_TOR_READBACK_TLS");
    let mode = env::var("MRML_TOR_READBACK_CASE").expect("missing fixture case");
    fixture::run_joined_readback(&transcript, &tls, &mode);
}
