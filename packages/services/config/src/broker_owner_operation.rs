use super::{invalid, std};
use std::io;

pub(crate) const SELECTION: [u8; 32] = [0xc6, 0x6e, 0x54, 0xab, 0x66, 0x04, 0xbd, 0x6e, 0xd2, 0x17, 0xc9, 0x6f, 0x40, 0x36, 0xbd, 0xf3, 0x63, 0x1f, 0x85, 0x51, 0xc8, 0x07, 0x40, 0x6f, 0x2f, 0x35, 0xec, 0xc6, 0x11, 0x1d, 0x60, 0xb9];
pub(crate) const BINDING: [u8; 40] = [0x4d, 0x52, 0x4d, 0x4c, 0x53, 0x50, 0x56, 0x31, 0x1d, 0xcd, 0x20, 0x35, 0x18, 0xca, 0xd1, 0x94, 0x22, 0xcf, 0x4f, 0xe1, 0x76, 0xf7, 0x95, 0x9d, 0x12, 0x53, 0x79, 0x50, 0x33, 0x6c, 0x2d, 0xe6, 0xd1, 0x9d, 0x8c, 0x47, 0xf0, 0x7e, 0x19, 0xd3];
pub(crate) const VOLUME_HASH: [u8; 32] = [0x33, 0xa4, 0x8b, 0x07, 0x98, 0x87, 0x53, 0x9d, 0x6a, 0xa5, 0x91, 0x3b, 0xfd, 0xbf, 0x7e, 0xa7, 0x5c, 0xcd, 0x3a, 0x7c, 0x71, 0xe4, 0xf3, 0xa0, 0x69, 0x96, 0xfb, 0x61, 0x80, 0x73, 0x3a, 0x97];
pub(crate) const AUTHORITY: [u8; 32] = [0xbd, 0x39, 0x4f, 0x0e, 0xd6, 0xa0, 0x43, 0x66, 0x44, 0x89, 0x65, 0x0b, 0x22, 0xa6, 0x4e, 0x12, 0x3a, 0xe8, 0x5e, 0x8a, 0xff, 0x33, 0x49, 0xbc, 0x9a, 0xd6, 0x33, 0x5d, 0x29, 0x45, 0x87, 0x09];
pub(crate) const CONFIG: [u8; 32] = [0x4d, 0x3b, 0x26, 0x57, 0xbd, 0x43, 0x94, 0x92, 0x0b, 0x2a, 0xa7, 0xff, 0xe3, 0xeb, 0xba, 0x3c, 0x29, 0x60, 0x75, 0x83, 0x39, 0xda, 0x1a, 0x04, 0xc8, 0xb7, 0xe3, 0x17, 0x0d, 0x61, 0x44, 0xe8];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Operation { Recover = 1, CheckRestored = 2 }

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub(crate) enum Role { Broker = 1, Recovery = 2 }

// This wire record only has meaning on the designated child's inherited
// channel from its verified direct owner, after both peer observations.
pub(crate) fn frame(op: Operation, role: Role, pid: u32) -> [u8; 46] {
    let mut bytes = [0; 46];
    bytes[..8].copy_from_slice(b"MRMLJOP1");
    bytes[8] = op as u8;
    bytes[9] = role as u8;
    bytes[10..14].copy_from_slice(&pid.to_le_bytes());
    bytes[14..].copy_from_slice(&SELECTION);
    bytes
}

pub(crate) fn decode(bytes: &[u8; 46], role: Role, pid: u32) -> io::Result<Operation> {
    let op = match bytes[8] { 1 => Operation::Recover, 2 => Operation::CheckRestored, _ => return Err(invalid()) };
    if pid <= 1 || *bytes != frame(op, role, pid) { return Err(invalid()); }
    Ok(op)
}

#[test]
fn authorization_is_exact_to_selection_child_role_and_verb() {
    let grant = frame(Operation::Recover, Role::Recovery, 42);
    assert_eq!(decode(&grant, Role::Recovery, 42).unwrap(), Operation::Recover);
    assert!(decode(&grant, Role::Broker, 42).is_err());
    assert!(decode(&grant, Role::Recovery, 43).is_err());
    for i in [0, 8, 14, 45] {
        let mut wrong = grant;
        wrong[i] ^= 0xff;
        assert!(decode(&wrong, Role::Recovery, 42).is_err());
    }
}

#[test]
#[ignore = "requires the independently retained public fixture selection"]
fn public_selection_covers_each_operation_pin() {
    use std::{env, fs};
    use std::fmt::Write;
    let path = env::var_os("MRML_STOPPED_OWNER_SELECTION").unwrap();
    let data = fs::read(path).unwrap();
    assert_eq!(mrml_crypto::Sha256::digest(&data), SELECTION);
    let record = std::str::from_utf8(&data).unwrap();
    for (name, bytes) in [
        ("setting", BINDING.as_slice()),
        ("volume_sha3_256", VOLUME_HASH.as_slice()),
        ("config_digest", CONFIG.as_slice()),
        ("authority_digest", AUTHORITY.as_slice()),
    ] {
        let mut field = std::format!("{name}=");
        for byte in bytes {
            write!(field, "{byte:02x}").unwrap();
        }
        assert_eq!(record.lines().filter(|line| *line == field).count(), 1);
    }
}
