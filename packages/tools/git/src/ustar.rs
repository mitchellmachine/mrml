fn set_octal(field: &mut [u8], value: u64) -> Option<()> {
    field.fill(b'0');
    let last = field.len() - 1;
    field[last] = 0;
    let mut remaining = value;
    for i in (0..last).rev() {
        field[i] = b'0' + (remaining & 7) as u8;
        remaining >>= 3;
    }
    if remaining != 0 {
        return None;
    }
    Some(())
}
pub(crate) fn header(path: &str, size: u64, mode: u32, time: u64, kind: u8) -> Option<[u8; 512]> {
    let mut out = [0; 512];
    if path.len() <= 100 {
        out[..path.len()].copy_from_slice(path.as_bytes());
    } else {
        let split = path
            .rmatch_indices('/')
            .find(|(i, _)| *i <= 155 && *i + 1 < path.len() && path.len() - i - 1 <= 100)
            .map(|(i, _)| i)?;
        out[..path.len() - split - 1].copy_from_slice(&path.as_bytes()[split + 1..]);
        out[345..345 + split].copy_from_slice(&path.as_bytes()[..split]);
    }
    set_octal(&mut out[100..108], u64::from(mode))?;
    set_octal(&mut out[108..116], 0)?;
    set_octal(&mut out[116..124], 0)?;
    set_octal(&mut out[124..136], size)?;
    set_octal(&mut out[136..148], time)?;
    out[148..156].fill(b' ');
    out[156] = kind;
    out[257..263].copy_from_slice(b"ustar\0");
    out[263..265].copy_from_slice(b"00");
    let checksum = out.iter().map(|b| u64::from(*b)).sum();
    set_octal(&mut out[148..156], checksum)?;
    Some(out)
}
