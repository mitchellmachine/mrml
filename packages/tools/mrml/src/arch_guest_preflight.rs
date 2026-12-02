//! Read-only guest payload preflight for the pinned Arch x86-64 release.
//! Linux boot protocol: https://docs.kernel.org/arch/x86/boot.html
use super::{MEDIA, PAYLOADS, verify, verify_reader};
use std::{fs::File, io::Read, path::Path};

#[path = "arch_guest_materialize.rs"]
pub mod materialize;

const RAM_END: u64 = 1 << 30;
const PARAMS: u64 = 1 << 20;
const COMMAND: u64 = PARAMS + 4096;
const CMDLINE: &[u8] = b"archisobasedir=arch archisosearchuuid=2026-12-01-16-10-24-00\0";

struct Plan {
    params: [u8; 4096],
    kernel: u64,
    source: u64,
    source_bytes: u64,
    workspace_end: u64,
    initrd: u64,
    initrd_size: u64,
}

fn layout(
    h: &[u8; 1024],
    kernel_size: u64,
    initrd_size: u64,
    ram_end: u64,
) -> Result<Plan, &'static str> {
    let u16_at = |i: usize| u16::from_le_bytes(h[i..i + 2].try_into().unwrap());
    let u32_at = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
    if &h[0x202..0x206] != b"HdrS"
        || u16_at(0x1fe) != 0xaa55
        || u16_at(0x206) < 0x20c
        || h[0x211] & 1 == 0
        || u16_at(0x236) & 1 == 0
        || h[0x234] == 0
        || h[0x200] != 0xeb
    {
        return Err("unsupported relocatable x86-64 bzImage header");
    }
    let header_end = 0x202 + usize::from(h[0x201]);
    if header_end < 0x264 || CMDLINE.len() - 1 > u32_at(0x238) as usize {
        return Err("incomplete setup header or insufficient command line space");
    }
    let setup = if h[0x1f1] == 0 { 4 } else { h[0x1f1] };
    let source = (u64::from(setup) + 1) * 512;
    let source_bytes = u64::from(u32_at(0x1f4)) * 16;
    let workspace = u64::from(u32_at(0x260));
    if source_bytes <= 0x200 || source + source_bytes > kernel_size || workspace < source_bytes {
        return Err("invalid protected-mode image or decompression bounds");
    }
    let kernel = u64::from_le_bytes(h[0x258..0x260].try_into().unwrap());
    let alignment = u64::from(u32_at(0x230));
    if !alignment.is_power_of_two() || !kernel.is_multiple_of(alignment) || kernel < COMMAND + 4096
    {
        return Err("kernel conflicts with reserved memory or violates alignment");
    }
    let workspace_end = kernel
        .checked_add(workspace)
        .ok_or("kernel extent overflow")?;
    if ram_end > RAM_END || !ram_end.is_multiple_of(4096) || initrd_size == 0 {
        return Err("unsupported RAM or initramfs size");
    }
    let limit = ram_end.min(u64::from(u32_at(0x22c)) + 1);
    let initrd = limit
        .checked_sub(initrd_size)
        .ok_or("initramfs exceeds address ceiling")?
        & !4095;
    if initrd < workspace_end {
        return Err("kernel and initramfs overlap");
    }
    let mut params = [0; 4096];
    params[0x1f1..header_end].copy_from_slice(&h[0x1f1..header_end]);
    params[0x210] = 0xff;
    for (offset, value) in [
        (0x214, kernel),
        (0x218, initrd),
        (0x21c, initrd_size),
        (0x228, COMMAND),
    ] {
        params[offset..offset + 4].copy_from_slice(
            &u32::try_from(value)
                .map_err(|_| "setup pointer overflow")?
                .to_le_bytes(),
        );
    }
    params[0x1e8] = 2;
    for (index, (start, len, kind)) in [(0u64, PARAMS, 2u32), (PARAMS, ram_end - PARAMS, 1u32)]
        .into_iter()
        .enumerate()
    {
        let i = 0x2d0 + 20 * index;
        params[i..i + 8].copy_from_slice(&start.to_le_bytes());
        params[i + 8..i + 16].copy_from_slice(&len.to_le_bytes());
        params[i + 16..i + 20].copy_from_slice(&kind.to_le_bytes());
    }
    Ok(Plan {
        params,
        kernel,
        source,
        source_bytes,
        workspace_end,
        initrd,
        initrd_size,
    })
}

pub(super) fn command(cache: &Path, prepared: &Path) -> Result<(), String> {
    let (iso, size, hash) = MEDIA[1];
    verify(&cache.join(iso), size, hash)?;
    let (kernel, _, kernel_size, kernel_hash) = PAYLOADS[0];
    let (initrd, _, initrd_size, initrd_hash) = PAYLOADS[1];
    verify(&prepared.join(initrd), initrd_size, initrd_hash)?;
    let mut file = File::open(prepared.join(kernel)).map_err(|e| e.to_string())?;
    let mut header = [0; 1024];
    file.read_exact(&mut header).map_err(|e| e.to_string())?;
    // Hash the exact captured header alongside the remaining bytes.
    verify_reader(header.as_slice().chain(file), kernel_size, kernel_hash)?;
    let p = layout(&header, kernel_size, initrd_size, RAM_END)?;
    println!(
        "preflight=validated startup=unavailable ram_bytes={RAM_END} reserved_low_end={PARAMS:#x}"
    );
    println!(
        "kernel_source={:#x} copy_bytes={} kernel_gpa={:#x} workspace_end={:#x} entry_rip={:#x}",
        p.source,
        p.source_bytes,
        p.kernel,
        p.workspace_end,
        p.kernel + 0x200
    );
    println!(
        "boot_params_rsi={PARAMS:#x} boot_params_bytes={} cmdline_gpa={COMMAND:#x} cmdline_bytes={} initrd_gpa={:#x} initrd_bytes={}",
        p.params.len(),
        CMDLINE.len(),
        p.initrd,
        p.initrd_size
    );
    println!(
        "iso_sha256={hash} iso_bytes={size} access=read-only revocation=required owner_generation=unbound"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn header() -> [u8; 1024] {
        let mut h = [0; 1024];
        h[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
        h[0x200..0x208].copy_from_slice(b"\xeb\x65HdrS\x0f\x02");
        h[0x211] = 1;
        h[0x234] = 1;
        h[0x236] = 1;
        for (offset, value) in [
            (0x1f4, 256u32),
            (0x22c, 0x7fffffff),
            (0x230, 0x200000),
            (0x238, 2047),
            (0x258, 0x1000000),
            (0x260, 0x400000),
        ] {
            h[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        h
    }

    #[test]
    fn zero_page_and_copy_extents_match_protocol() {
        let p = layout(&header(), 6656, 4097, RAM_END).unwrap();
        assert_eq!(p.source, 2560);
        assert_eq!(p.source_bytes, 4096);
        assert_eq!(p.initrd, RAM_END - 8192);
        assert_eq!(&p.params[0x218..0x21c], &(p.initrd as u32).to_le_bytes());
        assert_eq!(p.params[0x1e8], 2);
        assert_eq!(p.params[0x2d0 + 16], 2);
        assert_eq!(p.params[0x2d0 + 20 + 16], 1);
        assert_eq!(p.params[0x1ef], 0);
    }

    #[test]
    fn rejects_truncation_reserved_overlap_and_overflow() {
        let h = header();
        assert!(layout(&h, 6655, 4096, RAM_END).is_err());
        assert!(layout(&h, 6656, 4096, 0x1400000).is_err());
        for addr in [0, PARAMS, u64::MAX - 0x1fffff] {
            let mut bad = h;
            bad[0x258..0x260].copy_from_slice(&addr.to_le_bytes());
            assert!(layout(&bad, 6656, 4096, RAM_END).is_err());
        }
        let mut bad = h;
        bad[0x236] = 0;
        assert!(layout(&bad, 6656, 4096, RAM_END).is_err());
        let mut bad = h;
        bad[0x22c..0x230].copy_from_slice(&4095u32.to_le_bytes());
        assert!(layout(&bad, 6656, 4097, RAM_END).is_err());
    }
}
