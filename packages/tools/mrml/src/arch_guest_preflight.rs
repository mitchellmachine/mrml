//! Read-only guest payload preflight for the pinned Arch x86-64 release.
//! Linux boot protocol: https://docs.kernel.org/arch/x86/boot.html
//! Exact payload hashes identify checked bytes, not an installed Storage file
//! generation or its original READ owner. No result here admits startup.
use super::{MEDIA, PAYLOADS, verify, verify_reader};
use std::{fs::File, io::Read, path::Path};

#[path = "arch_guest_materialize.rs"]
pub mod materialize;

const RAM_END: u64 = 1 << 30;
const PARAMS: u64 = 1 << 20;
const COMMAND: u64 = PARAMS + 4096;
const CMDLINE: &[u8] = b"archisobasedir=arch archisosearchuuid=2026-12-01-16-10-24-00\0";
const REPORT_PREFIX: &str = "arch_guest_preflight|";
const REPORT_FIELDS: [&str; 6] = [
    "media",
    "initrd",
    "kernel",
    "layout",
    "owner_generation",
    "native_startup",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckStatus {
    NotChecked,
    Accepted,
    Refused,
}

impl CheckStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::NotChecked => "not_checked",
            Self::Accepted => "checked_accept",
            Self::Refused => "checked_refusal",
        }
    }

    fn parse(label: &str) -> Option<Self> {
        match label {
            "not_checked" => Some(Self::NotChecked),
            "checked_accept" => Some(Self::Accepted),
            "checked_refusal" => Some(Self::Refused),
            _ => None,
        }
    }
}

struct PreflightChecks {
    media: CheckStatus,
    initrd: CheckStatus,
    kernel: CheckStatus,
    layout: CheckStatus,
    owner_generation: CheckStatus,
    native_startup: CheckStatus,
}

impl PreflightChecks {
    const fn new() -> Self {
        Self {
            media: CheckStatus::NotChecked,
            initrd: CheckStatus::NotChecked,
            kernel: CheckStatus::NotChecked,
            layout: CheckStatus::NotChecked,
            owner_generation: CheckStatus::NotChecked,
            native_startup: CheckStatus::NotChecked,
        }
    }

    fn report(&self) -> String {
        format!(
            "media={} initrd={} kernel={} layout={} owner_generation={} native_startup={}",
            self.media.label(),
            self.initrd.label(),
            self.kernel.label(),
            self.layout.label(),
            self.owner_generation.label(),
            self.native_startup.label(),
        )
    }

    fn display_lines(&self, result: &Result<Plan, String>) -> (String, String) {
        let machine = format!("{REPORT_PREFIX}{}", self.report());
        let human = if result.is_ok() {
            format!(
                "preflight=validated startup=unavailable ram_bytes={RAM_END} reserved_low_end={PARAMS:#x}"
            )
        } else {
            "preflight=refused startup=unavailable".to_owned()
        };
        (machine, human)
    }
}

/// Interpret an untrusted copied report for display only. It cannot authorize
/// a Storage read, an owner generation, or native startup.
pub(super) fn explain_line(line: &str) -> Result<String, String> {
    let fields = line
        .strip_prefix(REPORT_PREFIX)
        .ok_or("PreflightReportPrefix")?
        .split(' ')
        .collect::<Vec<_>>();
    if fields.len() != REPORT_FIELDS.len() {
        return Err("PreflightReportShape".to_owned());
    }
    let mut states = [CheckStatus::NotChecked; 6];
    for (index, field) in fields.iter().enumerate() {
        let (key, value) = field.split_once('=').ok_or("PreflightReportShape")?;
        if key != REPORT_FIELDS[index] {
            return Err("PreflightReportShape".to_owned());
        }
        states[index] = CheckStatus::parse(value).ok_or("PreflightReportUnknownState")?;
    }
    if states[4..] != [CheckStatus::NotChecked; 2] {
        return Err("PreflightReportUnsupportedOwnerClaim".to_owned());
    }
    let mut first_unchecked = None;
    let mut refusal = None;
    for (index, state) in states[..4].iter().enumerate() {
        match state {
            CheckStatus::Accepted if first_unchecked.is_some() || refusal.is_some() => {
                return Err("PreflightReportSequence".to_owned());
            }
            CheckStatus::Refused if first_unchecked.is_some() || refusal.is_some() => {
                return Err("PreflightReportSequence".to_owned());
            }
            CheckStatus::Refused => refusal = Some(REPORT_FIELDS[index]),
            CheckStatus::NotChecked if first_unchecked.is_none() => {
                first_unchecked = Some(REPORT_FIELDS[index]);
            }
            _ => {}
        }
    }
    let (reported_payload, at) = if let Some(at) = refusal {
        ("checked_refusal", at)
    } else if let Some(at) = first_unchecked {
        ("incomplete", at)
    } else {
        ("checked_accept", "none")
    };
    Ok(format!(
        "preflight_observation|reported_payload={reported_payload}|at={at}|owner_generation=not_checked|native_startup=not_checked|startup=unavailable|report_trust=untrusted"
    ))
}

fn checked<T, E>(result: Result<T, E>, status: &mut CheckStatus) -> Result<T, E> {
    *status = if result.is_ok() {
        CheckStatus::Accepted
    } else {
        CheckStatus::Refused
    };
    result
}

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
    let mut checks = PreflightChecks::new();
    let result = (|| {
        let (iso, size, hash) = MEDIA[1];
        checked(verify(&cache.join(iso), size, hash), &mut checks.media)?;
        let (kernel, _, kernel_size, kernel_hash) = PAYLOADS[0];
        let (initrd, _, initrd_size, initrd_hash) = PAYLOADS[1];
        checked(
            verify(&prepared.join(initrd), initrd_size, initrd_hash),
            &mut checks.initrd,
        )?;
        let mut file = checked(
            File::open(prepared.join(kernel)).map_err(|e| e.to_string()),
            &mut checks.kernel,
        )?;
        let mut header = [0; 1024];
        checked(
            file.read_exact(&mut header).map_err(|e| e.to_string()),
            &mut checks.kernel,
        )?;
        // Hash the exact captured header alongside the remaining bytes.
        checked(
            verify_reader(header.as_slice().chain(file), kernel_size, kernel_hash),
            &mut checks.kernel,
        )?;
        checked(
            layout(&header, kernel_size, initrd_size, RAM_END).map_err(|error| error.to_owned()),
            &mut checks.layout,
        )
    })();
    let (machine, human) = checks.display_lines(&result);
    println!("{machine}");
    println!("{human}");
    let p = result?;
    let (_, size, hash) = MEDIA[1];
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
    fn accepted_check_does_not_claim_unchecked_native_prerequisites() {
        let mut checks = PreflightChecks::new();
        assert_eq!(checked::<(), ()>(Ok(()), &mut checks.media), Ok(()));
        assert_eq!(checks.media, CheckStatus::Accepted);
        assert_eq!(checks.initrd, CheckStatus::NotChecked);
        assert_eq!(checked::<(), ()>(Err(()), &mut checks.kernel), Err(()));
        assert_eq!(checks.kernel, CheckStatus::Refused);
        assert_eq!(checks.layout, CheckStatus::NotChecked);
        assert_eq!(checks.owner_generation, CheckStatus::NotChecked);
        assert_eq!(checks.native_startup, CheckStatus::NotChecked);
        assert_eq!(
            checks.report(),
            "media=checked_accept initrd=not_checked kernel=checked_refusal layout=not_checked owner_generation=not_checked native_startup=not_checked"
        );
    }

    #[test]
    fn fully_checked_payload_still_does_not_claim_owner_or_startup() {
        let mut checks = PreflightChecks::new();
        for status in [
            &mut checks.media,
            &mut checks.initrd,
            &mut checks.kernel,
            &mut checks.layout,
        ] {
            assert_eq!(checked::<(), ()>(Ok(()), status), Ok(()));
        }
        assert_eq!(
            checks.report(),
            "media=checked_accept initrd=checked_accept kernel=checked_accept layout=checked_accept owner_generation=not_checked native_startup=not_checked"
        );
    }

    #[test]
    fn machine_and_human_lines_share_accepted_payload_result() {
        let mut checks = PreflightChecks::new();
        for status in [
            &mut checks.media,
            &mut checks.initrd,
            &mut checks.kernel,
            &mut checks.layout,
        ] {
            checked::<(), ()>(Ok(()), status).unwrap();
        }
        let result = layout(&header(), 6656, 4097, RAM_END).map_err(str::to_owned);
        let (machine, human) = checks.display_lines(&result);
        assert_eq!(
            machine,
            "arch_guest_preflight|media=checked_accept initrd=checked_accept kernel=checked_accept layout=checked_accept owner_generation=not_checked native_startup=not_checked"
        );
        assert_eq!(
            human,
            format!(
                "preflight=validated startup=unavailable ram_bytes={RAM_END} reserved_low_end={PARAMS:#x}"
            )
        );
    }

    #[test]
    fn machine_and_human_lines_preserve_refusal_and_unchecked_stages() {
        let mut checks = PreflightChecks::new();
        checked::<(), ()>(Ok(()), &mut checks.media).unwrap();
        assert!(checked::<(), ()>(Err(()), &mut checks.initrd).is_err());
        let result: Result<Plan, String> = Err("ordinary read refusal".to_owned());
        let (machine, human) = checks.display_lines(&result);
        assert_eq!(
            machine,
            "arch_guest_preflight|media=checked_accept initrd=checked_refusal kernel=not_checked layout=not_checked owner_generation=not_checked native_startup=not_checked"
        );
        assert_eq!(human, "preflight=refused startup=unavailable");
        assert!(result.is_err());
    }

    #[test]
    fn copied_positive_report_remains_an_untrusted_observation() {
        let mut checks = PreflightChecks::new();
        for status in [
            &mut checks.media,
            &mut checks.initrd,
            &mut checks.kernel,
            &mut checks.layout,
        ] {
            checked::<(), ()>(Ok(()), status).unwrap();
        }
        let result = layout(&header(), 6656, 4097, RAM_END).map_err(str::to_owned);
        let (line, _) = checks.display_lines(&result);
        assert_eq!(
            explain_line(&line).unwrap(),
            "preflight_observation|reported_payload=checked_accept|at=none|owner_generation=not_checked|native_startup=not_checked|startup=unavailable|report_trust=untrusted"
        );
    }

    #[test]
    fn copied_refusal_report_keeps_its_first_refused_check() {
        let mut checks = PreflightChecks::new();
        checked::<(), ()>(Ok(()), &mut checks.media).unwrap();
        assert!(checked::<(), ()>(Err(()), &mut checks.initrd).is_err());
        let (line, _) = checks.display_lines(&Err("ordinary read refusal".to_owned()));
        assert_eq!(
            explain_line(&line).unwrap(),
            "preflight_observation|reported_payload=checked_refusal|at=initrd|owner_generation=not_checked|native_startup=not_checked|startup=unavailable|report_trust=untrusted"
        );
    }

    #[test]
    fn copied_unknown_or_impossible_report_never_becomes_acceptance() {
        let accepted = "arch_guest_preflight|media=checked_accept initrd=checked_accept kernel=checked_accept layout=checked_accept owner_generation=not_checked native_startup=not_checked";
        assert_eq!(
            explain_line(&accepted.replace("layout=checked_accept", "layout=unknown")),
            Err("PreflightReportUnknownState".to_owned())
        );
        assert_eq!(
            explain_line(&accepted.replace(
                "owner_generation=not_checked",
                "owner_generation=checked_accept"
            )),
            Err("PreflightReportUnsupportedOwnerClaim".to_owned())
        );
        assert_eq!(
            explain_line(&accepted.replace("initrd=checked_accept", "initrd=not_checked")),
            Err("PreflightReportSequence".to_owned())
        );
    }

    #[test]
    fn fixture_emits_preflight_lines_for_cli_round_trip() {
        // These records describe only synthetic checks. The CLI consumer must
        // retain that distinction when it receives the emitted line verbatim.
        let mut accepted = PreflightChecks::new();
        for status in [
            &mut accepted.media,
            &mut accepted.initrd,
            &mut accepted.kernel,
            &mut accepted.layout,
        ] {
            checked::<(), ()>(Ok(()), status).unwrap();
        }
        let plan = layout(&header(), 6656, 4097, RAM_END).map_err(str::to_owned);
        let (accepted_line, accepted_human) = accepted.display_lines(&plan);
        assert!(accepted_human.starts_with("preflight=validated startup=unavailable "));
        println!("{accepted_line}");

        let mut refused = PreflightChecks::new();
        checked::<(), ()>(Ok(()), &mut refused.media).unwrap();
        assert!(checked::<(), ()>(Err(()), &mut refused.initrd).is_err());
        let (refused_line, refused_human) =
            refused.display_lines(&Err("ordinary fixture refusal".to_owned()));
        assert_eq!(refused_human, "preflight=refused startup=unavailable");
        println!("{refused_line}");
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
