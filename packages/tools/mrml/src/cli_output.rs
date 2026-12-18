#[cfg(windows)]
use crate::nvidia_firmware;
use crate::{Component, Workspace, arch_guest};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OutputMode {
    Human,
    Structured,
}

pub(super) fn print_help() {
    println!("mrml - canonical MRML repository build frontend (native migration stage)");
    println!(
        "usage: mrml <list|doctor|audit|assurance|build|test|compiler|manifest|interface|package|release|cert|agent> [component] [options]"
    );
    #[cfg(windows)]
    println!("       {}", nvidia_firmware::USAGE);
    println!("       {}", arch_guest::USAGE);
    println!("       mrml explain-application-isolation MACHINE_LINE");
    println!("       mrml summarize-launcher-observations PREFLIGHT_LINE ADMISSION_LINE RESULT_LINE");
    println!("       mrml manifest <check|fmt|lock> [--check]");
    println!("       mrml assurance <check|generate|inspect>");
    println!("       mrml test --fixture hosted-network-refusal (Linux)");
    println!(
        "       mrml usb image OUTPUT.img | mrml usb list [--erase|-e] | mrml usb burn IMAGE.img | mrml usb autoburn [--image IMAGE.img] [--erase|-e]"
    );
    println!("       mrml usb test OVMF_CODE OVMF_VARS QEMU");
    println!("       mrml cert caa <recommend|verify> ...");
    println!("       mrml cert account-rollover-plan --request FILE [--output human|structured]");
    println!(
        "       mrml cert account-rollover-plan --preflight FILE --expected-request-generation N --expected-policy-generation N [--expected-digest HEX] [--output human|structured]"
    );
    println!("       mrml cert account-rollover-plan --compare BASELINE CANDIDATE");
    println!("       mrml cert account-rollover-plan --check-digest FILE --expected-digest HEX");
    println!(
        "       mrml cert status (--snapshot FILE | --endpoint 127.0.0.1:PORT --session-capability FILE --identity HEX) [--output human|structured]"
    );
    println!(
        "       mrml cert status check-active --snapshot FILE --expected-generation N [--output human|json]"
    );
    println!("       mrml cert backup check-digest --input FILE --expected-digest HEX");
    println!("       mrml cert backup inspect --input FILE");
    println!(
        "       mrml cert backup <create --output-file FILE|verify --input FILE> --policy-generation N --transfer-generation N --endpoint 127.0.0.1:PORT --session-capability FILE [--output human|structured]"
    );
    println!(
        "       mrml cert restore [--verify-only] --input FILE --policy-generation N --transfer-generation N --endpoint 127.0.0.1:PORT --session-capability FILE [--confirm-digest HEX] [--output human|structured]"
    );
    println!(
        "       mrml compiler mrml-rustc-experimental link-elf INPUT... --entry NAME -o OUTPUT [--release]"
    );
    println!(
        "       mrml compiler mrml-rustc-experimental <compile-elf|compile-pe> INPUT --function NAME -o OUTPUT [--extern-enum CRATE=PATH]... [--extern-record CRATE=PATH]... [--extern-const CRATE=PATH]... [--target-os linux|windows] [--release]"
    );
    println!(
        "       mrml compiler mrml-rustc-experimental <compile-elf-object|compile-coff-object> INPUT --function NAME -o OUTPUT [--extern-enum CRATE=PATH]... [--extern-record CRATE=PATH]... [--extern-const CRATE=PATH]... [--target-os linux|windows] [--release]"
    );
    println!(
        "       mrml compiler mrml-rustc-experimental <link-pe INPUT... --entry NAME|compile-pe INPUT --function NAME> -o OUTPUT [--release]"
    );
    println!("       mrml manifest migrate LEGACY_WORKSPACE NEW_ROOT");
    println!(
        "       mrml package create ID CLASS VERSION ARCH PURPOSE INPUT [OUTPUT] [--compress] [--private-key KEY]"
    );
    println!("       mrml package verify FILE [--require-signature] [--output structured]");
    println!(
        "       mrml release create VERSION BOOTLOADER.mrp KERNEL.mrp CONFIGURATION.mrp PRIVATE_KEY [OUTPUT.mrs]"
    );
    println!("       mrml release verify RELEASE.mrs PUBLIC_KEY");
    println!(
        "       mrml release system-create GENERATION.mrmlbin INTERFACES.mrmlbin PRIVATE_KEY OUTPUT.mrs"
    );
    println!(
        "       mrml release system-create GENERATION.mrmlbin INTERFACES.mrmlbin RUNTIME.mrmlbin PRIVATE_KEY OUTPUT.mrs"
    );
    println!("       mrml release runtime-inventory-create GENERATION.mrmlbin OUTPUT.mrmlbin");
    println!("       mrml release system-verify RELEASE.mrs PUBLIC_KEY");
    println!(
        "       mrml package adversarial-boot-fixture CASE BOOTLOADER_PACKAGE CONFIGURATION_PACKAGE KERNEL_SIGNED PACKAGE_PRIVATE RELEASE_PRIVATE KERNEL_OUTPUT RELEASE_OUTPUT"
    );
    println!(
        "       mrml package boot-media-create LOADER BOOTLOADER_PACKAGE KERNEL_PACKAGE CONFIGURATION_PACKAGE SYSTEM_RELEASE SERVICE_SIGNED OUTPUT SFDISK MFORMAT MMD MCOPY"
    );
    println!(
        "       mrml package qemu-boot IMAGE OVMF_CODE OVMF_VARS QEMU TRACE [--accelerator tcg|whpx|kvm] [--require-cet ibt|shadow-stack|both] [--timeout-seconds N] [--expect-hex HEX | --expect-rejection-hex HEX]"
    );
    println!("       mrml interface generate-rust SCHEMA OUTPUT");
    println!("       mrml interface generate-storage-sdk SCHEMA OUTPUT");
    println!("       mrml audit module-paths [--output structured]");
    println!("  --all                 select every target-compatible component");
    println!("  --keep-going          attempt all selected components; fail if any fail");
    println!("  --target <family>     native|windows|linux|uefi-x86_64|cuda-nvidia");
    println!("  --gpu-arch <name>     required metadata for CUDA target");
    println!("  --release             use release profile");
    println!("  --deny-warnings       treat warnings as errors in native builds");
    println!("  --feature-profile P   select a declared Rust feature profile");
    println!("  --compile-env N=V     set an allowlisted manifest compile input");
    println!("  --sanitizer address   instrument Linux native tests with AddressSanitizer");
    println!("  --asan-shard I/N      select a one-based partition of Linux AddressSanitizer --all tests");
    println!("  --asan-plan           print the selected Linux AddressSanitizer --all components without running them");
    println!("  --output structured   emit stable key=value records");
}

pub(super) fn output_mode(args: &[String]) -> OutputMode {
    args.windows(2)
        .find(|pair| pair[0] == "--output")
        .map(|pair| pair[1].as_str())
        .filter(|value| *value == "structured")
        .map(|_| OutputMode::Structured)
        .unwrap_or(OutputMode::Human)
}

pub(super) fn list(workspace: &Workspace, args: &[String]) -> Result<(), String> {
    let mode = output_mode(args);
    for component in &workspace.components {
        if mode == OutputMode::Structured {
            println!(
                "manifest-component|id={}|path={}|class={}|targets={}|dependencies={}|features={}|outputs={}|inputs={}|builder=native-rustc",
                component.id,
                component.path,
                component.class,
                component.targets.join(","),
                component.dependencies.join(","),
                component.features.join(","),
                component.outputs.join(","),
                component.input_policy.structured()
            );
        } else {
            println!(
                "{:<48} {:<18} {}",
                component.id, component.class, component.path
            );
        }
    }
    Ok(())
}

pub(super) fn emit(
    mode: OutputMode,
    operation: &str,
    component: &Component,
    target: &str,
    builder: &str,
    status: &str,
) {
    if mode == OutputMode::Structured {
        println!(
            "result|operation={operation}|component={}|target={target}|compiler=upstream-rustc|builder={builder}|status={status}",
            component.id
        );
    } else {
        println!("mrml {operation}: {} [{target}] {status}", component.id);
    }
}

pub(super) fn clean(value: &str) -> String {
    value.trim().replace(['|', '='], "_")
}
