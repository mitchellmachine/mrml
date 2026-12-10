# Native private workspace for verified model reads

On 2026-12-01 the same signed, packaged MRML application checked 65,664 bytes of private zero-fill image storage in a disposable guest under Windows WHP and Arch KVM. The 65,536-byte page and four 32-byte digests have the dimensions required by the exact Zipformer joiner reader. The guest checked initial zeros, wrote and read back a deterministic pattern over every page byte and each digest slot, then cleared the workspace before requesting ordinary application exit. The guest made no file or device request. [Application check](../../packages/apps/isolation-probe/src/scratch.rs) · [Entry and workspace reservation](../../packages/apps/isolation-probe/src/main.rs)

## Placement

Both launchers use the same layout calculation. The signed envelope still starts at guest physical `0x00a01000` and must end by the fixed image base `0x00a20000`. The mapped PE now determines the first available stack page. Small PEs retain the original stack and table addresses. The stack occupies eight pages and the table arena occupies 32. All ranges must fit within the existing 255-page reservation ending at `0x00b00000` (exclusive). The existing guest RAM commitment accounts for each mapped image page. ASLR changes virtual placement independently. [Layout and tests](../../packages/libraries/vmm-task-package/src/lib.rs) · [WHP application owner](../../packages/tools/vmm/whp-run/src/main.rs) · [KVM application owner](../../packages/tools/vmm/kvm-run/src/main.rs)

| Signed scratch application | Start in guest physical memory | Reservation |
| --- | --- | ---: |
| Application envelope | `0x00a01000` | 102,000 bytes, charged as 25 pages |
| Mapped application PE | `0x00a20000` | 21 pages |
| Writable zero-fill section within the PE | `0x00a23000` | 17 of the 21 image pages |
| Private stack | `0x00a35000` | 8 pages |
| Page tables | `0x00a3d000` | 32 pages |

The section has 65,664 virtual bytes and zero file bytes. Rounding its extent to 4,096-byte pages accounts for 69,632 bytes. The four disjoint reservations total 352,256 bytes before common guest resources. The scratch pages are already included in the PE row. These figures describe reserved pages rather than peak resident host memory.

## Independent verification

The opt-in mapping test verifies the package signature and identity, the application envelope and its independent development root. It reconstructs the ordinary application address space from that exact PE. It checks that the sole writable section has the expected logical and file lengths, the scratch and stack are disjoint user-writable, non-device mappings, and their x86-64 leaf encodings set NX. It also verifies the unmapped virtual stack guard. The executing guest checks its data and reports success through authenticated CPL3 exit. NX evidence comes from the signed mapping plan and leaf encoding. [Address-space construction](../../packages/system/kernel/src/arch/x86_64/service_space.rs)

Oracle 5 release builds used the existing non-strict `application_probe` kernel feature with the scratch application's separate public root. Both VMMs reported one eligible application, one microVM, zero native fallback, ordered kernel stages and authenticated exit. The application PE SHA-256 was `396171efff18d655e92e224fe2ee1c817e110d339ccfb0d0711b190802b58047`. The application and kernel package SHA-256 values were `b15e81186ff7690b4d39515a8594d3610b24870d82384736566023cf892957bc` and `cffed10b205c4dc5b02e40e04fce330cb6c111686f3e6ee60d870ccda45b4e21`. One-time signers change package digests on reproduction.

The release WHP launcher passed 14 default tests and the separately selected signed-mapping test. The release KVM launcher passed 19 default tests and the signed-mapping test. Its independent opt-in startup rollback test was skipped. Both backends also ran the scratch application with randomized virtual placement and reran the prior smaller signed Zipformer integer-slice application under its original package and kernel. For the fixed scratch launch, WHP reported 3,315 microseconds in guest execution and 108,893 microseconds total. KVM reported 1,503 and 86,121 microseconds respectively. These single runs cover kernel stages and the workspace check.

Build `org.mrml.app.isolation-probe` with `--target native --release --feature-profile reader_scratch`. Package its signed application with purpose `reader-scratch`. Use the ordinary signed application recipe and the operator-selected development public roots. Run the platform launcher with these arguments:

```text
kernel.mrp kernel-package.public kernel.public 1 application-probe application.mrp application.public 1 --application-package app-package.public 1 reader-scratch
```

Run the corresponding release tool test suite. Set `MRML_READER_SCRATCH_PROFILE` to the directory containing the signed application package, `app-package.public` and `application.public`. Run its binary test harness with `--ignored --exact task_package::tests::signed_reader_workspace_maps_private_rw_nx_apart_from_stack`. [Signing and package procedure](../gpu/graphics-api/SMOLLM2_NATIVE_HEAD.md)

## Remaining file handoff

On source base `aa87079cd438fb17b91501083d3b1d54576b6d34`, an active storage broker open can stage private reads and revoke them, including resident cache hits. The ordinary application launcher admits one executable payload and an interface signal. It has no active storage-owner handle, immutable COW snapshot, verified extent backend or authenticated file-read channel for that application. Reserving scratch supplies memory only. Native execution of the original 259,335-byte Zipformer joiner remains pending that handoff. Its first comparison requires all 500 Mixed 1 logits against the existing ONNX oracle, with expected top ID 314. [Storage owner and lifetime checks](APPLICATION_FILE_READ.md) · [Oracle and acceptance limits](../gpu/graphics-api/MODEL_EXTENTS_AND_JOINER.md)

Patent review: **NOT_TRIGGERED**. This change uses existing signed PE loading, bounded page placement and standard page permissions. [Review scope](../patents/REVIEW_LOG.md)
