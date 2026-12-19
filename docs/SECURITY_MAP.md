# MRML codebase security impact map

Source revision 87580479e15ee913797e30c5c92e34a764b1af37 (committed 2026-12-19T07:21:27-03:30). Classification path baseline 4caedbb1c76d3433261cb0ea31e807fc260928b3.

This inventory measures tracked regular Rust blobs at the selected commit. Physical LOC includes blank lines and comments, with one line for a nonempty final segment without LF. Exact characters are Unicode scalar values from the tracked UTF-8 bytes. Inline tests count with their source. Standalone tests have their own area. Other languages, manifests, docs, submodule contents, untracked files, and build outputs are outside the LOC scope.

Impact tiers describe the worst credible consequence within an area's trust boundary. They are triage judgments about code roles. This report generation runs no security scan or code review.

See [usage, scope and refresh instructions](SECURITY_MAP_USAGE.md).

## GPT-6 Sol Standard usage scenarios

**One uncached read.** Pretend each selected Rust file enters the model once as uncached input. The source-token range is the ceiling of characters divided by five to the ceiling of characters divided by two. It is a heuristic. The purchase-credit range models eligible personal Codex overage for that source input only. A real task can include repeated reads, prompts, history, tool results, cache hits, reasoning, and output. The total is calculated from the aggregate character count. It can differ from the sum of rounded rows.

Personal Codex Standard rates verified 2026-12-07 are 50 credits per million uncached input tokens, 5 for cached input, and 250 for output. [OpenAI personal Codex rate card](https://learn.chatgpt.com/docs/pricing?codex-pricing-plans=individual#token-rates)

**Pro 500 weekly included usage.** OpenAI publishes no fixed token or credit denominator for this meter. Uncalibrated. Weekly percentage points are unavailable. Run this command locally after measuring an isolated comparable GPT-6 Sol Standard run within one weekly reset window:

~~~sh
./mrml-security-map report HEAD --calibrate-weekly
~~~

Enter one line with five space-separated values: total input tokens, cached input tokens, output tokens, weekly percent used before, and weekly percent used after. Use the same meter and exclude all other work. Keep the generated local projection private.

**Hypothetical example only.** An isolated run with 100,000 input tokens, of which 40,000 were cached, and 20,000 output tokens has a weighted workload of 8.2 credits. If the weekly meter moved from 18 to 20 percent used, another comparable workload half that size would project to one weekly percentage point. This example supplies no estimate for your account.

## Impact totals

| Impact | Rust files | Physical LOC | Characters | Bytes | One-read tokens | Purchased credits | Pro 500 weekly pp |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Critical | 240 | 225697 | 8247326 | 8247330 | 1649466–4123663 | 82.473–206.183 | Uncalibrated |
| High | 733 | 568006 | 21683453 | 21683608 | 4336691–10841727 | 216.835–542.086 | Uncalibrated |
| Medium | 222 | 111800 | 3992171 | 3992646 | 798435–1996086 | 39.922–99.804 | Uncalibrated |
| Low | 6 | 1299 | 41763 | 41830 | 8353–20882 | 0.418–1.044 | Uncalibrated |
| Very Low | 273 | 88475 | 3579313 | 3579898 | 715863–1789657 | 35.793–89.483 | Uncalibrated |
| Unmapped | 0 | 0 | 0 | 0 | 0–0 | 0.000–0.000 | Uncalibrated |
| **Total** | 1474 | 995277 | 37544026 | 37545312 | 7508806–18772013 | 375.440–938.601 | Uncalibrated |

## Trust boundaries

| Impact | Area | Rust files | Physical LOC | One-read tokens | Purchased credits | Pro 500 weekly pp | Impact rationale |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Critical | Boot trust and recovery | 32 | 33854 | 255452–638630 | 12.773–31.931 | Uncalibrated | Early privileged boot, owner trust, recovery and authenticated artifact admission |
| Critical | Hypervisor and platform execution | 38 | 39961 | 304860–762149 | 15.243–38.107 | Uncalibrated | Host and guest isolation, virtual device admission and protected execution |
| Critical | Kernel privilege and isolation | 74 | 96174 | 682044–1705109 | 34.102–85.255 | Uncalibrated | Privileged memory, devices, capability issuance, IPC and execution isolation |
| Critical | Signing and release authority | 96 | 55708 | 407111–1017776 | 20.356–50.889 | Uncalibrated | Owner signing keys, protected repository decisions, deployment and trusted boot images |
| High | Compiler and build integrity | 41 | 178147 | 1486631–3716577 | 74.332–185.829 | Uncalibrated | Generated code and build inputs shared by trusted software |
| High | Cryptographic and identity primitives | 83 | 41439 | 294963–737406 | 14.748–36.870 | Uncalibrated | Authentication, confidential data, signature and identity verification across trust boundaries |
| High | Network and repository inputs | 201 | 131034 | 993791–2484477 | 49.690–124.224 | Uncalibrated | Externally reachable parsing, encrypted DNS, repository objects, and session or routing policy |
| High | Runtime and host adapters | 157 | 66263 | 471554–1178885 | 23.578–58.944 | Uncalibrated | File and process capabilities, OS calls, runtime memory and service message boundaries |
| High | Session and user input | 66 | 40174 | 305912–764780 | 15.296–38.239 | Uncalibrated | Trusted interaction, clipboard or keyboard boundaries, and local configuration authority |
| High | Storage and devices | 185 | 110949 | 783841–1959602 | 39.192–97.980 | Uncalibrated | Raw devices, persistent user data and shared storage ownership |
| Medium | Display and audio services | 69 | 16094 | 112399–280997 | 5.620–14.050 | Uncalibrated | Display, rendering, accessibility and audio data crossing service interfaces |
| Medium | Local model and accelerator execution | 64 | 25991 | 181640–454099 | 9.082–22.705 | Uncalibrated | Model inputs, local inference and native GPU computation within application authority |
| Medium | Package and data parsing | 89 | 69715 | 504396–1260990 | 25.220–63.050 | Uncalibrated | Structured untrusted data parsed within the caller's authority |
| Low | Local command and utility logic | 6 | 1299 | 8353–20882 | 0.418–1.044 | Uncalibrated | Local application control, presentation, and generic math or encoding helpers |
| Very Low | Repository inventory tooling | 3 | 977 | 7091–17728 | 0.355–0.886 | Uncalibrated | Read-only source inventory and arithmetic; report accuracy is the primary concern |
| Very Low | Test fixtures | 270 | 87498 | 708772–1771929 | 35.439–88.596 | Uncalibrated | Standalone development testing, probes, benchmarks and samples outside live authority |

## Completed scan and review evidence

Last recorded scan completion (scopes below) · 2026-12-07

Last verified review · Never verified. Coverage · Unknown.

| Kind | Completion date | Revision | Exact Git scope | Coverage at report revision |
| --- | --- | --- | --- | --- |
| scan | 2026-12-07 | 637a7276c0a080ee1888443e13fa037ff7c8c4c1 | <code>.</code> | Unknown (recorded revision unavailable) |

Paths outside recorded scopes have unknown coverage.

## Unmapped Rust paths

None.

## Rust paths added since the classification baseline

- <code>deploy/compose/tests/gitd_preview_metadata.rs</code>
- <code>deploy/compose/tests/http01_dual_loopback_route.rs</code>
- <code>packages/compiler/core/src/codegen/qualified_call_check.rs</code>
- <code>packages/compiler/core/src/linker/archive.rs</code>
- <code>packages/compiler/core/src/pipeline/supplied_source_check.rs</code>
- <code>packages/compiler/core/src/pipeline/supplied_sources_tests.rs</code>
- <code>packages/compiler/core/src/semantics/annotated_local_initializer.rs</code>
- <code>packages/compiler/core/src/semantics/byte_record_layout.rs</code>
- <code>packages/compiler/core/src/semantics/hosted_array_descriptor_tests.rs</code>
- <code>packages/compiler/core/src/semantics/immutable_scalar_reassignment.rs</code>
- <code>packages/compiler/core/src/semantics/local_call_arity.rs</code>
- <code>packages/doors/common/src/console_bytes.rs</code>
- <code>packages/doors/common/src/launch_layout.rs</code>
- <code>packages/doors/common/src/lib.rs</code>
- <code>packages/doors/core/fixtures/console.rs</code>
- <code>packages/doors/core/fixtures/hosted_capture_retirement.rs</code>
- <code>packages/doors/core/fixtures/hosted_console_input.rs</code>
- <code>packages/doors/core/fixtures/hosted_console_streams.rs</code>
- <code>packages/doors/core/fixtures/hosted_current_directory.rs</code>
- <code>packages/doors/core/fixtures/hosted_exit_readiness.rs</code>
- <code>packages/doors/core/fixtures/hosted_output_close.rs</code>
- <code>packages/doors/core/fixtures/hosted_process_startup.rs</code>
- <code>packages/doors/core/fixtures/hosted_startup_environment.rs</code>
- <code>packages/doors/core/fixtures/hosted_startup_prefix.rs</code>
- <code>packages/doors/core/fixtures/hosted_startup_queries.rs</code>
- <code>packages/doors/core/fixtures/hosted_startup_sessions.rs</code>
- <code>packages/doors/core/fixtures/hosted_startup_streams.rs</code>
- <code>packages/doors/core/fixtures/hosted_startup_surface.rs</code>
- <code>packages/doors/core/fixtures/hosted_stdin_close.rs</code>
- <code>packages/doors/core/fixtures/hosted_stdout_prefix.rs</code>
- <code>packages/doors/core/fixtures/hosted_terminal_summary.rs</code>
- <code>packages/doors/core/fixtures/nt_sync_event_owner.rs</code>
- <code>packages/doors/core/fixtures/nt_sync_mutex.rs</code>
- <code>packages/doors/core/fixtures/nt_sync_wait_lifetime.rs</code>
- <code>packages/doors/core/fixtures/nt_sync_wait_set.rs</code>
- <code>packages/doors/core/fixtures/nt_sync_wait_terminal.rs</code>
- <code>packages/doors/core/fixtures/replay_x64_calls.rs</code>
- <code>packages/doors/core/src/command_line.rs</code>
- <code>packages/doors/core/src/current_directory.rs</code>
- <code>packages/doors/core/src/hosted.rs</code>
- <code>packages/doors/core/src/hosted_startup.rs</code>
- <code>packages/doors/core/src/lib.rs</code>
- <code>packages/doors/core/src/nt_sync.rs</code>
- <code>packages/doors/core/src/startup_session.rs</code>
- <code>packages/doors/core/src/tests.rs</code>
- <code>packages/doors/core/src/x64/mod.rs</code>
- <code>packages/doors/core/src/x64/tests.rs</code>
- <code>packages/doors/linux/fixtures/auxiliary_vector.rs</code>
- <code>packages/doors/linux/fixtures/current_position_slot_reuse_hosted.rs</code>
- <code>packages/doors/linux/fixtures/descriptor_exit_loan_hosted.rs</code>
- <code>packages/doors/linux/fixtures/descriptor_number.rs</code>
- <code>packages/doors/linux/fixtures/descriptor_slot_lifetime_hosted.rs</code>
- <code>packages/doors/linux/fixtures/directory_listing_hosted.rs</code>
- <code>packages/doors/linux/fixtures/dirent64_layout.rs</code>
- <code>packages/doors/linux/fixtures/dirent64_listing_hosted.rs</code>
- <code>packages/doors/linux/fixtures/dirent64_page_hosted.rs</code>
- <code>packages/doors/linux/fixtures/dirent64_writer_hosted.rs</code>
- <code>packages/doors/linux/fixtures/hosted_console_client.rs</code>
- <code>packages/doors/linux/fixtures/hosted_console_interleaved.rs</code>
- <code>packages/doors/linux/fixtures/hosted_console_workflow.rs</code>
- <code>packages/doors/linux/fixtures/hosted_console_workload.rs</code>
- <code>packages/doors/linux/fixtures/hosted_io_example.rs</code>
- <code>packages/doors/linux/fixtures/hosted_line_buffer.rs</code>
- <code>packages/doors/linux/fixtures/hosted_output_view.rs</code>
- <code>packages/doors/linux/fixtures/input_alias_lifetime_hosted.rs</code>
- <code>packages/doors/linux/fixtures/input_position_bytes_hosted.rs</code>
- <code>packages/doors/linux/fixtures/input_position_hosted.rs</code>
- <code>packages/doors/linux/fixtures/open_description_alias_hosted.rs</code>
- <code>packages/doors/linux/fixtures/read_positional_hosted.rs</code>
- <code>packages/doors/linux/fixtures/read_sequential_hosted.rs</code>
- <code>packages/doors/linux/fixtures/regular_file_length_hosted.rs</code>
- <code>packages/doors/linux/fixtures/seek_hosted.rs</code>
- <code>packages/doors/linux/fixtures/startup_arguments.rs</code>
- <code>packages/doors/linux/fixtures/startup_layout.rs</code>
- <code>packages/doors/linux/fixtures/startup_view.rs</code>
- <code>packages/doors/linux/fixtures/termination.rs</code>
- <code>packages/doors/linux/fixtures/timespec.rs</code>
- <code>packages/doors/linux/fixtures/timespec_bytes.rs</code>
- <code>packages/doors/linux/fixtures/timeval.rs</code>
- <code>packages/doors/linux/fixtures/write_byte_count.rs</code>
- <code>packages/doors/linux/fixtures/write_progress_hosted.rs</code>
- <code>packages/doors/linux/src/auxiliary.rs</code>
- <code>packages/doors/linux/src/console.rs</code>
- <code>packages/doors/linux/src/descriptor.rs</code>
- <code>packages/doors/linux/src/directory.rs</code>
- <code>packages/doors/linux/src/dirent.rs</code>
- <code>packages/doors/linux/src/input.rs</code>
- <code>packages/doors/linux/src/lib.rs</code>
- <code>packages/doors/linux/src/startup.rs</code>
- <code>packages/doors/linux/src/time.rs</code>
- <code>packages/doors/pe/fixtures/hosted_inspection.rs</code>
- <code>packages/doors/pe/fixtures/inspect_console.rs</code>
- <code>packages/doors/pe/fixtures/inspect_std_tls.rs</code>
- <code>packages/doors/pe/fixtures/std_console.rs</code>
- <code>packages/doors/pe/src/hosted_startup.rs</code>
- <code>packages/doors/pe/src/launch.rs</code>
- <code>packages/doors/pe/src/layout.rs</code>
- <code>packages/doors/pe/src/lib.rs</code>
- <code>packages/doors/pe/src/page_references.rs</code>
- <code>packages/doors/pe/src/tests.rs</code>
- <code>packages/doors/pe/src/tests/console_text.rs</code>
- <code>packages/doors/pe/src/tests/hosted_startup.rs</code>
- <code>packages/doors/pe/src/tests/import_profile.rs</code>
- <code>packages/doors/result/fixtures/hosted_endpoint_relay.rs</code>
- <code>packages/doors/result/fixtures/replay_result.rs</code>
- <code>packages/doors/result/src/launch_plan.rs</code>
- <code>packages/doors/result/src/lib.rs</code>
- <code>packages/doors/result/src/tests.rs</code>
- <code>packages/gpu/tensor/cuda_ptx/gpt_oss_int8.rs</code>
- <code>packages/gpu/tensor/cuda_ptx/gpt_oss_int8_dense.rs</code>
- <code>packages/gpu/tensor/src/cuda/gpt_oss.rs</code>
- <code>packages/gpu/tensor/src/gpt_oss.rs</code>
- <code>packages/gpu/tensor/src/gpt_oss/session.rs</code>
- <code>packages/gpu/tensor/src/gpt_oss_harmony.rs</code>
- <code>packages/gpu/tensor/src/mxfp4.rs</code>
- <code>packages/interfaces/org.mrml.interface.storage.block-provider/1.sdk.rs</code>
- <code>packages/libraries/agent/src/coordination.rs</code>
- <code>packages/libraries/agent/src/edit_batch.rs</code>
- <code>packages/libraries/agent/src/response_metadata.rs</code>
- <code>packages/libraries/agent/src/worker_policy.rs</code>
- <code>packages/libraries/crypto/src/hqc256_round4/inner.rs</code>
- <code>packages/libraries/crypto/src/hqc256_round4/mod.rs</code>
- <code>packages/libraries/crypto/src/hqc256_round4/outer.rs</code>
- <code>packages/libraries/crypto/src/hqc256_round4/ring.rs</code>
- <code>packages/libraries/crypto/src/ml_dsa87.rs</code>
- <code>packages/libraries/crypto/src/ml_dsa_core.rs</code>
- <code>packages/libraries/crypto/src/p521.rs</code>
- <code>packages/libraries/gigafs-namespace-order/src/efi_picker_fixture.rs</code>
- <code>packages/libraries/gigafs-namespace-order/src/lib.rs</code>
- <code>packages/libraries/gigafs-namespace-order/src/native_picker_fixture.rs</code>
- <code>packages/libraries/gigafs-namespace-order/src/picker_read_fixture.rs</code>
- <code>packages/libraries/git-core/src/deflate.rs</code>
- <code>packages/libraries/git-core/src/deflate/incremental.rs</code>
- <code>packages/libraries/git-core/src/inflate.rs</code>
- <code>packages/libraries/git-core/src/lib.rs</code>
- <code>packages/libraries/git-core/src/object.rs</code>
- <code>packages/libraries/git-core/src/object_id_set.rs</code>
- <code>packages/libraries/git-core/src/pack.rs</code>
- <code>packages/libraries/git-core/src/pack_delta.rs</code>
- <code>packages/libraries/git-core/src/pack_index.rs</code>
- <code>packages/libraries/git-core/src/pkt_line.rs</code>
- <code>packages/libraries/git-core/src/sha1.rs</code>
- <code>packages/libraries/gitd-edge/src/gitd_auth.rs</code>
- <code>packages/libraries/gitd-edge/src/gitd_edge.rs</code>
- <code>packages/libraries/gitd-edge/src/gitd_resource.rs</code>
- <code>packages/libraries/gitd-edge/src/lib.rs</code>
- <code>packages/libraries/gitd-edge/src/offline_pack_plan.rs</code>
- <code>packages/libraries/gitd-edge/src/offline_pack_space.rs</code>
- <code>packages/libraries/http/src/address_row_mapping.rs</code>
- <code>packages/libraries/http/src/address_selection.rs</code>
- <code>packages/libraries/http/src/direct_doq_tests.rs</code>
- <code>packages/libraries/http/src/direct_network_snapshot.rs</code>
- <code>packages/libraries/http/src/direct_socket.rs</code>
- <code>packages/libraries/http/src/dns.rs</code>
- <code>packages/libraries/http/src/dns_discovery.rs</code>
- <code>packages/libraries/http/src/dns_operator_report_example.rs</code>
- <code>packages/libraries/http/src/dns_tests.rs</code>
- <code>packages/libraries/http/src/doq.rs</code>
- <code>packages/libraries/http/src/happy_eyeballs.rs</code>
- <code>packages/libraries/http/src/ipv6_tests.rs</code>
- <code>packages/libraries/http/src/operator_outcome_example.rs</code>
- <code>packages/libraries/http/src/service_binding.rs</code>
- <code>packages/libraries/http/src/tor_h2.rs</code>
- <code>packages/libraries/linux/src/ipv6.rs</code>
- <code>packages/libraries/linux/src/route_change.rs</code>
- <code>packages/libraries/network-lease/src/circuit.rs</code>
- <code>packages/libraries/package-format/src/gigafs_boot_source_fixture.rs</code>
- <code>packages/libraries/runtime/src/net_address.rs</code>
- <code>packages/libraries/runtime/src/zeroize.rs</code>
- <code>packages/libraries/ssh/src/p521_git.rs</code>
- <code>packages/libraries/storage-ahci/src/hosted_inert_startup.rs</code>
- <code>packages/libraries/tls/src/guest_metadata.rs</code>
- <code>packages/libraries/tls/src/guest_metadata_fixture.rs</code>
- <code>packages/libraries/tor/examples/cell_feed_pull.rs</code>
- <code>packages/libraries/tor/examples/consumer_loop.rs</code>
- <code>packages/libraries/tor/examples/deferred_delivery.rs</code>
- <code>packages/libraries/tor/examples/echo_exchange.rs</code>
- <code>packages/libraries/tor/examples/freestanding_consumer.rs</code>
- <code>packages/libraries/tor/examples/in_memory_client.rs</code>
- <code>packages/libraries/tor/examples/initial_versions_handoff.rs</code>
- <code>packages/libraries/tor/examples/local_queue.rs</code>
- <code>packages/libraries/tor/src/admission.rs</code>
- <code>packages/libraries/tor/src/consumer.rs</code>
- <code>packages/libraries/tor/src/fixed_reply.rs</code>
- <code>packages/libraries/tor/src/lib.rs</code>
- <code>packages/libraries/tor/src/sendme.rs</code>
- <code>packages/libraries/tor/src/stream.rs</code>
- <code>packages/libraries/tor/src/stream_close_tests.rs</code>
- <code>packages/libraries/tor/src/stream_lifecycle.rs</code>
- <code>packages/libraries/tor/src/wire.rs</code>
- <code>packages/libraries/tor/src/wire/auth_challenge.rs</code>
- <code>packages/libraries/tor/src/wire/cell.rs</code>
- <code>packages/libraries/tor/src/wire/cell_feed.rs</code>
- <code>packages/libraries/tor/src/wire/certs.rs</code>
- <code>packages/libraries/tor/src/wire/link_replay.rs</code>
- <code>packages/libraries/tor/src/wire/netinfo.rs</code>
- <code>packages/libraries/tor/src/wire/padding_negotiate.rs</code>
- <code>packages/libraries/tor/src/wire/padding_negotiate_frame.rs</code>
- <code>packages/libraries/tor/src/wire/versions.rs</code>
- <code>packages/libraries/uefi/src/boot_table_records.rs</code>
- <code>packages/libraries/uefi/src/final_firmware_map.rs</code>
- <code>packages/libraries/uefi/src/post_exit_owner_model.rs</code>
- <code>packages/libraries/vmm-task-package/src/lib.rs</code>
- <code>packages/libraries/windows/src/ipv6.rs</code>
- <code>packages/libraries/windows/src/route_change.rs</code>
- <code>packages/libraries/zstd-core/src/bits.rs</code>
- <code>packages/libraries/zstd-core/src/fse.rs</code>
- <code>packages/libraries/zstd-core/src/fse_table.rs</code>
- <code>packages/libraries/zstd-core/src/huffman.rs</code>
- <code>packages/libraries/zstd-core/src/lib.rs</code>
- <code>packages/libraries/zstd-core/src/restricted_preflight.rs</code>
- <code>packages/libraries/zstd-core/src/restricted_workspace.rs</code>
- <code>packages/libraries/zstd-core/src/reverse_bits.rs</code>
- <code>packages/libraries/zstd-core/src/sequence_command.rs</code>
- <code>packages/libraries/zstd-core/src/sequences.rs</code>
- <code>packages/services/acme-worker/src/http01_provisioning_tests.rs</code>
- <code>packages/services/certificate/src/certd_hosted_p384.rs</code>
- <code>packages/services/certificate/src/certd_hosted_signers.rs</code>
- <code>packages/services/certificate/src/certd_rsa_hosted_tests.rs</code>
- <code>packages/services/certificate/src/p384_provider.rs</code>
- <code>packages/services/certificate/src/p384_provider/hosted.rs</code>
- <code>packages/services/certificate/src/renewal_executor/tests/renewal_lifetime_fixture.rs</code>
- <code>packages/services/certificate/src/rsa_provider.rs</code>
- <code>packages/services/certificate/src/rsa_provider/hosted.rs</code>
- <code>packages/services/certificate/src/rsa_signer.rs</code>
- <code>packages/services/certificate/src/rsa_signer/test_key.rs</code>
- <code>packages/services/certificate/src/rsa_signer/tests.rs</code>
- <code>packages/services/compositor/src/hosted_readout.rs</code>
- <code>packages/services/compositor/src/scanout_readback.rs</code>
- <code>packages/services/config/src/config/network_host_copy_fixture.rs</code>
- <code>packages/services/deployment/src/application_file.rs</code>
- <code>packages/services/gitd/src/identity/rsa_fixture.rs</code>
- <code>packages/services/gitd/src/mirror_commit_policy.rs</code>
- <code>packages/services/gitd/src/mirror_config_statement.rs</code>
- <code>packages/services/gitd/src/mirror_head_inventory.rs</code>
- <code>packages/services/gitd/src/mirror_ingest.rs</code>
- <code>packages/services/gitd/src/mirror_intake_arguments.rs</code>
- <code>packages/services/gitd/src/mirror_intake_assessment.rs</code>
- <code>packages/services/gitd/src/mirror_intake_limits.rs</code>
- <code>packages/services/gitd/src/mirror_intake_preview.rs</code>
- <code>packages/services/gitd/src/mirror_inventory.rs</code>
- <code>packages/services/gitd/src/mirror_inventory_tests.rs</code>
- <code>packages/services/gitd/src/mirror_observation.rs</code>
- <code>packages/services/gitd/src/mirror_read.rs</code>
- <code>packages/services/gitd/src/mirror_recovery_tests.rs</code>
- <code>packages/services/gitd/src/mirror_ref_inventory.rs</code>
- <code>packages/services/gitd/src/mirror_smart_tests.rs</code>
- <code>packages/services/gitd/src/mirror_static_pack.rs</code>
- <code>packages/services/gitd/src/snapshot_signature.rs</code>
- <code>packages/services/gitd/tests/mirror_capture_binding_fixture.rs</code>
- <code>packages/services/gitd/tests/mirror_file_frontier_fixture.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_arguments.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_inventory_example.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_multipack_example.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_pack_plan_example.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_preflight.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_preflight_cli.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_preflight_model.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_preview.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_reservation_example.rs</code>
- <code>packages/services/gitd/tests/mirror_intake_resources.rs</code>
- <code>packages/services/gitd/tests/mirror_multipack_candidate.rs</code>
- <code>packages/services/gitd/tests/mirror_pending_reopen_fixture.rs</code>
- <code>packages/services/gitd/tests/mirror_readout_summary.rs</code>
- <code>packages/services/gitd/tests/mirror_readout_summary_example.rs</code>
- <code>packages/services/gitd/tests/mirror_ref_count_inputs.rs</code>
- <code>packages/services/gitd/tests/mirror_snapshot_signer_fixture.rs</code>
- <code>packages/services/graphics/src/firmware_image_stream.rs</code>
- <code>packages/services/storage/examples/description_read_lease_fixture.rs</code>
- <code>packages/services/storage/examples/gigafs_child_inventory.rs</code>
- <code>packages/services/storage/examples/gigafs_extent_report.rs</code>
- <code>packages/services/storage/examples/gigafs_in_memory.rs</code>
- <code>packages/services/storage/examples/gigafs_inspect.rs</code>
- <code>packages/services/storage/examples/gigafs_linux_cow_probe.rs</code>
- <code>packages/services/storage/examples/gigafs_offline_fixture.rs</code>
- <code>packages/services/storage/examples/gigafs_pe_cow_result.rs</code>
- <code>packages/services/storage/examples/gigafs_profile_inventory.rs</code>
- <code>packages/services/storage/examples/gigafs_range_check.rs</code>
- <code>packages/services/storage/examples/gigafs_zstd_capacity.rs</code>
- <code>packages/services/storage/src/block_service/hosted_immutable_generation.rs</code>
- <code>packages/services/storage/src/block_service/owned_memory_cow.rs</code>
- <code>packages/services/storage/src/block_service/owned_memory_cow_blocks.rs</code>
- <code>packages/services/storage/src/decode_record.rs</code>
- <code>packages/services/storage/src/directory/gigafs_lifecycle_tests.rs</code>
- <code>packages/services/storage/src/directory/gigafs_model.rs</code>
- <code>packages/services/storage/src/directory/gigafs_nested.rs</code>
- <code>packages/services/storage/src/directory/gigafs_profile.rs</code>
- <code>packages/services/storage/src/gigafs_development_binding_fixture.rs</code>
- <code>packages/services/storage/src/gigafs_image_reader.rs</code>
- <code>packages/services/storage/src/offline_image.rs</code>
- <code>packages/services/storage/src/provider_owned_generation.rs</code>
- <code>packages/services/storage/src/session_volume_open.rs</code>
- <code>packages/services/tor-metadata/src/installed.rs</code>
- <code>packages/system/kernel/src/arch/x86_64/rfds.rs</code>
- <code>packages/system/kernel/src/boot_table_abi_v5.rs</code>
- <code>packages/system/kernel/src/microvm_projection/tests/retirement_reference.rs</code>
- <code>packages/system/kernel/src/pe/file_inspection.rs</code>
- <code>packages/system/vmm/kvm/src/native/stopped_service_pair/completed_binding/network_refusal.rs</code>
- <code>packages/system/vmm/kvm/src/native/tests/checked_teardown.rs</code>
- <code>packages/system/vmm/whp/fixtures/hosted_outer_owner_state.rs</code>
- <code>packages/system/vmm/whp/src/native/tests/checked_teardown.rs</code>
- <code>packages/system/vmm/whp/src/native/tests/gpa_range_ledger.rs</code>
- <code>packages/tests/acme-http01-restart-fixture.rs</code>
- <code>packages/tests/acme-http01-unix-fixture.rs</code>
- <code>packages/tests/cert-account-plan-consumer.rs</code>
- <code>packages/tests/cert-offline-renewal-fixture.rs</code>
- <code>packages/tests/gitd-offline-intake/src/lib.rs</code>
- <code>packages/tests/gitd-offline-intake/src/ref_counts_cli.rs</code>
- <code>packages/tests/gitd-offline-intake/src/reopen.rs</code>
- <code>packages/tests/http-localhost-fixture.rs</code>
- <code>packages/tests/kernel-bench/src/linux_ipc/inline_analysis.rs</code>
- <code>packages/tests/tls-rsa-cutover/src/lib.rs</code>
- <code>packages/tests/tor-git-readback/src/lib.rs</code>
- <code>packages/tests/tor-metadata-joined/src/joined.rs</code>
- <code>packages/tests/tor-metadata-joined/src/lib.rs</code>
- <code>packages/tests/tor-protocol/src/cancelled_caller.rs</code>
- <code>packages/tests/tor-protocol/src/sequential_caller.rs</code>
- <code>packages/tests/tor-protocol/src/tests/hosted_stream_fixture.rs</code>
- <code>packages/tools/chatgpt-plan/src/account.rs</code>
- <code>packages/tools/chatgpt-plan/src/account_tests.rs</code>
- <code>packages/tools/chatgpt-plan/src/account_vault.rs</code>
- <code>packages/tools/chatgpt-plan/src/browser.rs</code>
- <code>packages/tools/chatgpt-plan/src/chat.rs</code>
- <code>packages/tools/chatgpt-plan/src/chat_routes.rs</code>
- <code>packages/tools/chatgpt-plan/src/chat_screen.rs</code>
- <code>packages/tools/chatgpt-plan/src/chat_tree.rs</code>
- <code>packages/tools/chatgpt-plan/src/chat_tui.rs</code>
- <code>packages/tools/chatgpt-plan/src/edit_batch_fixture.rs</code>
- <code>packages/tools/chatgpt-plan/src/identity_test.rs</code>
- <code>packages/tools/chatgpt-plan/src/main.rs</code>
- <code>packages/tools/chatgpt-plan/src/oauth.rs</code>
- <code>packages/tools/chatgpt-plan/src/plan_http.rs</code>
- <code>packages/tools/chatgpt-plan/src/plan_usage.rs</code>
- <code>packages/tools/chatgpt-plan/src/plan_winhttp.rs</code>
- <code>packages/tools/chatgpt-plan/src/review.rs</code>
- <code>packages/tools/git/src/initial_fetch_metadata.rs</code>
- <code>packages/tools/git/src/initial_fetch_retained_tests.rs</code>
- <code>packages/tools/git/src/initial_fetch_transfer_tests.rs</code>
- <code>packages/tools/git/src/scratch_extents.rs</code>
- <code>packages/tools/git/src/windows_primary_producer_tests.rs</code>
- <code>packages/tools/git/src/windows_primary_producer_tests/directory_batch.rs</code>
- <code>packages/tools/git/src/windows_primary_producer_tests/observation.rs</code>
- <code>packages/tools/git/tests/ref-inventory-record.rs</code>
- <code>packages/tools/git/tests/socket-free-admitted-fetch-setup.rs</code>
- <code>packages/tools/git/tests/socket-free-admitted-fetch.rs</code>
- <code>packages/tools/keygen/src/main.rs</code>
- <code>packages/tools/keygen/src/prompt.rs</code>
- <code>packages/tools/mrml/src/agent_central.rs</code>
- <code>packages/tools/mrml/src/agent_cli.rs</code>
- <code>packages/tools/mrml/src/agent_policy.rs</code>
- <code>packages/tools/mrml/src/agent_retirement.rs</code>
- <code>packages/tools/mrml/src/agent_runner.rs</code>
- <code>packages/tools/mrml/src/agent_workspace.rs</code>
- <code>packages/tools/mrml/src/application_isolation_report.rs</code>
- <code>packages/tools/mrml/src/cli_args.rs</code>
- <code>packages/tools/mrml/src/cli_output.rs</code>
- <code>packages/tools/mrml/src/coding_worker.rs</code>
- <code>packages/tools/mrml/src/hosted_fixture.rs</code>
- <code>packages/tools/mrml/src/interface_cli.rs</code>
- <code>packages/tools/mrml/src/launcher_observation.rs</code>
- <code>packages/tools/mrml/src/manifest_cli.rs</code>
- <code>packages/tools/mrml/src/manifest_input.rs</code>
- <code>packages/tools/mrml/src/manifest_records.rs</code>
- <code>packages/tools/mrml/src/module_inputs.rs</code>
- <code>packages/tools/mrml/src/plan_edit_batches.rs</code>
- <code>packages/tools/mrml/src/repository_text.rs</code>
- <code>packages/tools/mrml/src/storage_block_provider_sdk_v1_template.rs</code>
- <code>packages/tools/mrml/src/tests.rs</code>
- <code>packages/tools/mrml/src/workspace_assembly.rs</code>
- <code>packages/tools/mrml/src/workspace_lock.rs</code>
- <code>packages/tools/mrml/src/workspace_lock_file.rs</code>
- <code>packages/tools/mrml/src/workspace_manifest.rs</code>
- <code>packages/tools/mrml/src/workspace_profiles.rs</code>
- <code>packages/tools/mrml/src/workspace_validation.rs</code>
- <code>packages/tools/vmm/desktop/src/keyboard_workflow.rs</code>
- <code>packages/tools/vmm/desktop/src/keyboard_workflow/two_instances.rs</code>
- <code>packages/tools/vmm/desktop/src/keyboard_workflow/two_instances/codec.rs</code>
- <code>packages/tools/vmm/desktop/src/keyboard_workflow/two_instances/codec/adapter.rs</code>
- <code>packages/tools/vmm/desktop/src/keyboard_workflow/two_instances/codec/ordering.rs</code>
- <code>packages/tools/vmm/desktop/src/keyboard_workflow/two_instances/codec/producer.rs</code>
- <code>packages/tools/vmm/desktop/src/presentation.rs</code>
- <code>tools/ci/hosted-result-receiver.rs</code>
- <code>tools/ci/hosted-storage-result-endpoint.rs</code>
- <code>tools/ci/whp-cancellation-borrow-must-fail.rs</code>
- <code>tools/ci/whp-cancellation-owned-return-hosted.rs</code>
- <code>tools/ci/whp-cancellation-owned-typecheck.rs</code>
- <code>tools/ci/whp-owned-guest-typestate-hosted.rs</code>
- <code>tools/ci/whp-worker-return-hosted.rs</code>
- <code>tools/review/migration-ref-check.rs</code>
- <code>tools/security-map/main.rs</code>
- <code>tools/security-map/tests.rs</code>
- <code>tools/security-map/usage.rs</code>

## Source folders requiring a priority-map update

None.
