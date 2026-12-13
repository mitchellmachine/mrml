# Hosted Network copy refusal test

Run from the repository root on Linux with MRML and the pinned Oracle 6
`rustc` on PATH. The explicit Config test harness generates and verifies an
artificial signed pair in memory. It needs no fixture files or fixture
environment variables and exercises host memory without opening KVM.

```sh
mrml build org.mrml.system.vmm-kvm --target linux --release
mrml build org.mrml.service.tor-metadata --target linux --release

libs=target/mrml-native/linux/release
out=target/hosted-network-refusal
mkdir -p "$out"

rustc --edition=2024 --crate-name mrml_kvm --crate-type rlib \
  --cfg 'feature="hosted-network-refusal-fixture"' -Cpanic=abort -Dwarnings \
  -L "dependency=$libs" --extern "mrml_crypto=$libs/libmrml_crypto__core.rlib" \
  --extern "mrml_kernel=$libs/libmrml_kernel.rlib" \
  --extern "mrml_config=$libs/libmrml_config.rlib" \
  --extern "mrml_runtime=$libs/libmrml_runtime.rlib" \
  packages/system/vmm/kvm/src/lib.rs -o "$out/libmrml_kvm.rlib"

rustc --edition=2024 --crate-name mrml_config_host_copy_tests --test \
  --cfg 'feature="hosted-network-refusal-fixture"' \
  -Cpanic=abort -Zpanic-abort-tests -Dwarnings -L "dependency=$libs" \
  --extern "mrml_kvm=$out/libmrml_kvm.rlib" \
  --extern "mrml_crypto=$libs/libmrml_crypto__core.rlib" \
  --extern "mrml_kernel=$libs/libmrml_kernel.rlib" \
  --extern "mrml_package_format=$libs/libmrml_package_format.rlib" \
  --extern "mrml_tor_metadata=$libs/libmrml_tor_metadata.rlib" \
  --extern "mrml_deployment=$libs/libmrml_deployment.rlib" \
  --extern "mrml_storage=$libs/libmrml_storage.rlib" \
  packages/services/config/src/lib.rs -o "$out/config-tests"

"$out/config-tests" --exact \
  tests::mixed_images::network_owning_fixture::network_host_copy_refusal_returns_original_config_charge
```
