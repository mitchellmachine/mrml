# KVM checked teardown prototype

Ownership trace at `0ba66659e4ec1519ac8a79c859fbd5e8b7ae5783`.
`PreparedKvmGuest` contains `KvmBackend`, which owns the primary vCPU,
an optional secondary vCPU, the VM, and the slot backing in that order.
`KvmVcpu::drop` unmaps the run area before its `OwnedFd` closes. The
VM descriptor then closes before the backend's private slot RAM drops.
The current destructors discard the native results. [Guest owner](src/native/launch.rs) · [Native resource owners](src/native.rs)

The private test module models the order for a stopped ordinary backend
with owned slot backing. It records each operation and carries unconfirmed
ranges and pending resources out of the first failed step. Descriptors leave
the actionable inventory before every close attempt. A reported error
retains its error number, and a missing outcome records uncertainty. Either
blocks completion and later operations. The returned resource inventory has
no release entry point. The fixture performs only in-memory operations.

- A successful `close` confirms release of that descriptor. The VM's
  lifetime follows the last reference. The owner must also account for
  vCPU workers, run mappings and any other references. On Linux, a close
  error can follow descriptor release, so a second close could act on
  a reused descriptor. [KVM API, restrictions](https://docs.kernel.org/virt/kvm/api.html#restrictions) · [Linux close(2)](https://man7.org/linux/man-pages/man2/close.2.html)
- A successful `munmap` establishes that the requested range is unmapped.
  Linux also permits success for an already unmapped range. Keep the exact
  range under the releasing owner's custody and exclude address reuse.
  A run-area unmap makes no statement about guest-memory slots or VM
  reference counts. [Linux mmap and munmap(2)](https://man7.org/linux/man-pages/man2/munmap.2.html) · [KVM API, vCPU mmap area](https://docs.kernel.org/virt/kvm/api.html#kvm-get-vcpu-mmap-size)
- `KvmBackend::revoke_guest_mapping` checks KVM slot removal and then
  drops the host region. Deleting a slot through `KVM_SET_USER_MEMORY_REGION`
  ends that registration. The host mapping's removal is a separate
  operation. [KVM API, memory slots](https://docs.kernel.org/virt/kvm/api.html#kvm-set-user-memory-region)

The native implementation still needs a consuming conversion of the actual
`KvmVcpu`, `OwnedFd`, and `HostRegion` owners that disarms their current
fallback destructors as ownership moves. Before that conversion, a native
owner must establish that workers have returned their vCPUs and account for
references outside the modeled resources. `KvmVm::reserved_tseg`,
`KvmVm::stopped_image`, and regions borrowed from a peer-page owner require
separate handling. An unconfirmed range and its remaining dependencies need
a retained owner through the error path. The prototype carries no
application identity or authority to publish a result.
