# Hosted Network copy refusal test

Run this explicit host fixture from the repository root on Linux with MRML
and the pinned Oracle 6 toolchain.

```sh
mrml test --fixture hosted-network-refusal
```

MRML builds the declared dependencies normally. The explicit fixture command
compiles its private backend and Config harness in the fixture output directory,
then selects the single refusal case.
The test exercises the original Config guard using an artificial signed pair
generated in memory and a private host allocation.
It calls the same slot-zero extent check, private image copy, and page erasure
as the stopped KVM pair's pre-registration preparation. It checks that the
fixture guard remains live after the scrub and only its issuing Config owner
can withdraw it. The broker's paired recovery API consumes its recovered
owner and returns a `KvmError` on preparation failure. Exercising transfer of
that owner on refusal would require a different return contract.
