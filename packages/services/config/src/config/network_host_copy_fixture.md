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
can withdraw it. The paired recovery API returns the original opaque handoff
on a clean preparation refusal. The fixture receiver returns it to Config for
withdrawal under the original lock. Once registration starts, uncertain
withdrawal keeps the backing and Config owner together in backend cleanup
custody. The hosted test does not exercise the broker or its lock.

Run the separate paired allocation test with:

```sh
mrml test --fixture hosted-slot-zero-pair-refusal
```

It uses two synthetic images and refuses the second private allocation after
checking the first copy's contents. The paired preparation scrubs that copy
and the test checks every byte before preparation returns the failure. It
also covers both allocations succeeding, the first allocation refusing, and
the second extent failing preflight before either allocation.
The test never acquires a broker lock or requests KVM access.
