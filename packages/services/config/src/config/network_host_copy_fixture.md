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
