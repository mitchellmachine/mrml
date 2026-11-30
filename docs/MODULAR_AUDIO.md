# Modular audio integration evidence

This hosted slice integrates routing and USB Audio class libraries from signed
11257125923919f7031766c1e973b767cda9b1b7 onto signed GitHub main
9a94c3269ce14854fb03e31ed89d794c20344f59. Both packages remain unavailable for
ordinary launch. The router tracks directional port generations, independent
defaults and explicitly selected streams. A withdrawal before a playback reply
suppresses acknowledgement. Capture checks authority again before sample release.

On Windows gnullvm and Arch Linux GNU x86-64 the compiled MRML frontend used
Oracle 5 df75c16c97e310baa8accd9e056daa44cc2450c2. Commands below use the
corresponding host for TARGET (windows or linux).

    mrml test mrml-audio-routing --target TARGET --release
    mrml test mrml-audio-usb --target TARGET --release

On each host 12 routing tests and three USB tests passed. The generated routing
test binary was also run with the following arguments on each host using the
public signed executable fixtures in target/audio-preflight-01.

    --ignored signed_executables_and_staged_cleanup --nocapture

One additional test passed per host. It verifies signed role selection and
local reservation cleanup. PCM service tests use synthetic samples in memory.
Ordinary cross-guest endpoint import, a booted three-guest path, physical ports
and hardware transfers remain unverified in this integration. The supervisor
must resolve both bindings from current owner grants before admitting streams.
No hardware access or guest launcher changes are part of this checkpoint.

    mrml manifest lock --check
    mrml assurance generate
    mrml assurance check
    mrml audit

The generated inventory and assurance checks passed for 92 packages. The unsafe
inventory content is unchanged.

The integration also includes verified main cf797bfa72195bb514994a6bcde22d3ee732c776.
The supervisor preflight adapter resolves existing task-local capability spaces
and checks exact object and directional rights for the two selected principals.
Its focused test raised the ordinary routing count to 13 on each host. Missing
or withdrawn grants cannot authorize a period. Installed supervisor selection,
cross-guest grant import, both authenticated notification bindings and driver
dispatch still require integration. No production launch eligibility changed.
