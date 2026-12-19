# Experimental hosted sibling-call check

The `mrml-rustc` Driver has a check-only mode for the reduced package-format
sibling-call profile. Supply all three input paths and both root edges explicitly.

```text
mrml-rustc --check-source-set --edge 0:component_resolution=1 --edge 0:system_generation=2 --target-os windows --features -- root.rs caller.rs provider.rs
```

Input ordinals start at zero. Unit zero is the root. In this profile its entire
source consists of the following private declarations and ASCII whitespace.

```rust
mod component_resolution;
mod system_generation;
```

The two edges assign the other supplied files to the two declared names. The
caller must contain the supported one-parameter `package_identifier` function
whose whole body calls `crate::system_generation::package_identifier` with that
parameter. The selected sibling must be explicitly `pub(crate)` and have
signature `(&str) -> bool`. The check validates the selected argument and
return types and prints the checked provider unit and item. The provider body
and other function bodies are outside this check's scope.

The mode reads only the three supplied paths within a 1 MiB combined UTF-8
budget. Both units must be distinct in the edge table. Missing, duplicate,
shared-child or otherwise invalid edges are refused. The complete root check
also refuses public or inline modules, comments, attributes, re-exports, and
all other trailing syntax. Unsupported call shapes and provider scopes are
refused. The check produces no object or executable. Use the existing modes
for ordinary source inspection, object compilation and linking.

## Explicit caller selection

To check a different pair, put `--caller MODULE::FUNCTION` immediately before
the two edges. For example, use the following root with a `route` function in
the supplied `gateway` unit. The whole caller body is
`crate::readings::sample(value)`, with `value` as its single parameter.

```rust
mod readings;
mod gateway;
```

```text
mrml-rustc --check-source-set --caller gateway::route --edge 0:gateway=2 --edge 0:readings=1 --target-os windows --features -- root.rs readings.rs gateway.rs
```

The names on both edges must match the declarations observed in the complete
root. The selector chooses one bare, uniquely named caller in the indicated
unit. The call's qualified name must select the other declared unit and a
unique `pub(crate)` function with signature `(&str) -> bool`. Root declaration
order and edge argument order are independent in this form. The same three-file
limit, total byte budget and check-only scope apply. Omitting `--caller` uses
the original package-format profile above.

## Three declared children

With `--caller`, a third `--edge` selects the four-input profile. Supply the
complete root and all three child files in the indicated ordinal order.

```text
mrml-rustc --check-source-set --caller gateway::route --edge 0:reserve=1 --edge 0:gateway=2 --edge 0:readings=3 --target-os windows --features -- root.rs reserve.rs gateway.rs readings.rs
```

The root must consist of exactly three distinct private out-of-line module
declarations and ASCII whitespace. Each declaration must match one supplied
edge to a distinct child unit. For example, `gateway::route` with body
`crate::readings::sample(value)` checks `readings::sample` even if `reserve`
also defines `sample`. A missing or inaccessible selected function is refused.

The Driver validates the selector, target, input count and edge metadata before
opening paths. The same combined 1 MiB UTF-8 budget applies to all four files.
This remains a check of one qualified call and produces no target artifact.
The two-edge forms continue to use three input paths.

## Grouped consumer import check

Use `--consumer MODULE` with three explicit root edges and four explicit source
paths. It is mutually exclusive with `--caller`.

```text
mrml-rustc --check-source-set --consumer consumer --edge 0:catalog=1 --edge 0:online=2 --edge 0:consumer=3 --target-os windows --features -- root.rs catalog.rs online.rs consumer.rs
```

The supported root contains three private out-of-line module declarations and up
to two re-export statements. It can contain wildcard re-exports and at most one
grouped named public re-export. Every root declaration needs an explicit edge
to a distinct supplied child. The selected consumer starts with one
`use crate::{…};` group of up to six names and must parse completely. Provider
proofs are restricted to supported declarations in the supplied children.

Target, consumer metadata and edge shape are checked before reads. The shared
1 MiB UTF-8 limit applies to all four sources. After all imports are proved, the
Driver writes one line per member in source order, for example
`checked import InterfaceCatalogError type unit 1 item 0`. A refused check
produces no binding output. No target file is created.

This checks declaration identities in a bounded closed source set. Function-body
type checking, derive expansion, layout validation for imported types, and the
full MRML package import graph remain outside this profile.
