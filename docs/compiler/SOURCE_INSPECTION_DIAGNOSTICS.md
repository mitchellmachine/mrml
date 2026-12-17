# Source-inspection diagnostic matrix

Use the small `mrml-rustc` driver to check separator diagnostics and original byte spans.
Save each example with a final newline and a literal tab before the comment.
Copy each LF file to its `-crlf.rs` counterpart using CRLF throughout.

## Inputs

### Tuple alias

Save the missing-comma form as `tuple-separator-lf.rs`.

```rust
pub type Pair = (u8
	/* café 🦀 */ bool);
```

### Nested generic in a tuple alias

Save the missing-comma form as `tuple-nested-separator-lf.rs`.

```rust
pub type Pair = (Result<Option<u8>
	/* café 🦀 */ bool>,);
```

### Grouped tuple alias

Save the missing-comma form as `grouped-separator-lf.rs`.

```rust
pub type Pair = ((Result<Option<u8>
	/* café 🦀 */ bool>,),);
```

### Parenthesized type in a tuple alias

Save the missing-comma form as `parenthesized-separator-lf.rs`.

```rust
pub type Pair = ((Result<Option<u8>
	/* café 🦀 */ bool>),);
```

### Reference alias

Save the missing-comma form as `reference-alias-separator-lf.rs`.

```rust
pub type Handle = &'static Result<Option<u8>
	/* café 🦀 */ bool>;
```

### Function parameter

Save the missing-comma form as `parameter-separator-lf.rs`.

```rust
fn sample(
	value: Result<Option<u8>
	/* café 🦀 */ bool>,
) {}
```

### Free-function return

Save the missing-comma form as `return-separator-lf.rs`.

```rust
fn sample() -> Result<Option<u8>
	/* café 🦀 */ bool> { loop {} }
```

### Impl method return

Save the missing-comma form as `method-return-separator-lf.rs`.

```rust
pub trait Convert { fn convert(value: Result<Option<u8>, bool>) -> Result<Option<u8>, bool>; }
pub struct Host;
impl Convert for Host {
	fn convert(value: Result<Option<u8>, bool>) -> Result<Option<u8>
	/* café 🦀 */ bool> { value }
}
```

For each `-valid` control, insert the comma after `u8` in the first example
or after the nested `Option<u8>` on the line before the comment in the other
examples. The method control has three active items. Each other valid control
has one.

For the `-close` controls, start from the valid file. Remove the closing
`)` before the semicolon in the first example. In the other examples,
remove the outer `>` immediately after the commented `bool`. Keep the final
newline.

## Inspect the files

Run these commands from the directory containing the fixtures with the
driver available on `PATH`.

```text
mrml-rustc --inspect-source tuple-nested-separator-crlf.rs --target-os linux --features
mrml-rustc --inspect-sources-json --target-os linux --features -- tuple-close-lf.rs tuple-nested-separator-crlf.rs return-valid-lf.rs
```

The single-file text diagnostic goes to stderr. The mixed batch returns
status 1 and writes three JSON records to stdout in the given order.
The third reports one active item.

## Expected locations

Columns count Unicode scalar values, and byte spans use the original file
with an exclusive end. For the missing commas, the highlighted token is
`bool`. The first closing control points at the semicolon and reports a
missing tuple `)`. The other closing controls report a missing closing
delimiter at EOF.

| Route | Comma line:column | Comma bytes LF / CRLF | Close line:column | Close bytes LF / CRLF |
| --- | --- | --- | --- | --- |
| Tuple alias | 2:15 | `38..42` / `39..43` | 2:19 | `43..44` / `44..45` |
| Nested generic in a tuple alias | 2:15 | `53..57` / `54..58` | 3:1 | `62..62` / `64..64` |
| Grouped tuple alias | 2:15 | `54..58` / `55..59` | 3:1 | `65..65` / `67..67` |
| Parenthesized type in a tuple alias | 2:15 | `54..58` / `55..59` | 3:1 | `64..64` / `66..66` |
| Reference alias | 2:15 | `63..67` / `64..68` | 3:1 | `70..70` / `72..72` |
| Function parameter | 3:15 | `55..59` / `57..61` | 5:1 | `67..67` / `71..71` |
| Free-function return | 2:15 | `51..55` / `52..56` | 3:1 | `69..69` / `71..71` |
| Impl method return | 5:15 | `220..224` / `224..228` | 7:1 | `238..238` / `244..244` |

The existing driver test harness runs the corresponding parser, text
and JSON assertions through the same inspection implementation.

```text
driver-tests --list tests::source_inspection_reports_separator_after_nested_ tuple_alias_
driver-tests tests::source_inspection_reports_separator_after_nested_ tuple_alias_
```

Use `driver-tests.exe` on Windows and `./driver-tests` on Debian with the
locally built driver harness. The filter currently selects 12 tests.
