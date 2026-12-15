# Arch guest preflight report

`mrml arch-guest preflight CACHE PREPARED` checks the pinned media and payload
files read-only. It prints an `arch_guest_preflight|` machine line followed by
the human preflight result. A refused check remains `checked_refusal`; later
checks remain `not_checked`, and the command returns an error.

The record has exactly six space-separated fields, in order: `media`,
`initrd`, `kernel`, `layout`, `owner_generation`, and `native_startup`.
The first four use `not_checked`, `checked_accept`, or `checked_refusal`.
The last two remain `not_checked` in this preflight. Exact payload hashes do
not bind an installed Storage file generation or its original READ owner.

To inspect a copied record without reading media:

```text
mrml arch-guest explain-preflight "arch_guest_preflight|media=checked_accept initrd=checked_accept kernel=checked_accept layout=checked_accept owner_generation=not_checked native_startup=not_checked"
```

This prints `reported_payload=checked_accept`, `startup=unavailable`, and
`report_trust=untrusted`. A copied refusal prints
`reported_payload=checked_refusal` and its first refused field. Unknown fields,
states, or owner/native completion claims are rejected. A successful
`explain-preflight` exit means only that the copied text parsed; it grants no
Storage READ, owner generation, native startup, or launch authority. Retain
the original `preflight` exit status when reporting its result.
