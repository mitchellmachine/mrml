# Reverse Engineering for Interoperability

**Scope:** MRML contributor and release procedure for work carried out in Canada.
**Legal references reviewed:** 2026-11-29. This is an engineering and evidence
procedure, not a legal opinion, a licence grant, or clearance for a particular
tool, binary, feature, or release. Recheck the cited law and the exact licences
before relying on this document for a new work item.

## 1. Define the compatibility task

Write down the two programs, or the program and device or component, that must
work together. Name the exact boundary (for example, a display driver's
interaction with a GPU using vendor firmware), the minimum behaviour that must
be understood, and a test that shows interoperability. Record why public
documentation, usable licensed source, or a supported API is or is not enough.
Do not use a compatibility label to justify unrelated source recovery,
collection, circumvention, or copying.

Start with public specifications and per-file licensed source. Next, where the
applicable terms allow it, observe ordinary operation on lawfully obtained
software and hardware that the project owns or has express permission to use.
Use synthetic workloads and retain only what the compatibility question needs.
Access to a device or a software licence is not permission to intercept someone
else's data, inspect a remote system, or publish proprietary material.

## 2. Canadian statutory framework

| Authority | What it covers | What it does not establish |
| --- | --- | --- |
| [Copyright Act, s. 30.61(1)](https://laws-lois.justice.gc.ca/eng/acts/C-42/section-30.61.html) | A person who owns an authorized copy or has a licence to use a copy may reproduce it solely to obtain information needed to make the program interoperable with another program. Use or disclosure is limited to what is necessary to achieve or assess that interoperability. | A general right to extract or publish source code, copy assets, or reuse findings for unrelated purposes. |
| [Copyright Act, s. 30.61(2)](https://laws-lois.justice.gc.ca/eng/acts/C-42/section-30.61.html) | Subject to those conditions, the copyright exception can still apply if the compatible program incorporates necessary information and is sold, rented, or otherwise distributed. | Permission to ship the original program, firmware, libraries, or other protected material. |
| [Copyright Act, s. 41.12(1), (4), (6)–(9)](https://laws-lois.justice.gc.ca/eng/acts/C-42/section-41.12.html) | A separate, conditional exception to the digital-lock prohibition applies to a lawfully obtained program for specified interoperability purposes. It also addresses information shared for that purpose. [Bill C-294, enacted November 7, 2024](https://www.parl.ca/documentviewer/en/44-1/bill/C-294/royal-assent), extended the scope to embedded programs and device/component interoperability. | Immunity for copyright infringement. Subsection (9) separately limits information sharing where the conduct infringes copyright or contravenes federal or provincial legislation. |
| [Copyright Act, s. 41.12(2), (3), (5), (8)](https://laws-lois.justice.gc.ca/eng/acts/C-42/section-41.12.html) | Separate conditions govern circumvention services and technology. These provisions expressly refer to interoperability between computer programs and limit the purposes of providing and using the technology. | A general right to publish tooling, instructions, or material obtained under the personal exception. Do not assume the 2024 expansion covers every service or tool. |

These are Canadian copyright rules. They do not decide whether contractual
restrictions are enforceable, whether an NDA or confidentiality obligation
applies, whether conduct is authorized, or whether a patent claim reads on the
design. Review the actual versioned terms before the activity, including
governing law, any mandatory-law carve-outs, and limits on publication and use
of third-party services. Consider other jurisdictions separately when work or
distribution crosses borders. For computer-access issues, see
[Criminal Code, s. 342.1](https://laws-lois.justice.gc.ca/eng/acts/C-46/section-342.1.html).
An independent implementation is not a patent defence; see
[Patent Act, s. 42](https://laws-lois.justice.gc.ca/eng/acts/P-4/section-42.html)
and MRML's [patent review process](patents/README.md). A negative search is
recorded as a scoped result, not as clearance.

## 3. Separate research, implementation, and release

1. **Approve the inputs.** Record the publisher, version and checksum or commit,
   acquisition method, authority to use it, and exact licence or written
   permission. Keep public references, licensed third-party code, and restricted
   inputs distinct. A downstream package is evidence of provenance, not proof
   that the same terms cover MRML's intended use.
2. **Produce a minimal interface specification.** Describe necessary observable
   facts, such as message layouts, allowed values, sequencing, error behaviour,
   and compatibility tests. Tie each fact to a permitted source, a sanitized
   observation, or an explicitly labeled inference. Do not copy explanatory
   prose, control flow, proprietary code, or raw dumps into the specification.
3. **Implement with traceable provenance.** Keep implementation independent
   from restricted research inputs. Use a reviewer-approved, sanitized
   specification and synthetic fixtures. For higher-risk work, ask counsel
   whether separate research and implementation roles and access logs are needed.
   Record actual separation; a single developer or the same AI session exposed
   to restricted input must not be described as a two-team clean room.
   Alternatively, code may be reused under a verified compatible licence with
   required notices and explicit boundaries. Do not relabel it as original
   MRML work or apply the project's CC0 dedication to third-party material.
4. **Gate the release separately.** Check source, fixtures, logs, build outputs,
   images, archives, mirrors, CI artifacts, and Git history before publication.
   Check notices and any source, pass-through, destination, use, or hardware
   conditions that apply. Do not upload restricted material to public Git,
   issue trackers, CI, or AI services, or to private external services without
   authorization covering that disclosure. Keep unapproved inputs outside the
   repository. Default to omitting blobs and referring users to an approved
   upstream source; even a download helper needs review if it distributes or
   obtains material outside permitted terms.

## 4. NVIDIA driver and firmware example

- **Open kernel modules:** NVIDIA's [COPYING file](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/main/COPYING)
  describes the default licence for individual files and the dual licence for
  the linked Linux module. Check exceptions at the file level at the pinned
  revision. A native MRML driver may use an original implementation from
  permitted interface facts or reviewed licensed reuse with retained notices;
  these are different provenance paths.
- **Proprietary Windows driver and CUDA toolkit:** Record the actual driver and
  SDK versions and their terms. NVIDIA publishes a [driver agreement](https://www.nvidia.com/en-us/drivers/nvidia-license/)
  with binary reverse-engineering restrictions and a separate
  [CUDA toolkit agreement](https://docs.nvidia.com/cuda/eula/index.html) with
  component-specific distribution conditions. A local test using a documented
  API is not the same activity as binary inspection, and neither constitutes
  permission to bundle the driver or CUDA components. Do not assume a public
  agreement page is the agreement that applied to a specific installation.
- **GSP firmware:** The [open-module README](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/main/README.md)
  describes matching firmware and userspace components. That dependency does
  not extend the driver source licence to firmware. Require the exact file,
  hash, release, source, applicable written licence or permission, and a review
  of whether its conditions cover unmodified redistribution for MRML. Where
  evaluating a Linux firmware package, start with upstream
  [linux-firmware's file manifest and licence inventory](https://gitlab.com/kernel-firmware/linux-firmware/-/blob/main/WHENCE),
  then identify the terms for the exact artifact. Do not bundle unreviewed
  firmware or claim vendor approval. Correspondence pending, no response, or
  another distribution shipping a blob is not permission.

See [driver bring-up](gpu/DRIVER_BRINGUP.md) for technical status; the existence
of a compatibility test does not establish licensing or physical-device support.

## 5. Record for maintainer and counsel review

Keep the public entry factual and free of restricted material. Store any
authorized private evidence separately under appropriate access and retention
controls; an internal record is not automatically privileged.

| Field | Required evidence |
| --- | --- |
| Work item and necessity | Owner, date, compatibility target, acceptance test, minimal scope, and alternatives considered. |
| Materials and authority | Version, source URL, hash or commit, licence snapshot, acquisition record, and relevant permission or contract. |
| Method and boundaries | Planned and actual methods, system owner, data collected, any digital lock or restricted input, and separation controls. |
| Traceability | Sanitized observations, independently authored spec, implementation and test commits, and known uncertainties. |
| Intended distribution | Files and formats, recipients and jurisdictions, applicable licence conditions, notices, and what is excluded. |
| Review and disposition | Named approver, reviewed versions and methods, decision date, scope and conditions, open questions, and changes that require reopening. |

**Stop and escalate before proceeding** if a proposed method needs
circumvention, examination of a restricted binary or undocumented interface
under unclear terms, NDA material, third-party systems, or disclosures outside
the approved scope. Consult Canadian IP counsel for the specific activity, not
for a generic verdict on reverse engineering. If a possible contamination or
licence problem is discovered, stop further distribution, preserve the evidence
without making new disclosures, and ask the maintainer and counsel to determine
the remedy. Do not silently delete records or imply the issue has been cleared.
