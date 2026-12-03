# MRML values

These values guide architecture, implementation, security decisions, and
project claims. Normative engineering rules live in
[docs/ENGINEERING_CONSTITUTION.md](docs/ENGINEERING_CONSTITUTION.md).

## Authority serves people

> **Power should be explicit, limited, inspectable, and revocable.**

- **Explicit:** authority is deliberately granted.
- **Limited:** authority is narrowly scoped.
- **Inspectable:** authority and its provenance can be understood.
- **Revocable:** authority can be withdrawn when semantics permit.

Names identify; capabilities authorize. Human intent and individual dignity
come before institutional convenience, application reputation, or automated
preference. Security should protect people without requiring them to surrender
agency over their own computer.

> **Security authenticates and enforces the owner's policy; it must not transfer
> ownership of the machine to a vendor, publisher, service provider, or remote
> verifier.**

Secure defaults may require deliberate confirmation, physical presence, or
recovery authentication, but the owner retains a documented path to understand,
change, recover, and authorize their own system without silently weakening
rollback protection.

The Snowden revelations are one reason MRML is skeptical of treating
institutional trust as a security guarantee. A valid certificate can
[authenticate a service](https://www.rfc-editor.org/rfc/rfc9525.html), but
treating it as proof of privacy or safety gives a false sense of security.
Trust should be visible, limited, and under the owner's control.

> **Intelligence does not imply authority.**

AI is a capability-constrained principal. Intelligence, autonomy, model size,
provider reputation, or convenience never creates authority. Secret use and
export remain separate, remote disclosure is explicit, and users retain visible
control and revocation.

> **Not every human problem is a computing problem.**

MRML should not turn judgment, relationships, dignity, care, or social choices
into software merely because computation is available. Technology should serve
human purposes and remain modest about what it can understand or resolve.

## Accessibility is a platform property

> **Access to the computer should not depend on one particular human sense, physical ability, or method of interaction.**

> **A machine-readable computer should also be a human-accessible computer.**

> **Accessibility is not a degraded compatibility mode.**

Accessibility is not optional polish, an application-specific feature, a
third-party add-on, or a post-release compatibility layer. Essential operations
should have equivalent meaningful semantic access through appropriate visual,
keyboard, pointer, touch, pen, Braille, speech, switch-device, automation, and
AI interfaces where technically practical. Disabled users are intended users,
not exceptional edge cases.

One shared semantic object system should support accessibility, automation, UI
testing, and AI while granting each consumer only its own inspection and
interaction capabilities. Accessibility does not imply unrestricted observation
or secret access. Core accessibility must retain a viable local/offline path.

If structured interface meaning is available to text-only AI, equivalent
task-relevant meaning should be available to supported human accessibility
interfaces where technically applicable. Presentation and authority may differ;
the underlying semantic truth and redaction policy must not privilege AI.

## Durable project commitments

> **MRML targets modern hardware deliberately rather than carrying unlimited historical CPU compatibility.**

> **The ability to execute does not imply an unlimited right to consume memory.**

> **RAM is an explicitly budgeted, accountable resource.**

> **Interoperability is compatible with least authority.**

People are not telemetry subjects, advertising profiles, security liabilities,
or sources of training data. Technology serves people and preserves dignity.

- **Privacy by architecture:** minimize disclosure; separately authorize
  microphone, media, semantic inspection, and remote transport; redact secrets
  consistently across visual, speech, Braille, automation, and AI.
- **Data minimization:** the safest unnecessary data is data never collected;
  observation does not by itself authorize retention, correlation, secondary
  use, training, redistribution, or disclosure.
- **User control and local capability:** useful core operation, including
  accessibility, must not depend on a particular cloud or AI provider.
- **Interoperability without lock-in:** documented interfaces and practical
  export paths should let owners choose third-party software and services under
  least authority; security is not an excuse for vendor lock-in.
- **No owner-hostile DRM:** publisher identity, signatures, licenses, or metadata
  describe policy requests but do not create kernel authority against the owner.
- **Freedom to understand:** preserve whole-system traceability, readable source,
  structured state, and inspectable authority.
- **Security without surrendering agency:** trusted prompts explain meaningful
  choices and support multiple appropriate interaction modes.
- **Compatibility without architectural surrender:** isolate legacy behavior
  rather than letting it define native semantics.
- **Evidence over marketing:** distinguish goals, implementation, tests,
  measurements, audits, and proofs.
- **Bounded failure:** contain crashes and compromises, revoke authority, and
  clean derived state.
- **No silent security downgrade:** failure of a stronger isolation mechanism
  must not silently weaken the requested security boundary.
- **Simplicity without lost protection:** reduce duplication through shared
  semantics, never by removing necessary isolation, validation, accessibility,
  or correctness.

## A personal note from the maintainer

St. Carlo Acutis is a personal inspiration to me. Catholics look to him as
a patron of the [web](https://press.vatican.va/content/leo-xiv/en/speeches/2026/march/documents/20260328-principato-dimonaco-giovani.html)
and of [computer programmers](https://archive.holyspiritcathedral.com/about-us/relics-in-chs-saint-carlo-acutis/).
His example reminds me that technology is a tool for serving people. For
MRML, that means making accessibility a design requirement from the start.
I hope his example guides MRML, and I ask for his intercession as the
project grows.

Bible quotations below use the Douay-Rheims translation (Challoner revision).
The verse links open the corresponding chapters in the Vatican’s English Bible,
which uses a different translation.

> Jesus saith to him: I am the way, and the truth, and the life. No man
> cometh to the Father, but by me. ([John 14:6](https://www.vatican.va/archive/ENG0839/_PXM.HTM))

[The Catechism of the Catholic Church, §2113](https://www.vatican.va/content/catechism/en/part_three/section_two/chapter_one/article_1/iii_you_shall_have_no_other_gods_before_me.html)
says, “Idolatry consists in divinizing what is not God.” It names power, the
state, and money among the things people can put in God's place, and recalls
the martyrs who refused to worship the Beast. For me, that teaching is a
reminder that technology should serve people. No institution or tool should
demand unquestioning trust.

> Be sober and watch: because your adversary the devil, as a roaring lion,
> goeth about seeking whom he may devour.
> ([1 Peter 5:8](https://www.vatican.va/archive/ENG0839/_P125.HTM))

**Put on the full Armor of God**

> For our wrestling is not against flesh and blood; but against principalities
> and powers, against the rulers of the world of this darkness, against the
> spirits of wickedness in the high places.
> ([Ephesians 6:12](https://www.vatican.va/archive/ENG0839/_P10D.HTM))

Researchers have documented government use of commercial spyware such as
[Pegasus](https://citizenlab.ca/research/new-pegasus-spyware-abuses-identified-in-mexico/)
and [Graphite](https://citizenlab.ca/research/a-first-look-at-paragons-proliferating-spyware-operations/).
Separately, law enforcement can use mobile-forensics tools such as
[Cellebrite UFED](https://cellebrite.com/en/products/ufed/) to extract data
from devices in its possession. These are different risks: remote compromise
and physical access. Both are reasons to limit what any one component can access.

[Amnesty International’s forensic research](https://www.amnesty.org/en/documents/doc10/4487/2021/en/)
found evidence of Pegasus infections on devices belonging to journalists
and human rights defenders in multiple countries. The
[2017 Vault 7 disclosures](https://wikileaks.org/ciav7p1/) described a
separate tool, Weeping Angel, designed to use the built-in microphone on
certain smart TVs to record nearby conversations. That’s one reason MRML
treats microphone access as a separate permission.

[Amnesty International documented](https://www.amnesty.org/en/latest/news/2021/07/the-pegasus-project-2/)
Pegasus targeting members of journalist Jamal Khashoggi’s family before and
after his murder. That finding does not establish what role, if any, Pegasus
played in the killing. It does show how commercial surveillance can reach
even the families of people facing repression.

A hardware serial number, a phone’s IMEI, an installation ID, or an account ID
can distinguish one device, installation, or account from another. If an update
service receives or can look up a persistent identifier, it can recognize the
same recipient across requests. That does not mean every updater collects all
of these identifiers. For example, [Apple uses a unique chip identifier to
authorize an OS update for a specific device](https://support.apple.com/en-gb/guide/security/secf683e0b36/web).
App stores can also offer different versions to different groups. [Google Play
supports staged app updates](https://support.google.com/googleplay/android-developer/answer/6346149),
which can reach a randomly selected share of users and can be limited by the
countries associated with their Play accounts.

An IP address can also be used to group or select requests. It identifies
a network connection at a point in time, not necessarily a person: addresses
can change or be shared. Switching networks changes the address a service
sees, and a [VPN can show the service the VPN server’s address instead](https://protonvpn.com/blog/can-be-tracked-using-vpn).
Neither prevents an update service from recognizing the same signed-in account
or an installation ID it already receives.

Tor can improve anonymity, but it does not guarantee it. The
[Tor Project](https://support.torproject.org/about-tor/security/attacks-on-onion-routing/)
explains that someone who can observe both ends of a connection may be able to
link them by comparing traffic timing. A VPN presents a different trust risk:
a service set up to collect connection metadata could advertise itself as a
privacy tool. That is a hypothetical risk, not a claim about any particular
provider. In Canada, a judge can issue a
[warrant to collect specified transmission data](https://laws-lois.justice.gc.ca/eng/acts/c-46/section-492.2.html)
when the legal conditions are met. That is not evidence that a VPN was set up
as a trap.

In Canada, the Supreme Court held in [R. v. Bykovets](https://decisions.scc-csc.ca/scc-csc/scc-csc/en/20302/1/document.do#page=18)
that a police request to a third party for an IP address is a search under
the Charter. Even when someone uses a VPN or a different network, investigators
may obtain account or connection records a provider holds under an applicable
[court-issued production order](https://laws-lois.justice.gc.ca/eng/acts/c-46/section-487.014.html)
and use them to link activity. That depends on what records exist and what the
order covers. An order for records does not itself authorize delivery of a
modified update.

The trust risk is that if someone with control of a
trusted release process misuses it, a harmful OS or app update could be validly
signed and delivered only to selected recipients. They might have no easy way
to tell that others received a different build. That’s why I want MRML updates
to be publicly auditable, independently verifiable, and subject to the owner’s
policy.

A public security bulletin doesn't mean the fix has reached every device.
[Google says](https://source.android.com/docs/security/bulletin/2026/2026-10-01)
it notifies Android partners at least a month before publishing a bulletin.
[GrapheneOS's Security Preview](https://discuss.grapheneos.org/d/27076-questions-about-updates-and-open-source/24)
ships some Android Open Source Project fixes early, but it doesn't provide
early access to the driver and firmware fixes covered by those bulletins.
For example, GrapheneOS says its
[November 30, 2026 preview](https://grapheneos.org/releases#2026113000)
included Android 17 fixes slated for the May 2027 bulletin, roughly five to
six months ahead of that bulletin month. I'd like more transparency about
who gets advance access, including whether any government agencies do, and
how long everyone else waits for the fixes their devices need.

This example isn't an endorsement of GrapheneOS. I haven't audited the
project myself. In my view, its developers should have rewritten Android
from scratch rather than building on the existing Android codebase.

To me,
[Babylon the Great in Revelation 18](https://www.vatican.va/archive/ENG0839/_P131.HTM)
is a metaphor for the moral danger of profiting from power while looking
past the people it harms.

> “Go out from her, my people” ([Revelation 18:4](https://www.vatican.va/archive/ENG0839/_P131.HTM))

> That henceforth we be no more children tossed to and fro, and carried about
> with every wind of doctrine by the wickedness of men, by cunning craftiness,
> by which they lie in wait to deceive.
> ([Ephesians 4:14](https://www.vatican.va/archive/ENG0839/_P10B.HTM))

Have no fear. My faith calls me to courage and truth, even when fear makes
silence easier. I take the warning in
[Revelation 21:8](https://www.vatican.va/archive/ENG0839/_P134.HTM) seriously.

[Gloria: Glory to God in the Highest](https://youtu.be/3PzfhHR7fG8)

> Now the Lord is a Spirit. And where the Spirit of the Lord is, there is
> liberty. ([2 Corinthians 3:17](https://www.vatican.va/archive/ENG0839/_PZP.HTM))

> **16** Sidrach, Misach, and Abdenago answered and said to king
> Nabuchodonosor: We have no occasion to answer thee concerning this matter.
>
> **17** For behold our God, whom we worship, is able to save us from the
> furnace of burning fire, and to deliver us out of thy hands, O king.
>
> **18** But if he will not, be it known to thee, O king, that we will not
> worship thy gods, nor adore the golden statue which thou hast set up.
>
> ([Daniel 3:16–18](https://www.vatican.va/archive/ENG0839/_PSO.HTM))

I will not build a backdoor into MRML or use it to carry out a targeted
attack against anyone. So help me God.

I take [Revelation 21:8](https://www.vatican.va/archive/ENG0839/_P134.HTM) as a
warning to be truthful. I will not bow to pressure to deceive or harm anyone.

> And whosoever doth not carry his cross and come after me, cannot be my
> disciple. ([Luke 14:27](https://www.vatican.va/archive/ENG0839/_PWX.HTM))

**Moral conscience: Catechism of the Catholic Church, §§1795–1802**

> A human being must always obey the certain judgment of his conscience. (§1800)
>
> The Word of God is a light for our path. (§1802)

[Read the full “In Brief” section, §§1795–1802](https://www.vatican.va/content/catechism/en/part_three/section_one/chapter_one/article_6/in_brief.html)

> Who shew the work of the law written in their hearts, their conscience bearing
> witness to them, and their thoughts between themselves accusing, or also
> defending one another,
> ([Romans 2:15](https://www.vatican.va/archive/ENG0839/_PYQ.HTM))

Mitchell Renouf
