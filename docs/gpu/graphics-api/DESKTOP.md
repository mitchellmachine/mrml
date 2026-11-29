# GPU-1 desktop contract

**PLANNED.** GPU-1 adds typed 2D images, sampling, attachment writes, blending, and a presentation handoff to GPU-0. A frame crosses three ownership boundaries. The app controls its content, the graphics service controls rendering, and the compositor controls the display.

### Rendering and image layout

Declare extent, format/color space, usage, backing and allowed views at creation. Validate width, height, checked row size, stride, full backing extent, region and sample/attachment compatibility before use. Image coordinates address physical texels. Logical desktop coordinates belong to surfaces and remain stable across output changes. Padding is excluded from sampled, copied and exported content. The reference desktop target uses single-sample 2D images. The existing surface interface names BGRA8-sRGB and RGBA8-sRGB. Private backend layouts may differ.

The proposed baseline provides clear, clipped textured rectangles, nearest sampling, replace and premultiplied source-over. A draw specifies the admitted pipeline and bindings, source rectangle, destination rectangle and clip. Clip to the target bounds. Sample at destination pixel centers using a top-left origin and half-open edges. Map each center proportionally into the source rectangle and select the containing texel. Reject source ranges outside the view or a simultaneous sampled/writable alias. Preserve untouched texels. Require initialized destination content for a load/blend pass. A complete clear can establish it.

Decode stored sRGB color channels into linear light, keep alpha linear, and blend premultiplied components using `out = src + dst * (1 - src.a)` for color and alpha. Encode linear color back to sRGB on store. Specify rounding and golden intermediate cases before claiming blend conformance. An opaque native boot framebuffer with a reserved fourth byte needs explicit conversion at the compositor boundary.

### Handing a frame to the compositor

| Transition | Actor and requirement |
| --- | --- |
| Acquire and render | App holds an admitted render device, image-write and surface-render authority. It submits into private backing and receives a render-ready point. |
| Offer attachment | Delegate a read-for-presentation view bounded to the target image generation, intended compositor/surface, permitted region, serial and lifetime. Keep writes excluded until release. Zero-copy is permitted only if isolation and ownership transfer are enforceable. An authorized bounded copy has identical semantics. |
| Commit | Compositor validates live surface, output context, buffer, logical bounds, scale, format, damage and increasing serial. Pair the new attachment, title and semantic update as one coherent logical revision. Late, stale or failed content cannot replace the last committed revision. |
| Present and release | Only the compositor uses `Display.PRESENT`. It composes trusted decorations and prompts, presents, then signals release when the final read of this backing is complete. Skipped or superseded frames still need an explicit release or loss disposition. The app cannot infer visibility from render completion. |
| Read back | Require explicit `Surface.READ_CONTENT` for the authorized surface, exact view and copy destination. Desktop capture, other-window reads, raw output and remote disclosure have independent checks. |

Generation-1 surface commit already has three handles and bounded state. The output handle provides context with inspection authority. The current adapter checks surface CONTROL, output INSPECT and buffer READ. That internal read capability must stay within the trusted compositor. Semantic revisions, render-ready points and release are proposed coordination requirements. Keep them in a negotiated service binding or a reviewed successor schema. Existing generation-1 reserved fields must stay canonical. [Surface schema](../../../packages/interfaces/org.mrml.interface.gui.surface/1.mri) · [Application platform](../../APPLICATION_PLATFORM.md)

### Normative one-frame example

```text
target = render_image(width = 4, height = 2, rgba8_srgb)
g.clear(target, opaque_black)
g.draw(rect = [1,0 .. 3,2], clip = target.extent,
       source = one_opaque_red_texel, sample = nearest, blend = replace,
       target = target, after = clear)
ready = queue.submit(g.seal())
view = target.offer_for_present(surface, ready, serial = 7)
release = surface.commit(view, logical_bounds, scale, damage, semantic_revision)
wait(release, deadline)       # only successful release permits new writes
```

Each row of the completed image is black, red, red, black. The app needs no display-output presentation right. A client holding only this presentation view must be denied a map, sample or copy-to-readback. Invalid or incomplete damage permits a full redraw. Slow clients cannot block other windows or trusted prompts.

### Semantics, loss and recovery

Surface identity, logical position, focus and the Semantic Scene Graph outlive backend resources. Use the same authorized roles, actions, focus, trust identity, status and redaction for local keyboard, Braille, speech, assistive tools and text-only AI. A changed backend can replace buffers without replacing a focused control. Inspect and interact rights remain separate. Pixel, raw input, microphone, audio-route and remote export rights cannot follow from either. Trusted decorations and secure attention originate outside application control.

On loss, fail pending points, retire the old backend generation and notify each affected client. Preserve semantic navigation. The compositor switches to an admitted software renderer using reserved RAM and, where the platform provides a validated output, compositor-owned GOP. Render trusted recovery from retained semantic state, request fresh client content, and perform a full redraw. A missing software projection leaves that workload unavailable. A missing visual output must surface through surviving authorized nonvisual routes. Re-admit acceleration, render a verified replacement frame, then transfer output ownership and retire the old backing. Application placement and rights stay fixed. Verify monitor-off recovery and trusted prompts with disabled users before ABI freeze. [Monitor-off acceptance](../../accessibility/MONITOR_OFF_ACCEPTANCE.md)
