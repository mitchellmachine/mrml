# NVIDIA research

[GPU primitives from Mesa NVK and Nouveau](nvk.md) traces the Linux driver boundary and proposes functional tests for MRML's own graphics API. Start with the independent display milestone or the buffer-copy milestone, depending on which capability needs evidence.

The [VirtualGPU plan](../gpu/VIRTUAL_GPU.md) defines guest authority and transport. The [native driver plan](../gpu/DRIVER_BRINGUP.md) defines the physical acceptance gate.

[CUDA evidence from the MRML inference CLI](cuda.md) covers three Windows runs on an RTX 5070 Ti. The zero-layer fixture established device discovery. In the one-layer follow-up, a process-scoped CUDA Driver API diagnostic recorded 163 kernel launches on one stream and confirmed each with a CUDA event. All four vocabulary logits matched a CPU reference within the specified tolerance. The run collected neither raw GPU packets nor a performance trace.

In the third run, one hosted layer with nonzero projection weights passed all 196 comparisons against an independent scalar reference: 96 attention projection values, 96 feed-forward projection values and four vocabulary logits. The projection checks covered three token positions. Native CUDA ABI compatibility remains untested.
