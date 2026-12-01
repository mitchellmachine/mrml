# MRML native graphics API

**PLANNED contract.** This is the application and service design for MRML graphics. The first useful frame is a two-step operation. An application renders an image in its own GPU domain, then offers a bounded view to the compositor for one surface. The compositor decides when and where to display it. A headless compute application can finish its work without acquiring a surface or an output.

| To design or implement | Start here |
| --- | --- |
| Service placement, capability checks and object lifetime | [Service and authority](SERVICE.md) |
| Upload, fill, copy, submit and wait | [GPU-0 transfer](TRANSFER.md) |
| Sample, blend, commit, present and recover | [GPU-1 desktop](DESKTOP.md) |
| Compute, tensors, ray tracing and compiler boundaries | [Execution profiles](PROFILES.md) |
| Submit an opaque rectangle to one writable image | [Staged render queue](RENDER_QUEUE.md) |
| Signed client draw, revoked write and CPL3 service packaging | [Two-guest handoff](GUEST_HANDOFF.md) |
| Implemented CPU operations and signed guest test | [CPU reference backend](CPU_REFERENCE.md) |
| Choose a backend for a bounded Q8_0 projection | [Matrix-vector dispatch](Q8_MATVEC.md) |
| Reference vectors, evidence, open decisions and review | [Acceptance](ACCEPTANCE.md) |

The host admits a **dedicated graphics-service microVM**. Its versioned service interface expresses work on MRML objects. The selected execution backend can use CPU memory, an admitted virtual device, or a separately isolated physical driver. VirtualGPU projects that same contract into client microVMs. A CPU backend can serve VirtualGPU clients. These are independent choices of execution and transport. The broker binds them at admission. The SDK exposes neither global mutable graphics state nor hardware command buffers.

GPU-0 establishes transfer and synchronization. GPU-1 adds desktop rendering. Compute and ray tracing are required parts of the API design with independently negotiated support in GPU-2 and GPU-4. Neither is required to display the first desktop frame. All examples below use proposed operation names and specify observable outcomes. Exact schemas, numeric rights, binary layouts and Rust signatures remain open. Existing versioned interfaces retain their own contracts.

Build the CPU reference semantics first, then demonstrate identical VirtualGPU semantics under WHP and KVM. The VirtualGPU completion gate includes a safe compute probe as well as graphics. Only then start native Blackwell qualification, followed by AMD and Intel. Vendor documents and observed Linux behavior may inform research. Native applications, the compiler contract and the reference backend require no CUDA, OpenGL or Vulkan runtime. The experimental signed-kernel CUDA channel has its own admission and queues.

The parent documents govern architecture, placement and milestone order. [GPU architecture](../GPU_ARCHITECTURE.md) · [VirtualGPU](../VIRTUAL_GPU.md) · [Driver bring-up](../DRIVER_BRINGUP.md) · [Roadmap](../../ROADMAP.md)
