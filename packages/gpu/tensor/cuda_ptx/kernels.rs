#![no_std]
#![feature(abi_ptx, asm_experimental_arch, stdarch_nvptx)]
#![allow(unsafe_op_in_unsafe_fn)]

use core::arch::{
    asm, global_asm,
    nvptx::{_block_dim_x, _block_idx_x, _block_idx_y, _block_idx_z, _grid_dim_x, _thread_idx_x},
};

global_asm!(".shared .align 4 .b8 rust_rms_scratch[64];");
global_asm!(".shared .align 4 .b8 rust_vocab_scratch[16384];");
global_asm!(".extern .shared .align 4 .b8 rust_dynamic_scratch[];");

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { core::arch::nvptx::trap() }
}

#[inline(always)]
unsafe fn shfl_down(value: f32, delta: u32, clamp: u32) -> f32 {
    let output: f32;
    asm!("shfl.sync.down.b32 {output}, {value}, {delta}, {clamp}, 0xffffffff;",
        output = out(reg32) output, value = in(reg32) value,
        delta = in(reg32) delta, clamp = in(reg32) clamp);
    output
}
#[inline(always)]
unsafe fn shfl_index(value: f32, index: u32) -> f32 {
    let output;
    asm!("shfl.sync.idx.b32 {o}, {v}, {i}, 31, 0xffffffff;",o=out(reg32)output,v=in(reg32)value,i=in(reg32)index);
    output
}
#[inline(always)]
unsafe fn ptx_max(a: f32, b: f32) -> f32 {
    let output;
    asm!("max.f32 {o}, {a}, {b};",o=out(reg32)output,a=in(reg32)a,b=in(reg32)b);
    output
}
#[inline(always)]
unsafe fn warp_max(mut value: f32) -> f32 {
    value = ptx_max(value, shfl_down(value, 16, 31));
    value = ptx_max(value, shfl_down(value, 8, 31));
    value = ptx_max(value, shfl_down(value, 4, 31));
    value = ptx_max(value, shfl_down(value, 2, 31));
    value = ptx_max(value, shfl_down(value, 1, 31));
    shfl_index(value, 0)
}
#[inline(always)]
unsafe fn round_i32(value: f32) -> i32 {
    let output;
    asm!("cvt.rni.s32.f32 {o}, {v};",o=out(reg32)output,v=in(reg32)value);
    output
}
#[inline(always)]
unsafe fn atomic_add(address: *mut f32, value: f32) {
    asm!("{{ .reg .f32 previous; atom.global.add.f32 previous, [{a}], {v}; }}",a=in(reg64)address as u64,v=in(reg32)value);
}

#[inline(always)]
unsafe fn half_warp_sum(mut value: f32) -> f32 {
    value += shfl_down(value, 8, 0x100f);
    value += shfl_down(value, 4, 0x100f);
    value += shfl_down(value, 2, 0x100f);
    value += shfl_down(value, 1, 0x100f);
    value
}

#[inline(always)]
unsafe fn warp_sum(mut value: f32) -> f32 {
    value += shfl_down(value, 16, 31);
    value += shfl_down(value, 8, 31);
    value += shfl_down(value, 4, 31);
    value += shfl_down(value, 2, 31);
    value += shfl_down(value, 1, 31);
    value
}
#[inline(always)]
unsafe fn ptx_ex2(value: f32) -> f32 {
    let output;
    asm!("ex2.approx.f32 {o}, {v};",o=out(reg32) output,v=in(reg32)value);
    output
}
#[inline(always)]
unsafe fn ptx_lg2(value: f32) -> f32 {
    let output;
    asm!("lg2.approx.f32 {o}, {v};",o=out(reg32) output,v=in(reg32)value);
    output
}
#[inline(always)]
unsafe fn ptx_rsqrt(value: f32) -> f32 {
    let output;
    asm!("rsqrt.approx.f32 {o}, {v};",o=out(reg32) output,v=in(reg32)value);
    output
}
#[inline(always)]
unsafe fn ptx_sin(value: f32) -> f32 {
    let output;
    asm!("sin.approx.f32 {o}, {v};",o=out(reg32) output,v=in(reg32)value);
    output
}
#[inline(always)]
unsafe fn ptx_cos(value: f32) -> f32 {
    let output;
    asm!("cos.approx.f32 {o}, {v};",o=out(reg32) output,v=in(reg32)value);
    output
}
#[inline(always)]
unsafe fn ptx_div(a: f32, b: f32) -> f32 {
    let output;
    asm!("div.approx.f32 {o}, {a}, {b};",o=out(reg32)output,a=in(reg32)a,b=in(reg32)b);
    output
}
#[inline(always)]
unsafe fn ptx_div_i32(a: i32, b: i32) -> i32 {
    let output;
    asm!("div.s32 {o}, {a}, {b};",o=out(reg32)output,a=in(reg32)a,b=in(reg32)b);
    output
}
#[inline(always)]
unsafe fn ptx_rem_i32(a: i32, b: i32) -> i32 {
    let output;
    asm!("rem.s32 {o}, {a}, {b};",o=out(reg32)output,a=in(reg32)a,b=in(reg32)b);
    output
}
#[inline(always)]
unsafe fn shared_store(index: u32, value: f32) {
    let offset = index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_rms_scratch; add.u32 address, address, {o}; st.shared.f32 [address], {v}; }}",o=in(reg32)offset,v=in(reg32)value);
}
#[inline(always)]
unsafe fn shared_load(index: u32) -> f32 {
    let output;
    let offset = index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_rms_scratch; add.u32 address, address, {o}; ld.shared.f32 {v}, [address]; }}",o=in(reg32)offset,v=out(reg32)output);
    output
}
// Keep the barrier out of line. If this is inlined after a divergent work loop,
// LLVM can clone `bar.sync` onto each loop exit. CUDA then has different warps
// waiting at different barrier instructions even though both use barrier ID 0.
#[inline(never)]
unsafe fn block_sync() {
    asm!("bar.sync 0;", options(nostack));
}
#[inline(always)]
unsafe fn vocab_store_f32(index: u32, value: f32) {
    let offset = index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_vocab_scratch; add.u32 address, address, {o}; st.shared.f32 [address], {v}; }}",o=in(reg32)offset,v=in(reg32)value);
}
#[inline(always)]
unsafe fn vocab_load_f32(index: u32) -> f32 {
    let output;
    let offset = index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_vocab_scratch; add.u32 address, address, {o}; ld.shared.f32 {v}, [address]; }}",o=in(reg32)offset,v=out(reg32)output);
    output
}
#[inline(always)]
unsafe fn vocab_store_i32(index: u32, value: i32) {
    let offset = 8192 + index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_vocab_scratch; add.u32 address, address, {o}; st.shared.u32 [address], {v}; }}",o=in(reg32)offset,v=in(reg32)value);
}
#[inline(always)]
unsafe fn vocab_load_i32(index: u32) -> i32 {
    let output;
    let offset = 8192 + index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_vocab_scratch; add.u32 address, address, {o}; ld.shared.u32 {v}, [address]; }}",o=in(reg32)offset,v=out(reg32)output);
    output
}
#[inline(always)]
unsafe fn block_sum(mut value: f32) -> f32 {
    let tid = _thread_idx_x() as usize;
    let lane = tid & 31;
    let warp = tid >> 5;
    value = warp_sum(value);
    if lane == 0 {
        shared_store(warp as u32, value)
    }
    block_sync();
    if warp == 0 {
        let partial = if lane < (_block_dim_x() as usize / 32) {
            shared_load(lane as u32)
        } else {
            0.0
        };
        let total = warp_sum(partial);
        if lane == 0 {
            shared_store(0, total)
        }
    }
    block_sync();
    shared_load(0)
}
#[inline(always)]
unsafe fn block_max(mut value: f32) -> f32 {
    let tid = _thread_idx_x() as usize;
    let lane = tid & 31;
    let warp = tid >> 5;
    value = warp_max(value);
    if lane == 0 {
        shared_store(warp as u32, value)
    }
    block_sync();
    if warp == 0 {
        let partial = if lane < (_block_dim_x() as usize / 32) {
            shared_load(lane as u32)
        } else {
            f32::NEG_INFINITY
        };
        let total = warp_max(partial);
        if lane == 0 {
            shared_store(0, total)
        }
    }
    block_sync();
    shared_load(0)
}
#[inline(always)]
unsafe fn attention_store(index: u32, value: f32) {
    let offset = index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_dynamic_scratch; add.u32 address, address, {o}; st.shared.f32 [address], {v}; }}",o=in(reg32)offset,v=in(reg32)value);
}
#[inline(always)]
unsafe fn attention_load(index: u32) -> f32 {
    let output;
    let offset = index * 4;
    asm!("{{ .reg .u32 address; mov.u32 address, rust_dynamic_scratch; add.u32 address, address, {o}; ld.shared.f32 {v}, [address]; }}",o=in(reg32)offset,v=out(reg32)output);
    output
}

#[inline(always)]
unsafe fn load_cache(
    cache: *const u16,
    mut token: i32,
    head: usize,
    index: usize,
    n_kv_heads: usize,
    head_dim: usize,
    capacity: i32,
    format: i32,
) -> f32 {
    if capacity > 0 {
        if capacity & (capacity - 1) == 0 {
            token &= capacity - 1
        } else if token >= capacity {
            token = ptx_rem_i32(token, capacity)
        }
    }
    if format == 0 {
        return f16_to_f32(
            *cache.add(token as usize * n_kv_heads * head_dim + head * head_dim + index),
        );
    }
    let bytes = cache as *const u8;
    let block_bytes = if format == 1 { 34 } else { 18 };
    let blocks = head_dim / 32;
    let block = bytes.add(
        (token as usize * n_kv_heads + head) * blocks * block_bytes + (index / 32) * block_bytes,
    );
    let scale = f16_to_f32(*(block as *const u16));
    let lane = index & 31;
    if format == 1 {
        scale * (*block.add(2 + lane) as i8 as f32)
    } else {
        let packed = *block.add(2 + (lane & 15));
        let q = if lane < 16 {
            (packed & 15) as i32 - 8
        } else {
            (packed >> 4) as i32 - 8
        };
        scale * q as f32
    }
}
#[inline(always)]
unsafe fn cache_token_pow2(token: i32, capacity: i32) -> usize {
    (token & (capacity - 1)) as usize
}
#[inline(always)]
unsafe fn fast_exp(value: f32) -> f32 {
    ptx_ex2(value * 1.4426950408889634)
}
#[inline(always)]
unsafe fn fast_tanh(value: f32) -> f32 {
    // Using exp(2*x) directly produces inf/inf for the large positive gate
    // activations seen in Gemma's GeGLU. This form has the same value but its
    // exponential is always in [0, 1], so tanh saturates instead of becoming
    // NaN.
    let magnitude = if value < 0.0 { -value } else { value };
    let e = fast_exp(-2.0 * magnitude);
    let saturated = ptx_div(1.0 - e, 1.0 + e);
    if value < 0.0 { -saturated } else { saturated }
}
#[inline(always)]
unsafe fn global_index() -> usize {
    (_block_idx_x() * _block_dim_x() + _thread_idx_x()) as usize
}

#[inline(always)]
unsafe fn f16_to_f32(bits: u16) -> f32 {
    let output;
    asm!("cvt.f32.f16 {o}, {v};",o=out(reg32)output,v=in(reg16)bits);
    output
}

#[inline(always)]
unsafe fn f32_to_f16(value: f32) -> u16 {
    let output;
    asm!("cvt.rn.f16.f32 {o}, {v};",o=out(reg16)output,v=in(reg32)value);
    output
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gemm_q4_0_f32(
    weights: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
    batch: i32,
) {
    const TOKEN_TILE: usize = 8;
    let lane = _thread_idx_x() & 31;
    let sublane = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let rows_per_block = (_block_dim_x() >> 5) * 2;
    let row = (_block_idx_x() * rows_per_block + warp * 2 + (lane >> 4)) as usize;
    let token_start = _block_idx_y() as usize * TOKEN_TILE;
    let active = row < rows as usize;
    let blocks = cols as usize / 32;
    let row_weights = if active {
        weights.add(row * blocks * 18)
    } else {
        weights
    };
    let mut sums = [0.0f32; TOKEN_TILE];
    let mut block = 0usize;
    while block < blocks {
        let offset = block * 18;
        let scale = f16_to_f32(
            *row_weights.add(offset) as u16 | ((*row_weights.add(offset + 1) as u16) << 8),
        );
        let packed = if active {
            *row_weights.add(offset + 2 + sublane)
        } else {
            0
        };
        let q0 = ((packed & 15) as i32 - 8) as f32 * scale;
        let q1 = ((packed >> 4) as i32 - 8) as f32 * scale;
        let mut tile = 0usize;
        while tile < TOKEN_TILE {
            let token = token_start + tile;
            if active && token < batch as usize {
                let x = input.add(token * cols as usize + block * 32);
                sums[tile] += q0 * *x.add(sublane) + q1 * *x.add(sublane + 16);
            }
            tile += 1;
        }
        block += 1;
    }
    let mut tile = 0usize;
    while tile < TOKEN_TILE {
        let sum = half_warp_sum(sums[tile]);
        let token = token_start + tile;
        if active && token < batch as usize && sublane == 0 {
            *output.add(token * rows as usize + row) = sum;
        }
        tile += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gemm_q4_0_qkv_f32(
    wq: *const u8,
    wk: *const u8,
    wv: *const u8,
    input: *const f32,
    output: *mut f32,
    q_rows: i32,
    kv_rows: i32,
    cols: i32,
    batch: i32,
) {
    const TOKEN_TILE: usize = 8;
    let lane = _thread_idx_x() & 31;
    let sublane = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let out_row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let total = q_rows as usize + 2 * kv_rows as usize;
    let active = out_row < total;
    let (matrix, row) = if out_row < q_rows as usize {
        (wq, out_row)
    } else if out_row < (q_rows + kv_rows) as usize {
        (wk, out_row - q_rows as usize)
    } else {
        (wv, out_row - (q_rows + kv_rows) as usize)
    };
    let blocks = cols as usize / 32;
    let row_weights = if active {
        matrix.add(row * blocks * 18)
    } else {
        wq
    };
    let token_start = _block_idx_y() as usize * TOKEN_TILE;
    let mut sums = [0.0f32; TOKEN_TILE];
    let mut block = 0usize;
    while block < blocks {
        let offset = block * 18;
        let scale = f16_to_f32(
            *row_weights.add(offset) as u16 | ((*row_weights.add(offset + 1) as u16) << 8),
        );
        let packed = if active {
            *row_weights.add(offset + 2 + sublane)
        } else {
            0
        };
        let q0 = ((packed & 15) as i32 - 8) as f32 * scale;
        let q1 = ((packed >> 4) as i32 - 8) as f32 * scale;
        let mut tile = 0;
        while tile < TOKEN_TILE {
            let token = token_start + tile;
            if active && token < batch as usize {
                let x = input.add(token * cols as usize + block * 32);
                sums[tile] += q0 * *x.add(sublane) + q1 * *x.add(sublane + 16)
            }
            tile += 1
        }
        block += 1
    }
    let mut tile = 0;
    while tile < TOKEN_TILE {
        let sum = half_warp_sum(sums[tile]);
        let token = token_start + tile;
        if active && token < batch as usize && sublane == 0 {
            *output.add(token * total + out_row) = sum
        }
        tile += 1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gemv_q4_0_qkv_f32(
    wq: *const u8, wk: *const u8, wv: *const u8, input: *const f32, output: *mut f32,
    q_rows: i32, kv_rows: i32, cols: i32,
) {
    let lane = _thread_idx_x() & 31;
    let sublane = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let rows_per_block = (_block_dim_x() >> 5) * 2;
    let out_row = (_block_idx_x() * rows_per_block + warp * 2 + (lane >> 4)) as usize;
    let total = q_rows as usize + 2 * kv_rows as usize;
    let active = out_row < total;
    let (matrix, row) = if out_row < q_rows as usize {
        (wq, out_row)
    } else if out_row < (q_rows + kv_rows) as usize {
        (wk, out_row - q_rows as usize)
    } else {
        (wv, out_row - (q_rows + kv_rows) as usize)
    };
    let blocks = cols as usize / 32;
    let row_weights = if active { matrix.add(row * blocks * 18) } else { wq };
    let mut sum = 0.0f32;
    let mut block = 0usize;
    while block < blocks {
        let offset = block * 18;
        let scale = f16_to_f32(*row_weights.add(offset) as u16 | ((*row_weights.add(offset + 1) as u16) << 8));
        let packed = if active { *row_weights.add(offset + 2 + sublane) } else { 0 };
        let q0 = ((packed & 15) as i32 - 8) as f32;
        let q1 = ((packed >> 4) as i32 - 8) as f32;
        sum += scale * (q0 * *input.add(block * 32 + sublane) + q1 * *input.add(block * 32 + sublane + 16));
        block += 1;
    }
    let total_sum = half_warp_sum(sum);
    if active && sublane == 0 { *output.add(out_row) = total_sum; }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gemv_q4_0_f32(
    weights: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
) {
    let lane = _thread_idx_x() & 31;
    let sublane = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let rows_per_block = (_block_dim_x() >> 5) * 2;
    let row = (_block_idx_x() * rows_per_block + warp * 2 + (lane >> 4)) as usize;
    let active = row < rows as usize;
    let blocks = cols as usize / 32;
    let row_weights = if active {
        weights.add(row * blocks * 18)
    } else {
        weights
    };
    let mut sum = 0.0f32;
    let mut block = 0usize;
    while block < blocks {
        let offset = block * 18;
        let scale = f16_to_f32(
            *row_weights.add(offset) as u16 | ((*row_weights.add(offset + 1) as u16) << 8),
        );
        let packed = if active {
            *row_weights.add(offset + 2 + sublane)
        } else {
            0
        };
        let q0 = ((packed & 15) as i32 - 8) as f32;
        let q1 = ((packed >> 4) as i32 - 8) as f32;
        sum += scale
            * (q0 * *input.add(block * 32 + sublane) + q1 * *input.add(block * 32 + sublane + 16));
        block += 1;
    }
    let total = half_warp_sum(sum);
    if active && sublane == 0 {
        *output.add(row) = total;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gemv_q8_0_f32(
    weights: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
) {
    q8_matvec::<true>(weights, input, output, rows, cols)
}

/// Plain linear projection. This symbol has no guest-selected kernel ID.
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_graphics_q8_matvec(
    weights: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
) {
    q8_matvec::<false>(weights, input, output, rows, cols)
}


/// Ordinary FP32 dot product over one row of already-packed MXFP4 blocks.
/// Hosted launch only: one whole warp per row, no guest kernel ID.
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gpt_oss_mxfp4_matvec(
    weights: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
) {
    let thread = _thread_idx_x() as usize;
    let lane = thread & 31;
    let row = _block_idx_x() as usize * (_block_dim_x() as usize / 32) + thread / 32;
    // The predicate is uniform across the warp, including partial final blocks.
    if row >= rows as usize {
        return;
    }
    let blocks = cols as usize / 32;
    let row_weights = weights.add(row * blocks * 17);
    let mut sum = 0.0;
    for block in 0..blocks {
        let encoded = row_weights.add(block * 17);
        let exponent = *encoded;
        let packed = *encoded.add(1 + (lane & 15));
        let code = if lane < 16 { packed & 15 } else { packed >> 4 };
        let absolute = match code & 7 {
            0 => 0.0, 1 => 0.5, 2 => 1.0, 3 => 1.5,
            4 => 2.0, 5 => 3.0, 6 => 4.0, _ => 6.0,
        };
        let signed = if code & 8 == 0 { absolute } else { -absolute };
        let scale = f32::from_bits(if exponent == 0 { 1 << 22 } else { u32::from(exponent) << 23 });
        // The reserved exponent must fail even if a later activation is zero.
        if exponent == 255 {
            sum = f32::NAN;
        } else {
            sum += (signed * scale) * *input.add(block * 32 + lane);
        }
    }
    let total = warp_sum(sum);
    if lane == 0 {
        *output.add(row) = total;
    }
}


#[inline(always)]
unsafe fn q8_matvec<const SOFT_CAP: bool>(
    weights: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
) {
    let lane = _thread_idx_x() & 31;
    let sublane = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let active = row < rows as usize;
    let blocks = cols as usize / 32;
    let row_weights = if active {
        weights.add(row * blocks * 34)
    } else {
        weights
    };
    let mut sum = 0.0;
    let mut block = 0;
    while block < blocks {
        let offset = block * 34;
        let scale = f16_to_f32(
            *row_weights.add(offset) as u16 | ((*row_weights.add(offset + 1) as u16) << 8),
        );
        let q0 = if active {
            *row_weights.add(offset + 2 + sublane) as i8 as f32
        } else {
            0.0
        };
        let q1 = if active {
            *row_weights.add(offset + 18 + sublane) as i8 as f32
        } else {
            0.0
        };
        sum += scale
            * (q0 * *input.add(block * 32 + sublane) + q1 * *input.add(block * 32 + sublane + 16));
        block += 1
    }
    let total = half_warp_sum(sum);
    if active && sublane == 0 {
        *output.add(row) = if SOFT_CAP {
            30.0 * fast_tanh(total / 30.0)
        } else {
            total
        };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gemm_q4_0_geglu_f32(
    wgate: *const u8,
    wup: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
    batch: i32,
) {
    const TOKEN_TILE: usize = 8;
    let lane = _thread_idx_x() & 31;
    let sublane = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let active = row < rows as usize;
    let blocks = cols as usize / 32;
    let gate_row = if active {
        wgate.add(row * blocks * 18)
    } else {
        wgate
    };
    let up_row = if active {
        wup.add(row * blocks * 18)
    } else {
        wup
    };
    let token_start = _block_idx_y() as usize * TOKEN_TILE;
    let mut gate_sums = [0.0f32; TOKEN_TILE];
    let mut up_sums = [0.0f32; TOKEN_TILE];
    let mut block = 0;
    while block < blocks {
        let off = block * 18;
        let dg = f16_to_f32(*gate_row.add(off) as u16 | ((*gate_row.add(off + 1) as u16) << 8));
        let du = f16_to_f32(*up_row.add(off) as u16 | ((*up_row.add(off + 1) as u16) << 8));
        let bg = if active {
            *gate_row.add(off + 2 + sublane)
        } else {
            0
        };
        let bu = if active {
            *up_row.add(off + 2 + sublane)
        } else {
            0
        };
        let g0 = ((bg & 15) as i32 - 8) as f32 * dg;
        let g1 = ((bg >> 4) as i32 - 8) as f32 * dg;
        let u0 = ((bu & 15) as i32 - 8) as f32 * du;
        let u1 = ((bu >> 4) as i32 - 8) as f32 * du;
        let mut tile = 0;
        while tile < TOKEN_TILE {
            let token = token_start + tile;
            if active && token < batch as usize {
                let x = input.add(token * cols as usize + block * 32);
                let x0 = *x.add(sublane);
                let x1 = *x.add(sublane + 16);
                gate_sums[tile] += g0 * x0 + g1 * x1;
                up_sums[tile] += u0 * x0 + u1 * x1
            }
            tile += 1
        }
        block += 1
    }
    let mut tile = 0;
    while tile < TOKEN_TILE {
        let gate = half_warp_sum(gate_sums[tile]);
        let up = half_warp_sum(up_sums[tile]);
        let token = token_start + tile;
        if active && token < batch as usize && sublane == 0 {
            let gelu = 0.5
                * gate
                * (1.0 + fast_tanh(0.7978845608 * gate * (1.0 + 0.044715 * gate * gate)));
            *output.add(token * rows as usize + row) = gelu * up
        }
        tile += 1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_gemv_q4_0_geglu_f32(
    wgate: *const u8,
    wup: *const u8,
    input: *const f32,
    output: *mut f32,
    rows: i32,
    cols: i32,
) {
    let lane = _thread_idx_x() & 31;
    let sublane = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let active = row < rows as usize;
    let blocks = cols as usize / 32;
    let row_bytes = blocks * 18;
    let gate = wgate.add(if active { row * row_bytes } else { 0 });
    let up = wup.add(if active { row * row_bytes } else { 0 });
    let mut gate_sum = 0.0f32;
    let mut up_sum = 0.0f32;
    let mut block = 0usize;
    while block < blocks {
        let offset = block * 18;
        let gate_scale = f16_to_f32(
            *gate.add(offset) as u16 | ((*gate.add(offset + 1) as u16) << 8),
        );
        let up_scale = f16_to_f32(
            *up.add(offset) as u16 | ((*up.add(offset + 1) as u16) << 8),
        );
        let gate_packed = if active { *gate.add(offset + 2 + sublane) } else { 0 };
        let up_packed = if active { *up.add(offset + 2 + sublane) } else { 0 };
        let x0 = *input.add(block * 32 + sublane);
        let x1 = *input.add(block * 32 + sublane + 16);
        gate_sum += gate_scale
            * (((gate_packed & 15) as i32 - 8) as f32 * x0
                + ((gate_packed >> 4) as i32 - 8) as f32 * x1);
        up_sum += up_scale
            * (((up_packed & 15) as i32 - 8) as f32 * x0
                + ((up_packed >> 4) as i32 - 8) as f32 * x1);
        block += 1;
    }
    let gate_value = half_warp_sum(gate_sum);
    let up_value = half_warp_sum(up_sum);
    if active && sublane == 0 {
        let gelu = 0.5
            * gate_value
            * (1.0
                + fast_tanh(
                    0.7978845608
                        * gate_value
                        * (1.0 + 0.044715 * gate_value * gate_value),
                ));
        *output.add(row) = gelu * up_value;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_add_f32(
    a: *const f32,
    b: *const f32,
    out: *mut f32,
    size: i32,
) {
    let mut index = (_block_idx_x() * _block_dim_x() + _thread_idx_x()) as usize;
    let stride = (_block_dim_x() * _grid_dim_x()) as usize;
    while index < size as usize {
        *out.add(index) = *a.add(index) + *b.add(index);
        index += stride;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_embedding_f32(
    table: *const f32,
    out: *mut f32,
    token: i32,
    dim: i32,
) {
    let i = global_index();
    if i < dim as usize {
        *out.add(i) = *table.add(token as usize * dim as usize + i)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_embedding_q8_0_f32(
    table: *const u8,
    out: *mut f32,
    token: i32,
    dim: i32,
    output_scale: f32,
) {
    let i = global_index();
    if i < dim as usize {
        let row_bytes = (dim as usize / 32) * 34;
        let block = i / 32;
        let within = i & 31;
        let row = table.add(token as usize * row_bytes);
        let offset = block * 34;
        let raw = *row.add(offset) as u16 | ((*row.add(offset + 1) as u16) << 8);
        let value = *row.add(offset + 2 + within) as i8 as f32;
        *out.add(i) = value * f16_to_f32(raw) * output_scale;
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_swiglu_f32(
    gate: *const f32,
    up: *const f32,
    out: *mut f32,
    size: i32,
) {
    let i = global_index();
    if i < size as usize {
        let g = *gate.add(i);
        *out.add(i) = g / (1.0 + fast_exp(-g)) * *up.add(i)
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_geglu_f32(
    gate: *const f32,
    up: *const f32,
    out: *mut f32,
    size: i32,
) {
    let i = global_index();
    if i < size as usize {
        let x = *gate.add(i);
        let gelu = 0.5 * x * (1.0 + fast_tanh(0.7978845608 * x * (1.0 + 0.044715 * x * x)));
        *out.add(i) = gelu * *up.add(i)
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_rope_f32(
    vec: *mut f32,
    pos: i32,
    head_dim: i32,
    n_heads: i32,
    freq_base: f32,
    freq_scale: f32,
) {
    let head = _block_idx_x() as usize;
    let i = _thread_idx_x() as usize;
    let half = head_dim as usize / 2;
    if head < n_heads as usize && i < half {
        let exponent = ptx_div((2 * i) as f32, head_dim as f32);
        let theta = ptx_div(
            pos as f32 * freq_scale,
            ptx_ex2(exponent * ptx_lg2(freq_base)),
        );
        let c = ptx_cos(theta);
        let s = ptx_sin(theta);
        let base = head * head_dim as usize;
        let a = *vec.add(base + i);
        let b = *vec.add(base + i + half);
        *vec.add(base + i) = a * c - b * s;
        *vec.add(base + i + half) = a * s + b * c;
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_rms_norm_f32(
    x: *const f32,
    weight: *const f32,
    out: *mut f32,
    dim: i32,
    batch: i32,
    eps: f32,
) {
    let token = _block_idx_x() as usize;
    if token >= batch as usize {
        return;
    }
    let tid = _thread_idx_x() as usize;
    let lane = tid & 31;
    let warp = tid >> 5;
    let offset = token * dim as usize;
    let mut sum = 0.0;
    let mut i = tid;
    while i < dim as usize {
        let v = *x.add(offset + i);
        sum += v * v;
        i += _block_dim_x() as usize
    }
    sum = warp_sum(sum);
    if lane == 0 {
        shared_store(warp as u32, sum)
    }
    block_sync();
    if warp == 0 {
        let partial = if lane < (_block_dim_x() as usize / 32) {
            shared_load(lane as u32)
        } else {
            0.0
        };
        let total = warp_sum(partial);
        if lane == 0 {
            shared_store(0, ptx_rsqrt(ptx_div(total, dim as f32) + eps))
        }
    }
    block_sync();
    let scale = shared_load(0);
    i = tid;
    while i < dim as usize {
        let w = if weight.is_null() {
            1.0
        } else {
            *weight.add(i)
        };
        *out.add(offset + i) = *x.add(offset + i) * scale * w;
        i += _block_dim_x() as usize
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_moe_router_logits_f32(
    weights: *const f32,
    input: *const f32,
    logits: *mut f32,
    dim: i32,
    n_experts: i32,
    batch: i32,
) {
    let expert = _block_idx_x() as usize;
    let token = _block_idx_y() as usize;
    if expert >= n_experts as usize || token >= batch as usize {
        return;
    }
    let tid = _thread_idx_x() as usize;
    let lane = tid & 31;
    let warp = tid >> 5;
    let mut sum = 0.0;
    let mut i = tid;
    while i < dim as usize {
        sum += *weights.add(expert * dim as usize + i) * *input.add(token * dim as usize + i);
        i += _block_dim_x() as usize
    }
    sum = warp_sum(sum);
    if lane == 0 {
        shared_store(warp as u32, sum)
    }
    block_sync();
    if warp == 0 {
        let partial = if lane < (_block_dim_x() as usize / 32) {
            shared_load(lane as u32)
        } else {
            0.0
        };
        let total = warp_sum(partial);
        if lane == 0 {
            *logits.add(token * n_experts as usize + expert) = total
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_moe_router_top8_f32(
    logits: *const f32,
    ids: *mut i32,
    probabilities: *mut f32,
    n_experts: i32,
    batch: i32,
) {
    let token = _block_idx_x() as usize;
    if token >= batch as usize || _thread_idx_x() != 0 {
        return;
    }
    let row = logits.add(token * n_experts as usize);
    let mut selected = [-1i32; 8];
    let mut scores = [f32::NEG_INFINITY; 8];
    let mut rank = 0;
    while rank < 8 {
        let mut best = f32::NEG_INFINITY;
        let mut best_id = -1;
        let mut expert = 0;
        while expert < n_experts {
            let mut used = false;
            let mut prior = 0;
            while prior < rank {
                if selected[prior] == expert {
                    used = true
                }
                prior += 1
            }
            let score = *row.add(expert as usize);
            if !used && score > best {
                best = score;
                best_id = expert
            }
            expert += 1
        }
        selected[rank] = best_id;
        scores[rank] = best;
        *ids.add(token * 8 + rank) = best_id;
        rank += 1
    }
    let max = scores[0];
    let mut total = 0.0;
    rank = 0;
    while rank < 8 {
        let value = fast_exp(scores[rank] - max);
        scores[rank] = value;
        total += value;
        rank += 1
    }
    let inv = if total > 0.0 { 1.0 / total } else { 0.0 };
    rank = 0;
    while rank < 8 {
        *probabilities.add(token * 8 + rank) = scores[rank] * inv;
        rank += 1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_prepare_ffn_f32(
    hidden: *const f32,
    attn: *const f32,
    post_attn_norm: *const f32,
    ffn_norm: *const f32,
    pre_ffw_norm_2: *const f32,
    router_scale: *const f32,
    attn_res: *mut f32,
    shared: *mut f32,
    moe: *mut f32,
    router: *mut f32,
    dim: i32,
    batch: i32,
) {
    let token = _block_idx_x() as usize;
    if token >= batch as usize {
        return;
    }
    let tid = _thread_idx_x() as usize;
    let offset = token * dim as usize;
    let mut sum = 0.0;
    let mut i = tid;
    while i < dim as usize {
        let v = *attn.add(offset + i);
        sum += v * v;
        i += _block_dim_x() as usize
    }
    let inv_proj = ptx_rsqrt(ptx_div(block_sum(sum), dim as f32) + 1e-6);
    sum = 0.0;
    i = tid;
    while i < dim as usize {
        let v = *hidden.add(offset + i) + *attn.add(offset + i) * inv_proj * *post_attn_norm.add(i);
        *attn_res.add(offset + i) = v;
        sum += v * v;
        i += _block_dim_x() as usize
    }
    let inv_res = ptx_rsqrt(ptx_div(block_sum(sum), dim as f32) + 1e-6);
    let router_factor = inv_res * ptx_rsqrt(dim as f32);
    i = tid;
    while i < dim as usize {
        let v = *attn_res.add(offset + i);
        *shared.add(offset + i) = v * inv_res * *ffn_norm.add(i);
        *moe.add(offset + i) = v * inv_res * *pre_ffw_norm_2.add(i);
        *router.add(offset + i) = v * router_factor * *router_scale.add(i);
        i += _block_dim_x() as usize
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_finish_ffn_f32(
    attn_res: *const f32,
    dense: *mut f32,
    moe: *mut f32,
    post1: *const f32,
    post2: *const f32,
    post: *const f32,
    output: *mut f32,
    layer_scale: f32,
    dim: i32,
    batch: i32,
) {
    let token = _block_idx_x() as usize;
    if token >= batch as usize {
        return;
    }
    let tid = _thread_idx_x() as usize;
    let offset = token * dim as usize;
    let mut dense_sq = 0.0;
    let mut moe_sq = 0.0;
    let mut i = tid;
    while i < dim as usize {
        let d = *dense.add(offset + i);
        let m = *moe.add(offset + i);
        dense_sq += d * d;
        moe_sq += m * m;
        i += _block_dim_x() as usize
    }
    let inv_dense = ptx_rsqrt(ptx_div(block_sum(dense_sq), dim as f32) + 1e-6);
    let inv_moe = ptx_rsqrt(ptx_div(block_sum(moe_sq), dim as f32) + 1e-6);
    let mut combined_sq = 0.0;
    i = tid;
    while i < dim as usize {
        let value = *dense.add(offset + i) * inv_dense * *post1.add(i)
            + *moe.add(offset + i) * inv_moe * *post2.add(i);
        *moe.add(offset + i) = value;
        combined_sq += value * value;
        i += _block_dim_x() as usize
    }
    let inv_combined = ptx_rsqrt(ptx_div(block_sum(combined_sq), dim as f32) + 1e-6);
    i = tid;
    while i < dim as usize {
        *output.add(offset + i) = (*attn_res.add(offset + i)
            + *moe.add(offset + i) * inv_combined * *post.add(i))
            * layer_scale;
        i += _block_dim_x() as usize
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_vocab_topk_f32(
    logits: *const f32,
    valid: *const u8,
    recent: *const i32,
    out_scores: *mut f32,
    out_ids: *mut i32,
    vocab_size: i32,
    n_recent: i32,
    generated_count: i32,
    k: i32,
    partitions: i32,
) {
    const CAPACITY: u32 = 2048;
    let partition = _block_idx_x();
    if partition >= partitions as u32 {
        return;
    }
    let tid = _thread_idx_x();
    let start = (vocab_size as i64 * partition as i64 / partitions as i64) as i32;
    let end = (vocab_size as i64 * (partition + 1) as i64 / partitions as i64) as i32;
    let count = end - start;
    let mut local = tid;
    while local < CAPACITY {
        let id = start + local as i32;
        let mut score = f32::NEG_INFINITY;
        let mut stored = -1;
        if local < count as u32
            && *valid.add(id as usize) != 0
            && !(generated_count < 4 && (id == 1 || id == 2 || id == 105 || id == 106))
        {
            score = *logits.add(id as usize);
            let mut r = 0;
            while r < n_recent {
                if *recent.add(r as usize) == id {
                    score -= 1.8
                }
                r += 1
            }
            stored = id
        }
        vocab_store_f32(local, score);
        vocab_store_i32(local, stored);
        local += _block_dim_x()
    }
    block_sync();
    let mut size = 2u32;
    while size <= CAPACITY {
        let mut stride = size >> 1;
        while stride > 0 {
            let mut index = tid;
            while index < CAPACITY {
                let other = index ^ stride;
                if other > index {
                    let a_score = vocab_load_f32(index);
                    let b_score = vocab_load_f32(other);
                    let a_id = vocab_load_i32(index);
                    let b_id = vocab_load_i32(other);
                    let ascending = index & size == 0;
                    let a_after_b = a_score > b_score
                        || (a_score == b_score && a_id >= 0 && (b_id < 0 || a_id < b_id));
                    if a_after_b == ascending {
                        vocab_store_f32(index, b_score);
                        vocab_store_f32(other, a_score);
                        vocab_store_i32(index, b_id);
                        vocab_store_i32(other, a_id)
                    }
                }
                index += _block_dim_x()
            }
            block_sync();
            stride >>= 1
        }
        size <<= 1
    }
    let mut rank = tid;
    while rank < k as u32 {
        let source = CAPACITY - 1 - rank;
        let output = partition * k as u32 + rank;
        *out_scores.add(output as usize) = vocab_load_f32(source);
        *out_ids.add(output as usize) = vocab_load_i32(source);
        rank += _block_dim_x()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_vocab_topk_generic_f32(
    logits: *const f32,
    valid: *const u8,
    recent: *const i32,
    out_scores: *mut f32,
    out_ids: *mut i32,
    vocab_size: i32,
    n_recent: i32,
    generated_count: i32,
    k: i32,
    partitions: i32,
) {
    let partition = _block_idx_x() as i32;
    if partition >= partitions || _thread_idx_x() != 0 {
        return;
    }
    let start = (vocab_size as i64 * partition as i64 / partitions as i64) as i32;
    let end = (vocab_size as i64 * (partition + 1) as i64 / partitions as i64) as i32;
    let output = (partition * k) as usize;
    let mut rank = 0;
    while rank < k {
        let mut best_score = f32::NEG_INFINITY;
        let mut best_id = -1;
        let mut id = start;
        while id < end {
            let mut selected = false;
            let mut previous = 0;
            while previous < rank {
                if *out_ids.add(output + previous as usize) == id {
                    selected = true;
                    break;
                }
                previous += 1;
            }
            if !selected
                && *valid.add(id as usize) != 0
                && !(generated_count < 4 && (id == 1 || id == 2 || id == 105 || id == 106))
            {
                let mut score = *logits.add(id as usize);
                let mut r = 0;
                while r < n_recent {
                    if *recent.add(r as usize) == id {
                        score -= 1.8;
                    }
                    r += 1;
                }
                if score > best_score || (score == best_score && (best_id < 0 || id < best_id)) {
                    best_score = score;
                    best_id = id;
                }
            }
            id += 1;
        }
        *out_scores.add(output + rank as usize) = best_score;
        *out_ids.add(output + rank as usize) = best_id;
        rank += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_qkv_postprocess(
    qkv: *mut f32,
    q_norm: *const f32,
    k_norm: *const f32,
    k_cache: *mut u16,
    v_cache: *mut u16,
    start_pos: i32,
    cache_start: i32,
    n_heads: i32,
    n_kv_heads: i32,
    head_dim: i32,
    freq_base: f32,
    batch: i32,
    cache_capacity: i32,
    k_format: i32,
    v_format: i32,
) {
    let head = _block_idx_x() as usize;
    let token = _block_idx_y() as usize;
    if token >= batch as usize {
        return;
    }
    let tid = _thread_idx_x() as usize;
    let q_dim = n_heads as usize * head_dim as usize;
    let kv_dim = n_kv_heads as usize * head_dim as usize;
    let total_dim = q_dim + 2 * kv_dim;
    let is_q = head < n_heads as usize;
    let is_k = head >= n_heads as usize && head < (n_heads + n_kv_heads) as usize;
    let local_head = if is_q { head } else { head - n_heads as usize };
    let base = qkv.add(token * total_dim);
    let src = if is_q {
        base.add(local_head * head_dim as usize)
    } else if is_k {
        base.add(q_dim + local_head * head_dim as usize)
    } else {
        base.add(q_dim + kv_dim + (head - (n_heads + n_kv_heads) as usize) * head_dim as usize)
    };
    let mut sum = 0.0;
    let mut i = tid;
    while i < head_dim as usize {
        let value = *src.add(i);
        sum += value * value;
        i += _block_dim_x() as usize
    }
    let norm = ptx_rsqrt(ptx_div(block_sum(sum), head_dim as f32) + 1e-6);
    let pos = start_pos + token as i32;
    if is_q || is_k {
        let weights = if is_q { q_norm } else { k_norm };
        i = tid;
        while i < head_dim as usize / 2 {
            let a = *src.add(i) * norm * *weights.add(i);
            let b = *src.add(i + head_dim as usize / 2)
                * norm
                * *weights.add(i + head_dim as usize / 2);
            let exponent = ptx_div((2 * i) as f32, head_dim as f32);
            let theta = ptx_div(pos as f32, ptx_ex2(exponent * ptx_lg2(freq_base)));
            let c = ptx_cos(theta);
            let s = ptx_sin(theta);
            *src.add(i) = a * c - b * s;
            *src.add(i + head_dim as usize / 2) = a * s + b * c;
            i += _block_dim_x() as usize
        }
    } else {
        i = tid;
        while i < head_dim as usize {
            *src.add(i) *= norm;
            i += _block_dim_x() as usize
        }
    }
    block_sync();
    if !is_q {
        let cache_head = if is_k {
            local_head
        } else {
            head - (n_heads + n_kv_heads) as usize
        };
        let mut cache_pos = cache_start + token as i32;
        if cache_capacity > 0 {
            if cache_capacity & (cache_capacity - 1) == 0 {
                cache_pos &= cache_capacity - 1
            } else if cache_pos >= cache_capacity {
                cache_pos %= cache_capacity
            }
        }
        let cache = if is_k { k_cache } else { v_cache };
        let format = if is_k { k_format } else { v_format };
        if format == 0 {
            let dst = cache.add(cache_pos as usize * kv_dim + cache_head * head_dim as usize);
            i = tid;
            while i < head_dim as usize {
                *dst.add(i) = f32_to_f16(*src.add(i));
                i += _block_dim_x() as usize
            }
        } else {
            let lane = tid & 31;
            let warp = tid >> 5;
            let warps = _block_dim_x() as usize / 32;
            let blocks = head_dim as usize / 32;
            let block_bytes = if format == 1 { 34 } else { 18 };
            let cache_bytes = cache as *mut u8;
            let head_base = cache_bytes.add(
                (cache_pos as usize * n_kv_heads as usize + cache_head) * blocks * block_bytes,
            );
            let mut block = warp;
            while block < blocks {
                let value = *src.add(block * 32 + lane);
                let max_abs = warp_max(value.abs());
                let mut scale = ptx_div(max_abs, if format == 1 { 127.0 } else { 7.0 });
                if scale == 0.0 {
                    scale = 1.0
                }
                let dst = head_base.add(block * block_bytes);
                if lane == 0 {
                    *(dst as *mut u16) = f32_to_f16(scale)
                }
                let lower = if format == 1 { -127 } else { -8 };
                let mut quant = round_i32(ptx_div(value, scale));
                if quant < lower {
                    quant = lower
                }
                let upper_limit = if format == 1 { 127 } else { 7 };
                if quant > upper_limit {
                    quant = upper_limit
                }
                if format == 1 {
                    *dst.add(2 + lane) = quant as i8 as u8
                } else if lane < 16 {
                    let upper = *src.add(block * 32 + lane + 16);
                    let mut q1 = round_i32(ptx_div(upper, scale));
                    if q1 < -8 {
                        q1 = -8
                    }
                    if q1 > 7 {
                        q1 = 7
                    }
                    *dst.add(2 + lane) = ((quant + 8) | ((q1 + 8) << 4)) as u8
                }
                block += warps
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_attention(
    q: *const f32,
    k_cache: *const u16,
    v_cache: *const u16,
    out: *mut f32,
    cache_start: i32,
    batch: i32,
    n_heads: i32,
    n_kv_heads: i32,
    head_dim: i32,
    q_stride: i32,
    scale: f32,
    sliding_window: i32,
    cache_capacity: i32,
    _k_format: i32,
    _v_format: i32,
) {
    let head = _block_idx_x() as usize;
    let token = _block_idx_y() as usize;
    if head >= n_heads as usize || token >= batch as usize {
        return;
    }
    let tid = _thread_idx_x() as usize;
    let n_past = cache_start + token as i32;
    let start = if sliding_window > 0 && n_past >= sliding_window {
        n_past - sliding_window + 1
    } else {
        0
    };
    let count = n_past - start + 1;
    let kv_head = ptx_div_i32(head as i32, ptx_div_i32(n_heads, n_kv_heads)) as usize;
    let qh = q.add(token * q_stride as usize + head * head_dim as usize);
    let mut p = tid as i32;
    while p < count {
        let mut dot = 0.0;
        let mut d = 0;
        let cache_row = k_cache.add(
            (cache_token_pow2(start + p, cache_capacity) * n_kv_heads as usize + kv_head)
                * head_dim as usize,
        );
        while d + 1 < head_dim as usize {
            let packed = *(cache_row.add(d) as *const u32);
            dot += *qh.add(d) * f16_to_f32(packed as u16)
                + *qh.add(d + 1) * f16_to_f32((packed >> 16) as u16);
            d += 2
        }
        attention_store(p as u32, dot * scale);
        p += _block_dim_x() as i32
    }
    block_sync();
    let mut local_max = f32::NEG_INFINITY;
    p = tid as i32;
    while p < count {
        local_max = ptx_max(local_max, attention_load(p as u32));
        p += _block_dim_x() as i32
    }
    let maximum = block_max(local_max);
    let mut local_sum = 0.0;
    p = tid as i32;
    while p < count {
        let value = fast_exp(attention_load(p as u32) - maximum);
        attention_store(p as u32, value);
        local_sum += value;
        p += _block_dim_x() as i32
    }
    let inv = ptx_div(1.0, block_sum(local_sum));
    let target = out.add(token * n_heads as usize * head_dim as usize + head * head_dim as usize);
    let mut d = tid * 2;
    while d + 1 < head_dim as usize {
        let mut value0 = 0.0;
        let mut value1 = 0.0;
        p = 0;
        while p < count {
            let cache_row = v_cache.add(
                (cache_token_pow2(start + p, cache_capacity) * n_kv_heads as usize + kv_head)
                    * head_dim as usize,
            );
            let probability = attention_load(p as u32) * inv;
            value0 += probability * f16_to_f32(*cache_row.add(d));
            value1 += probability * f16_to_f32(*cache_row.add(d + 1));
            p += 1
        }
        *target.add(d) = value0;
        *target.add(d + 1) = value1;
        d += _block_dim_x() as usize * 2
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_attention_streaming(
    q: *const f32,
    k_cache: *const u16,
    v_cache: *const u16,
    out: *mut f32,
    cache_start: i32,
    batch: i32,
    n_heads: i32,
    n_kv_heads: i32,
    head_dim: i32,
    q_stride: i32,
    scale: f32,
    sliding_window: i32,
    cache_capacity: i32,
    k_format: i32,
    v_format: i32,
) {
    let head = _block_idx_x() as usize;
    let token = _block_idx_y() as usize;
    if head >= n_heads as usize || token >= batch as usize {
        return;
    }
    let tid = _thread_idx_x() as usize;
    let n_past = cache_start + token as i32;
    let start = if sliding_window > 0 && n_past >= sliding_window {
        n_past - sliding_window + 1
    } else {
        0
    };
    let count = n_past - start + 1;
    let kv_head = ptx_div_i32(head as i32, ptx_div_i32(n_heads, n_kv_heads)) as usize;
    let qh = q.add(token * q_stride as usize + head * head_dim as usize);
    let target = out.add(token * n_heads as usize * head_dim as usize + head * head_dim as usize);
    let mut d = tid;
    while d < head_dim as usize {
        *target.add(d) = 0.0;
        d += _block_dim_x() as usize;
    }
    block_sync();
    let mut maximum = f32::NEG_INFINITY;
    let mut normalizer = 0.0;
    let mut p = 0;
    while p < count {
        let mut partial = 0.0;
        d = tid;
        while d < head_dim as usize {
            partial += *qh.add(d)
                * load_cache(
                    k_cache,
                    start + p,
                    kv_head,
                    d,
                    n_kv_heads as usize,
                    head_dim as usize,
                    cache_capacity,
                    k_format,
                );
            d += _block_dim_x() as usize;
        }
        let score = block_sum(partial) * scale;
        if tid == 0 {
            let next_maximum = ptx_max(maximum, score);
            let rescale = fast_exp(maximum - next_maximum);
            let probability = fast_exp(score - next_maximum);
            shared_store(0, next_maximum);
            shared_store(1, rescale);
            shared_store(2, probability);
            shared_store(3, normalizer * rescale + probability);
        }
        block_sync();
        maximum = shared_load(0);
        let rescale = shared_load(1);
        let probability = shared_load(2);
        normalizer = shared_load(3);
        d = tid;
        while d < head_dim as usize {
            let value = load_cache(
                v_cache,
                start + p,
                kv_head,
                d,
                n_kv_heads as usize,
                head_dim as usize,
                cache_capacity,
                v_format,
            );
            *target.add(d) = *target.add(d) * rescale + value * probability;
            d += _block_dim_x() as usize;
        }
        block_sync();
        p += 1;
    }
    d = tid;
    while d < head_dim as usize {
        *target.add(d) = ptx_div(*target.add(d), normalizer);
        d += _block_dim_x() as usize;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_moe_gate_up_q4(
    gate_up: *const u8,
    ids: *const i32,
    input: *const f32,
    act: *mut f32,
    exp_dim: i32,
    dim: i32,
    n_active: i32,
    batch: i32,
) {
    let lane = _thread_idx_x() & 31;
    let sub = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let slot = _block_idx_y() as usize;
    let token = _block_idx_z() as usize;
    let active = row < exp_dim as usize && slot < n_active as usize && token < batch as usize;
    let expert = if active {
        *ids.add(token * n_active as usize + slot) as usize
    } else {
        0
    };
    let blocks = dim as usize / 32;
    let row_bytes = blocks * 18;
    let base = gate_up.add(expert * 2 * exp_dim as usize * row_bytes);
    let gate = base.add(if active { row * row_bytes } else { 0 });
    let up = base.add((exp_dim as usize + if active { row } else { 0 }) * row_bytes);
    let x = input.add(token * dim as usize);
    let mut gs = 0.0;
    let mut us = 0.0;
    let mut block = 0;
    while block < blocks {
        let off = block * 18;
        let gd = f16_to_f32(*gate.add(off) as u16 | ((*gate.add(off + 1) as u16) << 8));
        let ud = f16_to_f32(*up.add(off) as u16 | ((*up.add(off + 1) as u16) << 8));
        let g = if active { *gate.add(off + 2 + sub) } else { 0 };
        let u = if active { *up.add(off + 2 + sub) } else { 0 };
        let x0 = *x.add(block * 32 + sub);
        let x1 = *x.add(block * 32 + sub + 16);
        gs += gd * (((g & 15) as i32 - 8) as f32 * x0 + ((g >> 4) as i32 - 8) as f32 * x1);
        us += ud * (((u & 15) as i32 - 8) as f32 * x0 + ((u >> 4) as i32 - 8) as f32 * x1);
        block += 1
    }
    let gv = half_warp_sum(gs);
    let uv = half_warp_sum(us);
    if active && sub == 0 {
        let gelu = 0.5 * gv * (1.0 + fast_tanh(0.7978845608 * gv * (1.0 + 0.044715 * gv * gv)));
        *act.add((token * n_active as usize + slot) * exp_dim as usize + row) = gelu * uv
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_moe_gate_up_q4_gemma4_26b(
    gate_up: *const u8,
    ids: *const i32,
    input: *const f32,
    act: *mut f32,
) {
    const DIM: usize = 2_816;
    const EXP_DIM: usize = 704;
    const ACTIVE: usize = 8;
    const BLOCKS: usize = DIM / 32;
    const ROW_BYTES: usize = BLOCKS * 18;
    let lane = _thread_idx_x() & 31;
    let sub = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let slot = _block_idx_y() as usize;
    let active = row < EXP_DIM && slot < ACTIVE;
    let expert = if active { *ids.add(slot) as usize } else { 0 };
    let base = gate_up.add(expert * 2 * EXP_DIM * ROW_BYTES);
    let gate = base.add(if active { row * ROW_BYTES } else { 0 });
    let up = base.add((EXP_DIM + if active { row } else { 0 }) * ROW_BYTES);
    let mut gs = 0.0f32;
    let mut us = 0.0f32;
    let mut block = 0usize;
    while block < BLOCKS {
        let off = block * 18;
        let gd = f16_to_f32(*gate.add(off) as u16 | ((*gate.add(off + 1) as u16) << 8));
        let ud = f16_to_f32(*up.add(off) as u16 | ((*up.add(off + 1) as u16) << 8));
        let g = if active { *gate.add(off + 2 + sub) } else { 0 };
        let u = if active { *up.add(off + 2 + sub) } else { 0 };
        let x0 = *input.add(block * 32 + sub);
        let x1 = *input.add(block * 32 + sub + 16);
        gs += gd * (((g & 15) as i32 - 8) as f32 * x0 + ((g >> 4) as i32 - 8) as f32 * x1);
        us += ud * (((u & 15) as i32 - 8) as f32 * x0 + ((u >> 4) as i32 - 8) as f32 * x1);
        block += 1;
    }
    let gv = half_warp_sum(gs);
    let uv = half_warp_sum(us);
    if active && sub == 0 {
        let gelu = 0.5 * gv * (1.0 + fast_tanh(0.7978845608 * gv * (1.0 + 0.044715 * gv * gv)));
        *act.add(slot * EXP_DIM + row) = gelu * uv;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_moe_down_q4(
    down: *const u8,
    ids: *const i32,
    weights: *const f32,
    scales: *const f32,
    act: *const f32,
    out: *mut f32,
    dim: i32,
    exp_dim: i32,
    n_active: i32,
    batch: i32,
) {
    let lane = _thread_idx_x() & 31;
    let sub = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let slot = _block_idx_y() as usize;
    let token = _block_idx_z() as usize;
    let active = row < dim as usize && slot < n_active as usize && token < batch as usize;
    let expert = if active {
        *ids.add(token * n_active as usize + slot) as usize
    } else {
        0
    };
    let mut alpha = if active {
        *weights.add(token * n_active as usize + slot)
    } else {
        0.0
    };
    if !scales.is_null() {
        alpha *= *scales.add(expert)
    }
    let blocks = exp_dim as usize / 32;
    let row_bytes = blocks * 18;
    let row_w =
        down.add(expert * dim as usize * row_bytes + if active { row * row_bytes } else { 0 });
    let input = act.add((token * n_active as usize + slot) * exp_dim as usize);
    let mut sum = 0.0;
    let mut block = 0;
    while block < blocks {
        let off = block * 18;
        let d = f16_to_f32(*row_w.add(off) as u16 | ((*row_w.add(off + 1) as u16) << 8));
        let q = if active { *row_w.add(off + 2 + sub) } else { 0 };
        sum += d
            * (((q & 15) as i32 - 8) as f32 * *input.add(block * 32 + sub)
                + ((q >> 4) as i32 - 8) as f32 * *input.add(block * 32 + sub + 16));
        block += 1
    }
    let value = half_warp_sum(sum);
    if active && sub == 0 {
        atomic_add(out.add(token * dim as usize + row), value * alpha)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_moe_down_q4_combined(
    down: *const u8,
    ids: *const i32,
    weights: *const f32,
    scales: *const f32,
    act: *const f32,
    out: *mut f32,
    dim: i32,
    exp_dim: i32,
    n_active: i32,
    batch: i32,
) {
    let lane = _thread_idx_x() & 31;
    let sub = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let token = _block_idx_z() as usize;
    let active_row = row < dim as usize && token < batch as usize;
    let blocks = exp_dim as usize / 32;
    let row_bytes = blocks * 18;
    let mut combined = 0.0f32;
    let mut slot = 0usize;
    while slot < n_active as usize {
        let expert = if active_row { *ids.add(token * n_active as usize + slot) as usize } else { 0 };
        let mut alpha = if active_row { *weights.add(token * n_active as usize + slot) } else { 0.0 };
        if !scales.is_null() {
            alpha *= *scales.add(expert);
        }
        let row_w = down.add(expert * dim as usize * row_bytes + if active_row { row * row_bytes } else { 0 });
        let input = act.add((token * n_active as usize + slot) * exp_dim as usize);
        let mut sum = 0.0f32;
        let mut block = 0usize;
        while block < blocks {
            let off = block * 18;
            let d = f16_to_f32(*row_w.add(off) as u16 | ((*row_w.add(off + 1) as u16) << 8));
            let q = if active_row { *row_w.add(off + 2 + sub) } else { 0 };
            sum += d
                * (((q & 15) as i32 - 8) as f32 * *input.add(block * 32 + sub)
                    + ((q >> 4) as i32 - 8) as f32 * *input.add(block * 32 + sub + 16));
            block += 1;
        }
        let value = half_warp_sum(sum);
        if sub == 0 {
            combined += value * alpha;
        }
        slot += 1;
    }
    if active_row && sub == 0 {
        *out.add(token * dim as usize + row) = combined;
    }
}

// Gemma 4 26B decode uses this exact top-8 expert shape. Keeping the dimensions
// out of kernel parameters lets LLVM fold the row strides and loop bounds that
// otherwise sit in the hottest projection of every generated token.
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_cuda_moe_down_q4_gemma4_26b(
    down: *const u8,
    ids: *const i32,
    weights: *const f32,
    scales: *const f32,
    act: *const f32,
    out: *mut f32,
) {
    const DIM: usize = 2_816;
    const EXP_DIM: usize = 704;
    const ACTIVE: usize = 8;
    const BLOCKS: usize = EXP_DIM / 32;
    const ROW_BYTES: usize = BLOCKS * 18;

    let lane = _thread_idx_x() & 31;
    let sub = (lane & 15) as usize;
    let warp = _thread_idx_x() >> 5;
    let row = (_block_idx_x() * ((_block_dim_x() >> 5) * 2) + warp * 2 + (lane >> 4)) as usize;
    let active_row = row < DIM;
    let mut combined = 0.0f32;
    let mut slot = 0usize;
    while slot < ACTIVE {
        let expert = if active_row { *ids.add(slot) as usize } else { 0 };
        let mut alpha = if active_row { *weights.add(slot) } else { 0.0 };
        if !scales.is_null() {
            alpha *= *scales.add(expert);
        }
        let row_w = down.add(expert * DIM * ROW_BYTES + if active_row { row * ROW_BYTES } else { 0 });
        let input = act.add(slot * EXP_DIM);
        let mut sum = 0.0f32;
        let mut block = 0usize;
        while block < BLOCKS {
            let off = block * 18;
            let d = f16_to_f32(*row_w.add(off) as u16 | ((*row_w.add(off + 1) as u16) << 8));
            let q = if active_row { *row_w.add(off + 2 + sub) } else { 0 };
            sum += d
                * (((q & 15) as i32 - 8) as f32 * *input.add(block * 32 + sub)
                    + ((q >> 4) as i32 - 8) as f32 * *input.add(block * 32 + sub + 16));
            block += 1;
        }
        let value = half_warp_sum(sum);
        if sub == 0 {
            combined += value * alpha;
        }
        slot += 1;
    }
    if active_row && sub == 0 {
        *out.add(row) = combined;
    }
}

// Hosted 20B single-token graph. No guest launch ID exposes this fixed ABI.
// The host resolves and bounds every weight extent before graph creation.
const G20_DIM: usize = 2880;
const G20_Q: usize = 4096;
const G20_KV: usize = 512;
const G20_CTX: usize = 1024;
const G20_LAYERS: usize = 24;
const G20_VOCAB: usize = 201088;
const G20_EXPERTS: usize = 32;
const G20_NORM: usize = G20_DIM;
const G20_QKV: usize = G20_NORM + G20_DIM;
const G20_ATTN: usize = G20_QKV + G20_Q + 2 * G20_KV;
const G20_ACT: usize = G20_ATTN + G20_Q;
const G20_DOWN: usize = G20_ACT + 4 * G20_DIM;
const G20_ROUTE: usize = G20_DOWN + 4 * G20_DIM;
const G20_LOGITS: usize = G20_ROUTE + G20_EXPERTS + 4;
const G20_PICK: usize = G20_LOGITS + G20_VOCAB;
const G20_CACHE: usize = G20_PICK + 2 * 512;
const G20_PLANS: usize = 19;
const G20_MX_ROW: usize = G20_DIM / 32 * 17;

mod gpt_oss_int8;
mod gpt_oss_int8_dense;

#[inline(always)]
unsafe fn g20_value(x: f32, ctrl: *mut u32) -> f32 {
    if !x.is_finite() {
        asm!("{{ .reg .u32 old; atom.global.or.b32 old, [{p}], 1; }}", p=in(reg64)ctrl.add(1) as u64);
        0.0
    } else {
        x
    }
}

#[inline(always)]
unsafe fn g20_offset(w: *const u8, plan: *const u64, layer: u32, field: usize) -> *const u8 {
    w.add(*plan.add(layer as usize * G20_PLANS + field) as usize)
}

#[inline(always)]
unsafe fn g20_qdot(w: *const u8, x: *const f32, cols: usize, lane: usize) -> f32 {
    let mut sum = 0.0;
    for b in 0..cols / 32 {
        let block = w.add(b * 34);
        // The graph validates each matrix base at four-byte alignment.
        // Q8 rows and blocks have even byte strides.
        let s = f16_to_f32(u16::from_le(*block.cast::<u16>()));
        let a = *block.add(2 + lane) as i8 as f32;
        let c = *block.add(18 + lane) as i8 as f32;
        sum += s * (a * *x.add(b * 32 + lane) + c * *x.add(b * 32 + lane + 16));
    }
    half_warp_sum(sum)
}

#[inline(always)]
unsafe fn g20_mx_weight(block: *const u8, lane: usize) -> f32 {
    let e = *block;
    let packed = *block.add(1 + (lane & 15));
    let code = if lane < 16 { packed & 15 } else { packed >> 4 };
    let code = u32::from(code);
    let index = code & 7;
    // E2M1 magnitude offsets from 0.5 in units of 1 << 22 binary32
    // encoding steps. Upper selector nibbles are zero and select byte zero.
    let steps: u32;
    asm!("prmt.b32 {o}, {a}, {b}, {i};", o = out(reg32) steps,
        a = in(reg32) 0x0302_0000u32, b = in(reg32) 0x0706_0504u32, i = in(reg32) index);
    let magnitude = if index == 0 {
        0
    } else {
        0x3f00_0000 + (steps << 22)
    };
    let val = f32::from_bits(((code & 8) << 28) | magnitude);
    let scale = f32::from_bits(if e == 0 { 1 << 22 } else { u32::from(e) << 23 });
    val * scale
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_norm(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    g20_norm_apply(w, buf, ctrl, plan, layer);
}

#[inline(always)]
unsafe fn g20_norm_apply(w: *const u8, buf: *mut f32, ctrl: *mut u32, plan: *const u64, layer: u32) {
    let norm = if layer < G20_LAYERS as u32 {
        g20_offset(w, plan, layer, 0)
    } else if layer < 2 * G20_LAYERS as u32 {
        g20_offset(w, plan, layer - G20_LAYERS as u32, 10)
    } else {
        g20_offset(w, plan, G20_LAYERS as u32, 0)
    } as *const f32;
    // This private entry always uses the graph's fixed 128-thread tile.
    // Keep each lane's samples in scalar locals across the reduction so
    // the output pass need not reload the original activation.
    const TILE: usize = 128;
    const FULL: usize = G20_DIM / TILE;
    const _: () = assert!(FULL == 22);
    // Every block reads the same immutable source and computes the
    // identical 128-lane sum. Each output tile belongs to exactly one
    // block, including the tail. The next stream node sees the whole
    // vector after this launch completes.
    let tile_owner = _block_idx_x() as usize;
    let tid = _thread_idx_x() as usize;
    let mut sum = 0.0;
    macro_rules! normalize_tiles {
        ($($tile:literal => $v:ident),+ $(,)?) => {{
            $(
                let $v = *buf.add(tid + $tile * TILE);
                sum += $v * $v;
            )+
            let tail = if tid < G20_DIM % TILE {
                let v = *buf.add(tid + FULL * TILE);
                sum += v * v;
                v
            } else {
                0.0
            };
            let square = g20_value(block_sum(sum), ctrl);
            let inv = ptx_rsqrt(square / G20_DIM as f32 + 1.0e-5);
            $(
                if $tile % 16 == tile_owner {
                    *buf.add(G20_NORM + tid + $tile * TILE) =
                        g20_value(($v * inv) * *norm.add(tid + $tile * TILE), ctrl);
                }
            )+
            if FULL % 16 == tile_owner && tid < G20_DIM % TILE {
                *buf.add(G20_NORM + tid + FULL * TILE) =
                    g20_value((tail * inv) * *norm.add(tid + FULL * TILE), ctrl);
            }
        }};
    }
    normalize_tiles!(
        0 => v0, 1 => v1, 2 => v2, 3 => v3, 4 => v4, 5 => v5,
        6 => v6, 7 => v7, 8 => v8, 9 => v9, 10 => v10, 11 => v11,
        12 => v12, 13 => v13, 14 => v14, 15 => v15, 16 => v16, 17 => v17,
        18 => v18, 19 => v19, 20 => v20, 21 => v21,
    );
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_qkv(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    let row = (global_index() / 16) as usize;
    let lane = (_thread_idx_x() & 15) as usize;
    if row >= G20_Q + 2 * G20_KV {
        return;
    }
    let (base, index) = if row < G20_Q {
        (1, row)
    } else if row < G20_Q + G20_KV {
        (3, row - G20_Q)
    } else {
        (5, row - G20_Q - G20_KV)
    };
    let weight = g20_offset(w, plan, layer, base).add(index * (G20_DIM / 32 * 34));
    let ans = g20_qdot(weight, buf.add(G20_NORM), G20_DIM, lane);
    if lane == 0 {
        let bias = g20_offset(w, plan, layer, base + 1) as *const f32;
        *buf.add(G20_QKV + row) = g20_value(ans + *bias.add(index), ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_kv(
    _w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    _plan: *const u64,
    rope: *const f32,
    layer: u32,
) {
    g20_kv_apply(buf, buf.add(G20_CACHE), ctrl, rope, layer, *ctrl as usize);
}

#[inline(always)]
unsafe fn g20_kv_apply(
    buf: *mut f32, cache: *mut f32, ctrl: *mut u32, rope: *const f32,
    layer: u32, position: usize,
) {
    let pair = global_index() as usize;
    if pair >= (G20_Q + G20_KV) / 2 {
        return;
    }
    let within = pair & 31;
    let i = (pair / 32) * 64 + within;
    let c = *rope.add(position * 64 + 2 * within);
    let s = *rope.add(position * 64 + 2 * within + 1);
    let a = *buf.add(G20_QKV + i);
    let b = *buf.add(G20_QKV + i + 32);
    let x = g20_value(a * c - b * s, ctrl);
    let y = g20_value(b * c + a * s, ctrl);
    if i < G20_Q {
        *buf.add(G20_QKV + i) = x;
        *buf.add(G20_QKV + i + 32) = y;
    } else {
        let k = i - G20_Q;
        let base = (layer as usize * 2 * G20_CTX + position) * G20_KV;
        let value = G20_QKV + G20_Q + G20_KV + k;
        *cache.add(base + k) = x;
        *cache.add(base + k + 32) = y;
        *cache.add(base + G20_CTX * G20_KV + k) = *buf.add(value);
        *cache.add(base + G20_CTX * G20_KV + k + 32) = *buf.add(value + 32);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_attention(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    g20_attention_apply(w, buf, buf.add(G20_CACHE), ctrl, plan, layer, *ctrl as usize);
}

#[inline(always)]
unsafe fn g20_attention_apply(
    w: *const u8, buf: *mut f32, cache: *const f32, ctrl: *mut u32,
    plan: *const u64, layer: u32, position: usize,
) {
    let h = _block_idx_x() as usize;
    let t = _thread_idx_x() as usize;
    let start = if layer & 1 == 0 {
        (position + 1).saturating_sub(128)
    } else {
        0
    };
    let count = position - start + 1;
    let sink = g20_value(*(g20_offset(w, plan, layer, 7) as *const f32).add(h), ctrl);
    let key = cache.add(((layer as usize * 2 * G20_CTX + start) * G20_KV) + (h / 8) * 64);
    let q = buf.add(G20_QKV + h * 64);
    let mut max = sink;
    let mut p = t;
    while p < count {
        let mut score = 0.0;
        let k = key.add(p * G20_KV);
        for d in 0..64 {
            score += *q.add(d) * *k.add(d);
        }
        let score = g20_value(score * 0.125, ctrl);
        max = ptx_max(max, score);
        attention_store(p as u32, score);
        p += 128;
    }
    let max = block_max(max);
    block_sync();
    let mut sum = if t == 0 { fast_exp(sink - max) } else { 0.0 };
    p = t;
    while p < count {
        let probability = fast_exp(attention_load(p as u32) - max);
        attention_store(p as u32, probability);
        sum += probability;
        p += 128;
    }
    let inv = 1.0 / block_sum(sum);
    if t < 64 {
        let v = key.add(G20_CTX * G20_KV + t);
        let mut result = 0.0;
        for j in 0..count {
            result += attention_load(j as u32) * *v.add(j * G20_KV);
        }
        *buf.add(G20_ATTN + h * 64 + t) = g20_value(result * inv, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_output(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    let row = (global_index() / 16) as usize;
    let lane = (_thread_idx_x() & 15) as usize;
    if row >= G20_DIM {
        return;
    }
    let weight = g20_offset(w, plan, layer, 8).add(row * (G20_Q / 32 * 34));
    let ans = g20_qdot(weight, buf.add(G20_ATTN), G20_Q, lane);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, 9) as *const f32).add(row);
        *buf.add(row) = g20_value(*buf.add(row) + (ans + bias), ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_router_scores(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    g20_router_scores_apply(w, buf, ctrl, plan, layer);
}

#[inline(always)]
unsafe fn g20_router_scores_apply(w: *const u8, buf: *mut f32, ctrl: *mut u32, plan: *const u64, layer: u32) {
    // One full warp per expert. All admitted host launches cover the
    // 32 scores exactly; the guard is uniform within a warp.
    let t = global_index() as usize;
    let lane = t & 31;
    let id = t / 32;
    if id >= G20_EXPERTS {
        return;
    }
    let weight = (g20_offset(w, plan, layer, 11) as *const f32).add(id * G20_DIM);
    let x = buf.add(G20_NORM);
    let mut sum = 0.0;
    for i in (lane..G20_DIM).step_by(32) {
        sum += *weight.add(i) * *x.add(i);
    }
    let sum = warp_sum(sum);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, 12) as *const f32).add(id);
        *buf.add(G20_ROUTE + id) = g20_value(sum + bias, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_router_select(
    _w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    _plan: *const u64,
    _rope: *const f32,
    _layer: u32,
) {
    g20_router_select_apply(buf, ctrl);
}

#[inline(always)]
unsafe fn g20_router_select_apply(buf: *mut f32, ctrl: *mut u32) {
    // The same-stream graph orders this after all score producers. Keep
    // the original lowest-ID tie break and normalization order.
    if global_index() != 0 {
        return;
    }
    let score = buf.add(G20_ROUTE);
    let mut used = 0u32;
    let mut total = 0.0;
    let mut max = 0.0;
    for slot in 0..4 {
        let mut best = f32::NEG_INFINITY;
        let mut found = 0;
        for id in 0..G20_EXPERTS {
            let x = *score.add(id);
            if used & (1 << id) == 0 && x > best {
                found = id;
                best = x;
            }
        }
        if slot == 0 {
            max = best;
        }
        used |= 1 << found;
        *ctrl.add(3 + slot) = found as u32;
        let s = fast_exp(best - max);
        *score.add(G20_EXPERTS + slot) = s;
        total += s;
    }
    for i in 0..4 {
        *score.add(G20_EXPERTS + i) /= total;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_gateup(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    // Keep separate CTAs for the two matrices rather than issuing both
    // streams of weight loads in every warp. Gate and up use the same
    // original dot-product and bias order.
    let job = (global_index() / 32) as usize;
    if job >= 8 * G20_DIM {
        return;
    }
    let is_up = job >= 4 * G20_DIM;
    let row = job % (4 * G20_DIM);
    let lane = (_thread_idx_x() & 31) as usize;
    let slot = row / G20_DIM;
    let r = row % G20_DIM;
    let expert = *ctrl.add(3 + slot) as usize;
    let offset = expert * G20_DIM + r;
    let field = if is_up { 15 } else { 13 };
    let weight = g20_offset(w, plan, layer, field).add(offset * G20_MX_ROW);
    let x = buf.add(G20_NORM);
    let mut sum = 0.0;
    for i in 0..G20_DIM / 32 {
        sum += g20_mx_weight(weight.add(i * 17), lane) * *x.add(i * 32 + lane);
    }
    let sum = warp_sum(sum);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, field + 1) as *const f32).add(offset);
        // Down has not begun. Its scratch can hold the up projection until
        // this layer's activation stage has consumed both results.
        let target = if is_up { G20_DOWN } else { G20_ACT };
        *buf.add(target + row) = g20_value(sum + bias, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_down(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    let row = (global_index() / 32) as usize;
    if row >= 4 * G20_DIM {
        return;
    }
    let lane = (_thread_idx_x() & 31) as usize;
    let slot = row / G20_DIM;
    let r = row % G20_DIM;
    let expert = *ctrl.add(3 + slot) as usize;
    let offset = expert * G20_DIM + r;
    let weight = g20_offset(w, plan, layer, 17).add(offset * G20_MX_ROW);
    let x = buf.add(G20_ACT + slot * G20_DIM);
    let mut sum = 0.0;
    for i in 0..G20_DIM / 32 {
        sum += g20_mx_weight(weight.add(i * 17), lane) * *x.add(i * 32 + lane);
    }
    let sum = warp_sum(sum);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, 18) as *const f32).add(offset);
        *buf.add(G20_DOWN + row) = g20_value(sum + bias, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_mix(
    _w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    _plan: *const u64,
    _rope: *const f32,
    phase: u32,
) {
    g20_mix_apply(buf, ctrl, phase);
}

#[inline(always)]
unsafe fn g20_mix_apply(buf: *mut f32, ctrl: *mut u32, phase: u32) {
    let i = global_index() as usize;
    // The private graph first uses this pointwise entry to consume the
    // two projections, then uses its original residual mode after down.
    if phase >= G20_LAYERS as u32 {
        if phase >= 2 * G20_LAYERS as u32 {
            if i == 0 {
                let _ = g20_value(f32::NAN, ctrl);
            }
        } else if i < 4 * G20_DIM {
            let g = (*buf.add(G20_ACT + i)).min(7.0);
            let u = (*buf.add(G20_DOWN + i)).clamp(-7.0, 7.0);
            *buf.add(G20_ACT + i) =
                g20_value((g / (1.0 + fast_exp(-1.702 * g))) * (1.0 + u), ctrl);
        }
        return;
    }
    if i < G20_DIM {
        let mut x = *buf.add(i);
        for s in 0..4 {
            x += *buf.add(G20_DOWN + s * G20_DIM + i) * *buf.add(G20_ROUTE + 32 + s);
        }
        *buf.add(i) = g20_value(x, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_vocab(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    _layer: u32,
) {
    let row = (global_index() / 16) as usize;
    let lane = (_thread_idx_x() & 15) as usize;
    if row >= G20_VOCAB {
        return;
    }
    let weight = g20_offset(w, plan, 24, 1).add(row * (G20_DIM / 32 * 34));
    let ans = g20_qdot(weight, buf.add(G20_NORM), G20_DIM, lane);
    if lane == 0 {
        *buf.add(G20_LOGITS + row) = g20_value(ans, ctrl);
    }
}

// The pick passes use this scratch only after the vocabulary projection ends.
// Its 1024 words can hold the 720 packed words plus the activation scale.
const G20_PACKED: usize = G20_DIM / 4;
const _: () = assert!(G20_DIM.is_multiple_of(64) && G20_PACKED < 1024);

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_vocab_pack(
    _w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    _plan: *const u64,
    _rope: *const f32,
    _layer: u32,
) {
    let thread = _thread_idx_x() as usize;
    let step = _block_dim_x() as usize;
    let norm = buf.add(G20_NORM);
    let mut peak = 0.0;
    for i in (thread..G20_DIM).step_by(step) {
        peak = ptx_max(peak, g20_value(*norm.add(i), ctrl).abs());
    }
    // One symmetric scale for the entire activation vector, not one per
    // weight block. This approximation is isolated to the output head.
    let peak = block_max(peak);
    let packed = buf.add(G20_PICK).cast::<u32>();
    if thread == 0 {
        *packed.add(G20_PACKED) = peak.to_bits();
    }
    for word in (thread..G20_PACKED).step_by(step) {
        let mut bytes = 0u32;
        if peak > 0.0 {
            for byte in 0..4 {
                let x = g20_value(*norm.add(4 * word + byte), ctrl);
                let q = round_i32((x / peak) * 127.0).clamp(-127, 127);
                bytes |= u32::from(q as u8) << (8 * byte);
            }
        }
        *packed.add(word) = bytes;
    }
}

#[inline(always)]
unsafe fn signed_byte_dot(a: u32, b: u32) -> i32 {
    let dot;
    asm!("dp4a.s32.s32 {d}, {a}, {b}, 0;", d = out(reg32) dot,
        a = in(reg32) a, b = in(reg32) b);
    dot
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_vocab_int8(
    w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    _layer: u32,
) {
    // Sixteen lanes cover a pair of Q8_0 blocks consecutively, four
    // weights per lane. The host's fixed geometry fills complete warps.
    let row = (global_index() / 16) as usize;
    let lane = (_thread_idx_x() & 15) as usize;
    let weights = g20_offset(w, plan, G20_LAYERS as u32, 1)
        .add(row * (G20_DIM / 32 * 34) + (lane / 8) * 34);
    let packed = buf.add(G20_PICK).cast::<u32>();
    let mut sum = 0.0;
    for pair in 0..G20_DIM / 64 {
        let block = weights.add(pair * 68);
        let w = block.add(2 + (lane & 7) * 4).cast::<u16>();
        let w = u32::from(u16::from_le(*w)) | (u32::from(u16::from_le(*w.add(1))) << 16);
        let scale = f16_to_f32(u16::from_le(*block.cast::<u16>()));
        sum += scale * signed_byte_dot(w, *packed.add(pair * 16 + lane)) as f32;
    }
    let sum = half_warp_sum(sum);
    if lane == 0 {
        let peak = f32::from_bits(*packed.add(G20_PACKED));
        let logit = (sum * (1.0 / 127.0)) * peak;
        *buf.add(G20_LOGITS + row) = g20_value(logit, ctrl);
    }
}

#[inline(always)]
unsafe fn g20_pick_warp(mut best: f32, mut id: u32) -> (f32, u32) {
    for delta in [16, 8, 4, 2, 1] {
        let score = shfl_down(best, delta, 31);
        let token = shfl_down(f32::from_bits(id), delta, 31).to_bits();
        if score > best || (score == best && token < id) {
            best = score;
            id = token;
        }
    }
    (best, id)
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_pick(
    _w: *const u8,
    buf: *mut f32,
    ctrl: *mut u32,
    _plan: *const u64,
    _rope: *const f32,
    stage: u32,
) {
    let t = _thread_idx_x() as usize;
    let group = _block_idx_x() as usize;
    let lane = t & 31;
    let warp = t / 32;
    let mut best = f32::NEG_INFINITY;
    let mut id = u32::MAX;
    if stage == 0 {
        for i in (group * 128 + t..G20_VOCAB).step_by(512 * 128) {
            let score = *buf.add(G20_LOGITS + i);
            if score > best || (score == best && i < id as usize) {
                best = score;
                id = i as u32;
            }
        }
    } else {
        for i in (t..512).step_by(128) {
            let score = *buf.add(G20_PICK + 2 * i);
            let token = (*buf.add(G20_PICK + 2 * i + 1)).to_bits();
            if score > best || (score == best && token < id) {
                best = score;
                id = token;
            }
        }
    }
    let (best, id) = g20_pick_warp(best, id);
    if lane == 0 {
        shared_store(2 * warp as u32, best);
        shared_store(2 * warp as u32 + 1, f32::from_bits(id));
    }
    block_sync();
    if warp == 0 {
        let x = if lane < 4 {
            shared_load(2 * lane as u32)
        } else {
            f32::NEG_INFINITY
        };
        let i = if lane < 4 {
            shared_load(2 * lane as u32 + 1).to_bits()
        } else {
            u32::MAX
        };
        let (x, i) = g20_pick_warp(x, i);
        if lane == 0 {
            if stage == 0 {
                *buf.add(G20_PICK + group * 2) = x;
                *buf.add(G20_PICK + group * 2 + 1) = f32::from_bits(i);
            } else {
                *ctrl.add(2) = i;
            }
        }
    }
}


// 16-position layer tile: one shared KV cache, disjoint Q/attention/expert
// records and a bounded same-expert plan.
const LAYER_B: usize = 16;
const LAYER_TAIL: usize = 8;
const LAYER_STRIDE: usize = G20_LOGITS + 7;
const LAYER_HIDDEN: usize = LAYER_B * LAYER_STRIDE;
const LAYER_CTL: usize = LAYER_HIDDEN + LAYER_B * G20_DIM;
const LAYER_LIST: usize = LAYER_CTL + 2;
const LAYER_GROUPS: usize = (4 * LAYER_B + G20_EXPERTS) / 2;
const LAYER_REQUEST: usize = LAYER_LIST + 3 * LAYER_GROUPS;
const LAYER_FAILURE: usize = LAYER_REQUEST + 1;
const _: () = assert!(G20_DIM.is_multiple_of(4));

#[inline(always)]
unsafe fn g20_layer_attention_record(batch: *mut f32, arg: u32) -> Option<(*mut f32, usize, u32)> {
    let token = _block_idx_y() as usize;
    let width = (arg >> 8) as usize;
    let layer = arg & 255;
    let start = *batch.add(LAYER_REQUEST).cast::<u32>() as usize;
    if !matches!(width, LAYER_TAIL | LAYER_B) || token >= width
        || layer >= G20_LAYERS as u32 || start > G20_CTX - width {
        return None;
    }
    Some((batch.add(token * LAYER_STRIDE), start + token, layer))
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_kv_grid(
    _w: *const u8, buf: *mut f32, rope: *const f32, _plan: *const u64,
    batch: *mut f32, arg: u32,
) {
    // Each Y row appends a distinct cache position and rotates only its own Q.
    if let Some((record, position, layer)) = g20_layer_attention_record(batch, arg) {
        g20_kv_apply(
            record, buf.add(G20_CACHE), record.add(G20_LOGITS).cast(), rope, layer, position,
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_attention_grid(
    w: *const u8, buf: *mut f32, _ctrl: *mut u32, plan: *const u64,
    batch: *mut f32, arg: u32,
) {
    // The preceding same-stream KV launch has committed every row. This
    // query can still see only its prefix through its own position, even
    // when later keys in the tile are already present. Shared softmax
    // storage is per block, not per tile.
    if let Some((record, position, layer)) = g20_layer_attention_record(batch, arg) {
        g20_attention_apply(
            w, record, buf.add(G20_CACHE), record.add(G20_LOGITS).cast(), plan, layer, position,
        );
    }
}


#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_plan(
    _w: *const u8, _buf: *mut f32, _ctrl: *mut u32, _plan: *const u64,
    batch: *mut u32, count: u32,
) {
    // The host launches exactly one 32-lane warp. Each lane owns one
    // expert and retains its matching slots in original token/rank order.
    let expert = _thread_idx_x();
    let ctl = batch.add(LAYER_CTL);
    if count == 0 || count as usize > LAYER_B {
        if expert == 0 {
            *ctl = 0;
            *ctl.add(1) = 1;
        }
        return;
    }
    const _: () = assert!(G20_EXPERTS == 32 && LAYER_B * 4 <= 64);
    let mut matches = 0u64;
    for slot in 0..count * 4 {
        let id = *batch.add((slot as usize / 4) * LAYER_STRIDE + G20_LOGITS + 3 + slot as usize % 4);
        if id == expert {
            matches |= 1u64 << slot;
        }
    }
    let covered = matches.count_ones();
    let pairs = covered.div_ceil(2);
    // The two packed integer totals fit independently: no carry can
    // cross the low byte because at most 64 slots are represented.
    let mut prefix = (covered << 8) | pairs;
    for distance in [1, 2, 4, 8, 16] {
        let previous = shfl_index(f32::from_bits(prefix), expert.saturating_sub(distance)).to_bits();
        if expert >= distance {
            prefix += previous;
        }
    }
    let total = shfl_index(f32::from_bits(prefix), 31).to_bits();
    let jobs = total & 255;
    if total >> 8 != count * 4 || jobs as usize > LAYER_GROUPS {
        if expert == 0 {
            *ctl = 0;
            *ctl.add(1) = 1;
        }
        return;
    }
    let mut job = (prefix & 255) - pairs;
    while matches != 0 {
        let a = matches.trailing_zeros();
        matches &= matches - 1;
        let b = if matches == 0 {
            u32::MAX
        } else {
            let slot = matches.trailing_zeros();
            matches &= matches - 1;
            slot
        };
        let group = batch.add(LAYER_LIST + 3 * job as usize);
        *group = expert;
        *group.add(1) = a;
        *group.add(2) = b;
        job += 1;
    }
    if expert == 0 {
        *ctl = jobs;
        *ctl.add(1) = 0;
    }
}


#[inline(always)]
unsafe fn g20_layer_dot<const PAIR: bool>(
    weights: *const u8, x: [*const f32; 2], lane: usize,
) -> [f32; 2] {
    let mut a = 0.0f32;
    let mut b = 0.0f32;
    for i in 0..G20_DIM / 32 {
        let weight = g20_mx_weight(weights.add(i * 17), lane);
        a += weight * *x[0].add(i * 32 + lane);
        if PAIR { b += weight * *x[1].add(i * 32 + lane); }
    }
    [warp_sum(a), if PAIR { warp_sum(b) } else { 0.0 }]
}

#[inline(always)]
unsafe fn g20_layer_projection2<const DOWN: bool>(
    w: *const u8, plan: *const u64, batch: *mut f32, layer: u32,
) {
    let job = global_index() as usize / 32;
    let count = *batch.add(LAYER_CTL).cast::<u32>() as usize;
    if count > LAYER_GROUPS { return; }
    let side = job / (LAYER_GROUPS * G20_DIM);
    let group = (job / G20_DIM) % LAYER_GROUPS;
    if group >= count { return; } // 2880 rows align the record to whole warps and CTAs.
    let list = batch.add(LAYER_LIST + group * 3).cast::<u32>();
    let expert = *list as usize;
    let a = *list.add(1);
    let b = *list.add(2);
    // The planner emits each original token/rank exactly once. Both dot
    // products keep the ordinary per-lane accumulation and warp sum.
    let slots = [a, if b == u32::MAX { a } else { b }];
    let mut x = [core::ptr::null(); 2];
    let mut outs = [core::ptr::null_mut(); 2];
    let mut ctrls = [core::ptr::null_mut(); 2];
    let row = job % G20_DIM;
    let target = if DOWN || side != 0 { G20_DOWN } else { G20_ACT };
    for j in 0..2 {
        let slot = slots[j] as usize;
        let s = slot % 4;
        let p = batch.add((slot / 4) * LAYER_STRIDE);
        x[j] = p.add(if DOWN { G20_ACT + s * G20_DIM } else { G20_NORM });
        outs[j] = p.add(target + s * G20_DIM + row);
        ctrls[j] = p.add(G20_LOGITS).cast::<u32>();
    }
    let field = if DOWN { 17 } else if side != 0 { 15 } else { 13 };
    let offset = expert * G20_DIM + row;
    let weights = g20_offset(w, plan, layer, field).add(offset * G20_MX_ROW);
    let lane = (_thread_idx_x() & 31) as usize;
    // Every CTA covers a whole group or a subset of its aligned rows.
    // A singleton never needs the other accumulation or warp reduction.
    let dots = if b == u32::MAX {
        g20_layer_dot::<false>(weights, x, lane)
    } else {
        g20_layer_dot::<true>(weights, x, lane)
    };
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, field + 1) as *const f32).add(offset);
        *outs[0] = g20_value(dots[0] + bias, ctrls[0]);
        if b != u32::MAX { *outs[1] = g20_value(dots[1] + bias, ctrls[1]); }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_gate2(
    w: *const u8, _buf: *mut f32, _ctrl: *mut u32, plan: *const u64,
    batch: *mut f32, layer: u32,
) {
    g20_layer_projection2::<false>(w, plan, batch, layer);
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_down2(
    w: *const u8, _buf: *mut f32, _ctrl: *mut u32, plan: *const u64,
    batch: *mut f32, layer: u32,
) {
    g20_layer_projection2::<true>(w, plan, batch, layer);
}


#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_batch_advance(
    _w: *const u8, _buf: *mut f32, _ctrl: *mut u32, _plan: *const u64,
    batch: *mut f32, width: u32,
) {
    let i = global_index() as usize;
    let width = width as usize;
    if !matches!(width, LAYER_TAIL | LAYER_B) || i >= width * G20_DIM { return; }
    let token = i / G20_DIM;
    let slot = i % G20_DIM;
    let from = batch.add(token * LAYER_STRIDE);
    *batch.add(LAYER_HIDDEN + i) = *from.add(slot);
    if slot == 0 {
        let failed = *from.add(G20_LOGITS + 1).cast::<u32>() != 0
            || *batch.add(LAYER_CTL + 1).cast::<u32>() != 0;
        if failed {
            let flag = batch.add(LAYER_FAILURE) as u64;
            asm!("{{ .reg .u32 old; atom.global.or.b32 old, [{p}], 1; }}", p=in(reg64) flag);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_batch_report(
    _w: *const u8, _buf: *mut f32, ctrl: *mut u32, _plan: *const u64,
    batch: *mut f32, width: u32,
) {
    if global_index() != 0 { return; }
    if !matches!(width as usize, LAYER_TAIL | LAYER_B) {
        *ctrl.add(1) = 1;
        return;
    }
    *ctrl = *batch.add(LAYER_REQUEST).cast::<u32>() + width;
    *ctrl.add(1) = *batch.add(LAYER_FAILURE).cast::<u32>();
}

// Share each Q8 block decode without changing either input's FP32 sum.
#[inline(always)]
unsafe fn g20_qdot_pair<const COLS: usize>(w: *const u8, x0: *const f32, x1: *const f32, lane: usize) -> (f32, f32) {
    let mut sum0 = 0.0;
    let mut sum1 = 0.0;
    for b in 0..COLS / 32 {
        let block = w.add(b * 34);
        let s = f16_to_f32(u16::from_le(*block.cast::<u16>()));
        let a = *block.add(2 + lane) as i8 as f32;
        let c = *block.add(18 + lane) as i8 as f32;
        let j = b * 32 + lane;
        sum0 += s * (a * *x0.add(j) + c * *x0.add(j + 16));
        sum1 += s * (a * *x1.add(j) + c * *x1.add(j + 16));
    }
    (half_warp_sum(sum0), half_warp_sum(sum1))
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_qkv_pair(
    w: *const u8, _buf: *mut f32, _ctrl: *mut u32, plan: *const u64,
    batch: *mut f32, arg: u32,
) {
    let row = (global_index() / 16) as usize;
    let lane = (_thread_idx_x() & 15) as usize;
    if row >= G20_Q + 2 * G20_KV { return; }
    let (field, index) = if row < G20_Q {
        (1, row)
    } else if row < G20_Q + G20_KV {
        (3, row - G20_Q)
    } else {
        (5, row - G20_Q - G20_KV)
    };
    // The host encodes the model layer in the low byte and the even record above it.
    let layer = arg & 255;
    let input = (arg >> 8) as usize;
    if input >= LAYER_B - 1 || !input.is_multiple_of(2) || layer >= G20_LAYERS as u32 {
        return;
    }
    let b0 = batch.add(input * LAYER_STRIDE);
    let b1 = b0.add(LAYER_STRIDE);
    let weight = g20_offset(w, plan, layer, field).add(index * (G20_DIM / 32 * 34));
    let (a, b) = g20_qdot_pair::<G20_DIM>(weight, b0.add(G20_NORM), b1.add(G20_NORM), lane);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, field + 1) as *const f32).add(index);
        *b0.add(G20_QKV + row) = g20_value(a + bias, b0.add(G20_LOGITS).cast());
        *b1.add(G20_QKV + row) = g20_value(b + bias, b1.add(G20_LOGITS).cast());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_qkv_seed(
    _w: *const u8, _buf: *mut f32, _ctrl: *mut u32, _plan: *const u64,
    batch: *mut f32, width: u32,
) {
    let i = global_index() as usize;
    let width = width as usize;
    if !matches!(width, LAYER_TAIL | LAYER_B) || i >= width * G20_DIM { return; }
    let token = i / G20_DIM;
    let column = i % G20_DIM;
    let rec = batch.add(token * LAYER_STRIDE);
    *rec.add(column) = *batch.add(LAYER_HIDDEN + i);
    if column == 0 {
        *rec.add(G20_LOGITS + 1).cast::<u32>() = 0;
    }
}

// Reuse a Q8 row for two independent attention output projections.
#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_output_pair(
    w: *const u8, _buf: *mut f32, _ctrl: *mut u32, plan: *const u64,
    batch: *mut f32, arg: u32,
) {
    let row = (global_index() / 16) as usize;
    let lane = (_thread_idx_x() & 15) as usize;
    let layer = arg & 255;
    let input = (arg >> 8) as usize;
    if row >= G20_DIM || input >= LAYER_B - 1 || !input.is_multiple_of(2)
        || layer >= G20_LAYERS as u32 {
        return;
    }
    let b0 = batch.add(input * LAYER_STRIDE);
    let b1 = b0.add(LAYER_STRIDE);
    let weight = g20_offset(w, plan, layer, 8).add(row * (G20_Q / 32 * 34));
    let (a, b) = g20_qdot_pair::<G20_Q>(weight, b0.add(G20_ATTN), b1.add(G20_ATTN), lane);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, 9) as *const f32).add(row);
        *b0.add(row) = g20_value(*b0.add(row) + (a + bias), b0.add(G20_LOGITS).cast());
        *b1.add(row) = g20_value(*b1.add(row) + (b + bias), b1.add(G20_LOGITS).cast());
    }
}


#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_norm_grid(
    w: *const u8, _buf: *mut f32, _ctrl: *mut u32, plan: *const u64,
    batch: *mut f32, layer: u32,
) {
    let token = _block_idx_y() as usize;
    if token >= LAYER_B || layer >= 2 * G20_LAYERS as u32 { return; }
    let record = batch.add(token * LAYER_STRIDE);
    g20_norm_apply(w, record, record.add(G20_LOGITS).cast(), plan, layer);
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_scores_grid(
    w: *const u8, _buf: *mut f32, _ctrl: *mut u32, plan: *const u64,
    batch: *mut f32, layer: u32,
) {
    let token = _block_idx_y() as usize;
    if token >= LAYER_B || layer >= G20_LAYERS as u32 { return; }
    let record = batch.add(token * LAYER_STRIDE);
    g20_router_scores_apply(w, record, record.add(G20_LOGITS).cast(), plan, layer);
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_select_grid(
    _w: *const u8, _buf: *mut f32, _ctrl: *mut u32, _plan: *const u64,
    batch: *mut f32, _layer: u32,
) {
    let token = _block_idx_y() as usize;
    if token >= LAYER_B { return; }
    let record = batch.add(token * LAYER_STRIDE);
    g20_router_select_apply(record, record.add(G20_LOGITS).cast());
}


#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_layer_mix_grid(
    _w: *const u8, _buf: *mut f32, _ctrl: *mut u32, _plan: *const u64,
    batch: *mut f32, phase: u32,
) {
    let token = _block_idx_y() as usize;
    if token >= LAYER_B { return; }
    let record = batch.add(token * LAYER_STRIDE);
    g20_mix_apply(record, record.add(G20_LOGITS).cast(), phase);
}
