//! Opt-in INT8 expert projections for the hosted GPT-OSS 20B CUDA graph.
//! The resident expert tiles are repacked only for this backend. The default
//! graph never references these kernels or reads these tile layouts.
use super::{
    G20_ACT, G20_DIM, G20_DOWN, G20_EXPERTS, G20_KV, G20_NORM, G20_Q, G20_QKV,
    _block_dim_x, _block_idx_x, _thread_idx_x, asm, attention_load, attention_store,
    block_sync, fast_exp, g20_offset, g20_value, global_index, ptx_div, round_i32,
    shfl_down, signed_byte_dot, warp_max,
};

const G20_MX_BLOCKS: usize = G20_DIM / 32;
const G20_MX_TILE_ROWS: usize = 16;
const G20_MX_TILE_BLOCKS: usize = G20_MX_TILE_ROWS * G20_MX_BLOCKS;
const G20_MX_TILE_PAYLOAD: usize = 16 * G20_MX_TILE_BLOCKS;
const G20_MX_TILE_BYTES: usize = 17 * G20_MX_TILE_BLOCKS;
const G20_MX_MATRIX_TILES: usize = G20_EXPERTS * G20_DIM / G20_MX_TILE_ROWS;
const _: () = assert!(G20_DIM.is_multiple_of(G20_MX_TILE_ROWS));
const _: () = assert!(G20_MX_TILE_BYTES.is_multiple_of(32));

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_expert_repack(
    w: *mut u8,
    _buf: *mut f32,
    ctrl: *mut u32,
    plan: *const u64,
    _rope: *const f32,
    layer: u32,
) {
    // Each CTA owns one disjoint tile. Preserve all bytes in block-local
    // scratch before rewriting the tile, with no second VRAM weight buffer.
    let group = _block_idx_x() as usize;
    let field = group / G20_MX_MATRIX_TILES;
    if field >= 3 {
        return;
    }
    let tile_index = group % G20_MX_MATRIX_TILES;
    let matrix = g20_offset(w, plan, layer, 13 + 2 * field).cast_mut();
    let tile = matrix.add(tile_index * G20_MX_TILE_BYTES);
    let words = tile.cast::<u32>();
    let tid = _thread_idx_x() as usize;
    let threads = _block_dim_x() as usize;
    for i in (tid..G20_MX_TILE_BYTES / 4).step_by(threads) {
        attention_store(i as u32, f32::from_bits(*words.add(i)));
    }
    block_sync();

    // Transpose 16 neighboring rows within each block position. The
    // contiguous packed payload is followed by the same exponent bytes.
    for i in (tid..G20_MX_TILE_PAYLOAD / 4).step_by(threads) {
        let slot = i / 4;
        let src_block = (slot % G20_MX_TILE_ROWS) * G20_MX_BLOCKS + slot / G20_MX_TILE_ROWS;
        let src = src_block * 17 + 1 + (i & 3) * 4;
        let lo = attention_load((src / 4) as u32).to_bits();
        let bits = (src & 3) * 8;
        let value = if bits == 0 {
            lo
        } else {
            // The unaligned four-byte payload is fully inside the tile.
            let hi = attention_load((src / 4 + 1) as u32).to_bits();
            (lo >> bits) | (hi << (32 - bits))
        };
        *words.add(i) = value;
    }
    for slot in (tid..G20_MX_TILE_BLOCKS).step_by(threads) {
        let src_block = (slot % G20_MX_TILE_ROWS) * G20_MX_BLOCKS + slot / G20_MX_TILE_ROWS;
        let src = src_block * 17;
        let word = attention_load((src / 4) as u32).to_bits();
        let e = (word >> ((src & 3) * 8)) as u8;
        if e >= 253 {
            let _ = g20_value(f32::NAN, ctrl);
        }
        *tile.add(G20_MX_TILE_PAYLOAD + slot) = e;
    }
}

#[inline(always)]
unsafe fn g20_mx_tile(matrix: *const u8, row: usize) -> *const u8 {
    matrix.add((row / G20_MX_TILE_ROWS) * G20_MX_TILE_BYTES)
}

const G20_EXPERT_PACKED_WORDS: usize = G20_DIM;
const _: () = assert!(G20_EXPERT_PACKED_WORDS + G20_DIM/8 <= G20_Q + 2 * G20_KV);

#[inline(always)]
unsafe fn unpack_mxfp4_values(code: u32) -> u32 {
    let sel = (code & 0x7) | ((code >> 4) & 0x70)
        | ((code >> 8) & 0x700) | ((code >> 12) & 0x7000);
    let pos: u32;
    let neg: u32;
    asm!("prmt.b32 {o}, {l}, {h}, {s};",
        o = out(reg32) pos, l = in(reg32) 0x0302_0100u32,
        h = in(reg32) 0x0c08_0604u32, s = in(reg32) sel,
        options(pure, nomem, nostack));
    asm!("prmt.b32 {o}, {l}, {h}, {s};",
        o = out(reg32) neg, l = in(reg32) 0xfdfe_ff00u32,
        h = in(reg32) 0xf4f8_fafcu32, s = in(reg32) sel,
        options(pure, nomem, nostack));
    let sign = ((code & 0x0808_0808) >> 3) * 255;
    (pos & !sign) | (neg & sign)
}

#[inline(always)]
unsafe fn expert_int8_dot(
    w: *const u8, row: usize, x: *const u32, lane: usize, scales: *const f32,
) -> f32 {
    let mut acc = 0.0f32;
    let group = lane & 3;
    let tile = g20_mx_tile(w, row);
    let local_row = row % G20_MX_TILE_ROWS;
    for pair in 0..G20_DIM / 64 {
        let which = lane / 4;
        let slot = (2 * pair + which) * G20_MX_TILE_ROWS + local_row;
        let exponent = *tile.add(G20_MX_TILE_PAYLOAD + slot);
        let packed = u32::from_le(*tile.add(slot * 16 + 4 * group).cast::<u32>());
        let id = pair * 16 + which * 8 + group;
        let lo = signed_byte_dot(unpack_mxfp4_values(packed), *x.add(id));
        let hi = unpack_mxfp4_values(packed >> 4);
        let dot: i32;
        asm!("dp4a.s32.s32 {d}, {a}, {b}, {c};",
            d = out(reg32) dot, a = in(reg32) hi,
            b = in(reg32) *x.add(id + 4), c = in(reg32) lo);
        let s = f32::from_bits(if exponent == 0 { 1 << 22 } else { u32::from(exponent) << 23 });
        acc += (s * *scales.add(2 * pair + which)) * dot as f32;
    }
    acc += shfl_down(acc, 4, 0x1807);
    acc += shfl_down(acc, 2, 0x1807);
    acc += shfl_down(acc, 1, 0x1807);
    acc * 0.5
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_int8_expert_gateup(
    w: *const u8, buf: *mut f32, ctrl: *mut u32,
    plan: *const u64, _rope: *const f32, layer: u32,
) {
    let job = global_index() / 8;
    if job >= 8 * G20_DIM { return; }
    let is_up = job >= 4 * G20_DIM;
    let row = job % (4 * G20_DIM);
    let lane = (_thread_idx_x() & 7) as usize;
    let expert = *ctrl.add(3 + row / G20_DIM) as usize;
    let offset = expert * G20_DIM + row % G20_DIM;
    let field = if is_up { 15 } else { 13 };
    let weight = g20_offset(w, plan, layer, field);
    let x = buf.add(G20_QKV).cast::<u32>();
    let scales = x.add(G20_EXPERT_PACKED_WORDS).cast::<f32>();
    let dot = expert_int8_dot(weight, offset, x, lane, scales);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, field + 1) as *const f32).add(offset);
        let target = if is_up { G20_DOWN } else { G20_ACT };
        *buf.add(target + row) = g20_value(dot + bias, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_int8_expert_down(
    w: *const u8, buf: *mut f32, ctrl: *mut u32,
    plan: *const u64, _rope: *const f32, layer: u32,
) {
    let row = global_index() / 8;
    if row >= 4 * G20_DIM { return; }
    let slot = row / G20_DIM;
    let lane = (_thread_idx_x() & 7) as usize;
    let expert = *ctrl.add(3 + slot) as usize;
    let offset = expert * G20_DIM + row % G20_DIM;
    let weight = g20_offset(w, plan, layer, 17);
    let x = buf.add(G20_QKV).cast::<u32>();
    let scales = x.add(G20_EXPERT_PACKED_WORDS + slot * (G20_DIM / 32)).cast::<f32>();
    let dot = expert_int8_dot(weight, offset, x.add(slot * (G20_DIM / 4)), lane, scales);
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, 18) as *const f32).add(offset);
        *buf.add(G20_DOWN + row) = g20_value(dot + bias, ctrl);
    }
}

#[inline(always)]
unsafe fn expert_pack_scale32(v: f32, buf: *mut f32, i: usize) {
    let lane = (_thread_idx_x() & 31) as usize;
    let peak = warp_max(v.abs());
    let s = peak * (1.0 / 127.0);
    let q = if s > 0.0 {
        round_i32(ptx_div(v, s)).clamp(-127, 127) as u8
    } else { 0 };
    let bits = f32::from_bits(u32::from(q));
    let t1 = shfl_down(bits, 1, 31).to_bits();
    let t2 = shfl_down(bits, 2, 31).to_bits();
    let t3 = shfl_down(bits, 3, 31).to_bits();
    let scratch = buf.add(G20_QKV);
    if lane & 3 == 0 {
        *scratch.cast::<u32>().add(i / 4) =
            u32::from(q) | (t1 << 8) | (t2 << 16) | (t3 << 24);
    }
    if lane == 0 { *scratch.add(G20_EXPERT_PACKED_WORDS + i / 32) = s; }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_expert_act_pack(
    _w: *const u8, buf: *mut f32, ctrl: *mut u32,
    _plan: *const u64, _rope: *const f32, _layer: u32,
) {
    let i = global_index();
    if i >= 4 * G20_DIM { return; }
    let g = (*buf.add(G20_ACT + i)).min(7.0);
    let u = (*buf.add(G20_DOWN + i)).clamp(-7.0, 7.0);
    let v = g20_value((g / (1.0 + fast_exp(-1.702 * g))) * (1.0 + u), ctrl);
    expert_pack_scale32(v, buf, i);
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_int8_expert_pack_norm(
    _w: *const u8, buf: *mut f32, ctrl: *mut u32,
    _plan: *const u64, _rope: *const f32, _layer: u32,
) {
    // G20_DIM is divisible by 32, so every active subgroup is a full warp.
    let i = global_index();
    if i < G20_DIM {
        expert_pack_scale32(g20_value(*buf.add(G20_NORM + i), ctrl), buf, i);
    }
}
