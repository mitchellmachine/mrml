//! Optional tiled Q8_0 dense and vocabulary path for hosted GPT-OSS 20B.
//! Only the experimental full INT8 graph can read these rearranged weights.
use super::{
    G20_ACT, G20_ATTN, G20_DIM, G20_KV, G20_LAYERS, G20_LOGITS, G20_NORM,
    G20_PACKED, G20_PICK, G20_Q, G20_QKV, G20_VOCAB, _block_dim_x, _block_idx_x,
    _thread_idx_x, attention_load, attention_store, block_sync, f16_to_f32,
    g20_offset, g20_value, global_index, half_warp_sum, ptx_div, round_i32,
    shfl_down, signed_byte_dot, warp_max,
};

const DENSE_LANES: usize = 16;

const G20_QT_ROWS: usize = 8;
const QT_PAIR_BYTES: usize = G20_QT_ROWS * 68;
const G20_QT_Q_TILES: usize = G20_Q / G20_QT_ROWS;
const G20_QT_KV_TILES: usize = G20_KV / G20_QT_ROWS;
const G20_QT_O_TILES: usize = G20_DIM / G20_QT_ROWS;
const G20_QT_SCALES: usize = G20_Q / 4;
const _: () = assert!(G20_Q * 9 / 32 <= 4 * G20_DIM);

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_dense_repack(
    w: *mut u8, _buf: *mut f32, _ctrl: *mut u32,
    plan: *const u64, _rope: *const f32, layer: u32,
) {
    let job = _block_idx_x() as usize;
    let (field, tile, nb) = if layer == G20_LAYERS as u32 {
        if job >= G20_VOCAB / G20_QT_ROWS { return; }
        (1, job, G20_DIM / 32)
    } else if job < G20_QT_Q_TILES {
        (1, job, G20_DIM / 32)
    } else if job < G20_QT_Q_TILES + G20_QT_KV_TILES {
        (3, job - G20_QT_Q_TILES, G20_DIM / 32)
    } else if job < G20_QT_Q_TILES + 2 * G20_QT_KV_TILES {
        (5, job - G20_QT_Q_TILES - G20_QT_KV_TILES, G20_DIM / 32)
    } else {
        (8, job - G20_QT_Q_TILES - 2 * G20_QT_KV_TILES, G20_Q / 32)
    };
    if field == 8 && tile >= G20_QT_O_TILES { return; }
    let slots = nb * G20_QT_ROWS;
    let bytes = slots * 34;
    let dst = g20_offset(w, plan, layer, field).cast_mut().add(tile * bytes);
    let words = dst.cast::<u32>();
    let tid = _thread_idx_x() as usize;
    let step = _block_dim_x() as usize;
    for i in (tid..bytes / 4).step_by(step) {
        attention_store(i as u32, f32::from_bits(u32::from_le(*words.add(i))));
    }
    block_sync();
    for i in (tid..slots * 8).step_by(step) {
        let slot = i / 8;
        let src = ((slot % G20_QT_ROWS) * nb + slot / G20_QT_ROWS) * 34 + 2 + (i & 7) * 4;
        let a = attention_load((src / 4) as u32).to_bits();
        let word = if src & 2 == 0 { a } else {
            (a >> 16) | (attention_load((src / 4 + 1) as u32).to_bits() << 16)
        };
        let row = slot % G20_QT_ROWS;
        let b = slot / G20_QT_ROWS;
        let p = (b/2)*QT_PAIR_BYTES + (2*row+(b&1))*32 + (i&7)*4;
        *words.add(p/4) = word.to_le();
    }
    for slot in (tid..slots).step_by(step) {
        let row = slot % G20_QT_ROWS;
        let b = slot / G20_QT_ROWS;
        let src = (row * nb + b) * 34;
        let d = (attention_load((src / 4) as u32).to_bits() >> ((src & 2) * 8)) as u16;
        let p = (b/2)*QT_PAIR_BYTES + 64*G20_QT_ROWS + (2*row+(b&1))*2;
        *dst.add(p).cast::<u16>() = d.to_le();
    }
}

#[inline(always)]
unsafe fn g20_dense_pack_warp(v: f32, buf: *mut f32, i: usize) {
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
    let scratch = buf.add(G20_ACT);
    if lane & 3 == 0 {
        *scratch.cast::<u32>().add(i/4) =
            u32::from(q) | (t1 << 8) | (t2 << 16) | (t3 << 24);
    }
    if lane == 0 { *scratch.add(G20_QT_SCALES + i/32) = s; }
}
#[inline(always)]
unsafe fn q8_tiled_term(
    tile: *const u8, row: usize, pair: usize, lane: usize, packed: *const u32,
) -> (f32, i32) {
    let panel = tile.add(pair * QT_PAIR_BYTES);
    let slot = 2 * (row % G20_QT_ROWS) + lane / 8;
    let word = u32::from_le(*panel.add(slot * 32).cast::<u32>().add(lane & 7));
    let scale = u16::from_le(*panel.add(64 * G20_QT_ROWS + 2 * slot).cast::<u16>());
    (f16_to_f32(scale), signed_byte_dot(word, *packed.add(pair * DENSE_LANES + lane)))
}

#[inline(always)]
unsafe fn dense_tiled_dot(
    w: *const u8, row: usize, x: *const f32, cols: usize, lane: usize,
) -> f32 {
    let blocks = cols / 32;
    let tile = w.add(row / G20_QT_ROWS * blocks * G20_QT_ROWS * 34);
    let mut sum = 0.0;
    for pair in 0..blocks / 2 {
        let (weight_scale, dot) = q8_tiled_term(tile, row, pair, lane, x.cast::<u32>());
        let scale = weight_scale * *x.add(G20_QT_SCALES + 2 * pair + lane / 8);
        sum += scale * dot as f32;
    }
    half_warp_sum(sum)
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_dense_pack(
    _w: *const u8, buf: *mut f32, ctrl: *mut u32,
    _plan: *const u64, _rope: *const f32, stage: u32,
) {
    let i = global_index();
    let (offset, size) = if stage == 0 { (G20_NORM, G20_DIM) } else { (G20_ATTN, G20_Q) };
    // The two lengths are whole warps, including at the tail of a block.
    if i < size {
        g20_dense_pack_warp(g20_value(*buf.add(offset + i), ctrl), buf, i);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_tiled_vocab_int8(
    w: *const u8, buf: *mut f32, ctrl: *mut u32,
    plan: *const u64, _rope: *const f32, _stage: u32,
) {
    let row = global_index() / DENSE_LANES;
    if row >= G20_VOCAB { return; }
    let lane = (_thread_idx_x() as usize) & (DENSE_LANES - 1);
    let weight = g20_offset(w, plan, G20_LAYERS as u32, 1);
    let tile = weight.add(row / G20_QT_ROWS * (G20_DIM / 32) * G20_QT_ROWS * 34);
    let packed = buf.add(G20_PICK).cast::<u32>();
    let mut sum = 0.0;
    for pair in 0..G20_DIM / 64 {
        let (scale, dot) = q8_tiled_term(tile, row, pair, lane, packed);
        sum += scale * dot as f32;
    }
    let sum = half_warp_sum(sum);
    if lane == 0 {
        let peak = f32::from_bits(*packed.add(G20_PACKED));
        *buf.add(G20_LOGITS + row) = g20_value((sum * (1.0 / 127.0)) * peak, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_dense_qkv(
    w: *const u8, buf: *mut f32, ctrl: *mut u32,
    plan: *const u64, _rope: *const f32, layer: u32,
) {
    let row = (global_index()) / DENSE_LANES;
    let lane = (_thread_idx_x() as usize) & (DENSE_LANES - 1);
    if row >= G20_Q + 2 * G20_KV { return; }
    let (field, i) = if row < G20_Q {
        (1, row)
    } else if row < G20_Q + G20_KV {
        (3, row - G20_Q)
    } else {
        (5, row - G20_Q - G20_KV)
    };
    let x = buf.add(G20_ACT);
    let dot = dense_tiled_dot(
        g20_offset(w, plan, layer, field), i, x, G20_DIM, lane,
    );
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, field + 1) as *const f32).add(i);
        *buf.add(G20_QKV + row) = g20_value(dot + bias, ctrl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "ptx-kernel" fn rust_gpt20_dense_output(
    w: *const u8, buf: *mut f32, ctrl: *mut u32,
    plan: *const u64, _rope: *const f32, layer: u32,
) {
    let row = (global_index()) / DENSE_LANES;
    let lane = (_thread_idx_x() as usize) & (DENSE_LANES - 1);
    if row >= G20_DIM { return; }
    let x = buf.add(G20_ACT);
    let dot = dense_tiled_dot(
        g20_offset(w, plan, layer, 8), row, x, G20_Q, lane,
    );
    if lane == 0 {
        let bias = *(g20_offset(w, plan, layer, 9) as *const f32).add(row);
        *buf.add(row) = g20_value(*buf.add(row) + (dot + bias), ctrl);
    }
}
