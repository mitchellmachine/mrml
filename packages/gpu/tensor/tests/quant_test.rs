use mrml_tensor::quant::*;

#[test]
fn test_q8_0_quant_dequant_roundtrip() {
    let original: Vec<f32> = (0..64).map(|i| (i as f32 - 32.0) * 0.1).collect();
    let mut q8_bytes = vec![0u8; (64 / 32) * 34];
    quantize_f32_to_q8_0(&original, &mut q8_bytes);

    let mut restored = vec![0.0f32; 64];
    dequantize_q8_0(&q8_bytes, &mut restored);

    for i in 0..64 {
        let diff = (original[i] - restored[i]).abs();
        assert!(
            diff < 0.05,
            "Mismatch at index {}: original={}, restored={}",
            i,
            original[i],
            restored[i]
        );
    }
}

#[test]
fn test_q4_0_dequantize() {
    let mut block = vec![0u8; 18];
    block[0] = 0x00; // fp16 1.0 LSB
    block[1] = 0x3C; // fp16 1.0 MSB

    for i in 0..16 {
        block[2 + i] = 0x88; // low nibble = 8 (val=0), high nibble = 8 (val=0)
    }

    let mut out = vec![0.0f32; 32];
    dequantize_q4_0(&block, &mut out);

    for i in 0..32 {
        assert_eq!(out[i], 0.0f32);
    }
}

#[test]
fn test_vec_dot_q4_q8() {
    let mut q4_block = vec![0u8; 18];
    q4_block[0] = 0x00;
    q4_block[1] = 0x3C; // d = 1.0
    for i in 0..16 {
        q4_block[2 + i] = 0x99; // low nibble = 9 (value = +1), high nibble = 9 (value = +1)
    }

    let activations = vec![1.0f32; 32];
    let mut q8_block = vec![0u8; 34];
    quantize_f32_to_q8_0(&activations, &mut q8_block);

    let dot = vec_dot_q4_0_q8_0(&q4_block, &q8_block, 32).unwrap();
    assert!((dot - 32.0).abs() < 0.5, "Expected ~32.0, got {}", dot);
}

#[test]
fn test_vec_dot_q8_q8_matches_dequantized_reference() {
    let x: Vec<f32> = (0..96).map(|i| (i as f32 * 0.13).sin() * 3.0).collect();
    let y: Vec<f32> = (0..96).map(|i| (i as f32 * 0.07).cos() * 2.0).collect();
    let mut qx = vec![0u8; 3 * 34];
    let mut qy = vec![0u8; 3 * 34];
    quantize_f32_to_q8_0(&x, &mut qx);
    quantize_f32_to_q8_0(&y, &mut qy);

    let mut dx = vec![0.0; 96];
    let mut dy = vec![0.0; 96];
    dequantize_q8_0(&qx, &mut dx);
    dequantize_q8_0(&qy, &mut dy);
    let expected: f32 = dx.iter().zip(&dy).map(|(a, b)| a * b).sum();
    let actual = vec_dot_q8_0_q8_0(&qx, &qy, 96).unwrap();

    assert!((actual - expected).abs() < 1e-3, "{actual} != {expected}");
}

#[test]
fn quantized_dot_accepts_empty_inputs() {
    assert_eq!(vec_dot_q4_0_q8_0(&[], &[], 0), Ok(0.0));
    assert_eq!(vec_dot_q8_0_q8_0(&[], &[], 0), Ok(0.0));
}

#[test]
fn quantized_dot_rejects_partial_element_blocks() {
    assert_eq!(
        vec_dot_q4_0_q8_0(&[0; 18], &[0; 34], 31),
        Err(QuantDotError::ElementCountNotBlockAligned { elements: 31 })
    );
    assert_eq!(
        vec_dot_q8_0_q8_0(&[0; 34], &[0; 34], 33),
        Err(QuantDotError::ElementCountNotBlockAligned { elements: 33 })
    );
}

#[test]
fn quantized_dot_rejects_every_undersized_input() {
    assert!(matches!(
        vec_dot_q4_0_q8_0(&[0; 17], &[0; 34], 32),
        Err(QuantDotError::InputTooShort {
            input: QuantDotInput::LeftQ4,
            ..
        })
    ));
    assert!(matches!(
        vec_dot_q4_0_q8_0(&[0; 18], &[0; 33], 32),
        Err(QuantDotError::InputTooShort {
            input: QuantDotInput::RightQ8,
            ..
        })
    ));
    assert!(matches!(
        vec_dot_q8_0_q8_0(&[0; 33], &[0; 34], 32),
        Err(QuantDotError::InputTooShort {
            input: QuantDotInput::LeftQ8,
            ..
        })
    ));
    assert!(matches!(
        vec_dot_q8_0_q8_0(&[0; 34], &[0; 33], 32),
        Err(QuantDotError::InputTooShort {
            input: QuantDotInput::RightQ8,
            ..
        })
    ));
}

#[test]
fn quantized_dot_rejects_encoded_length_overflow() {
    let overflowing_elements = usize::MAX - (usize::MAX % 32);
    assert_eq!(
        vec_dot_q8_0_q8_0(&[], &[], overflowing_elements),
        Err(QuantDotError::EncodedLengthOverflow)
    );
}

#[test]
fn binary16_special_values() {
    for (bits, expected) in [
        (0x0000_0000, 0x0000), // positive zero
        (0x0000_0001, 0x0000), // smallest f32 subnormal
        (0x3380_0000, 0x0001), // smallest binary16 subnormal
        (0x3880_0000, 0x0400), // smallest binary16 normal
        (0x477f_e000, 0x7bff), // largest finite binary16
        (0x477f_f000, 0x7c00), // overflow midpoint
        (0x7f7f_ffff, 0x7c00),
        (0x7f80_0000, 0x7c00), // infinity
        (0x7f80_0001, 0x7e00), // signaling NaN with low payload
        (0x7fff_ffff, 0x7e00), // quiet NaN
    ] {
        assert_eq!(f32_to_f16(f32::from_bits(bits)), expected);
        assert_eq!(
            f32_to_f16(f32::from_bits(bits | 0x8000_0000)),
            expected | 0x8000
        );
    }
}

#[test]
fn binary16_rounds_on_both_sides_of_every_finite_midpoint() {
    // Compute adjacent dyadic values directly, including the conceptual 65536
    // above the largest finite value. Every midpoint is exact in binary32.
    for lower in 0u16..0x7c00 {
        let exponent = i32::from(lower >> 10);
        let spacing = 2.0f32.powi(exponent.max(1) - 25);
        let significand = (lower & 1023) + if exponent == 0 { 0 } else { 1024 };
        let exact = f32::from(significand) * spacing;
        let midpoint = (exact + spacing / 2.0).to_bits();
        for (bits, expected) in [
            (exact.to_bits(), lower),
            (midpoint - 1, lower),
            (midpoint, lower + (lower & 1)),
            (midpoint + 1, lower + 1),
        ] {
            assert_eq!(f32_to_f16(f32::from_bits(bits)), expected, "{bits:08x}");
            assert_eq!(
                f32_to_f16(-f32::from_bits(bits)),
                expected | 0x8000,
                "-{bits:08x}"
            );
        }
    }
}

#[test]
fn q8_scale_rounding_preserves_integer_codes() {
    for (scale, expected) in [(2.0f32.powi(-24), 0x0001u16), (1.0 + 3.0 / 2048.0, 0x3c02)] {
        let mut input = [0.0; 32];
        input[..4].copy_from_slice(&[127.0 * scale, -127.0 * scale, 0.5 * scale, -0.5 * scale]);
        let mut block = [0xff; 34];
        quantize_f32_to_q8_0(&input, &mut block);
        assert_eq!(block[..2], expected.to_le_bytes());
        assert_eq!(block[2..6], [127, 129, 1, 255]);
        assert_eq!(block[6..], [0; 28]);
    }
}

#[test]
fn q4_scale_tie_preserves_mrml_nibble_packing() {
    let scale = 1.0 + 3.0 / 2048.0;
    let mut input = [0.0; 32];
    input[0] = 8.0 * scale;
    input[16] = -8.0 * scale;
    input[1] = -3.0 * scale;
    input[17] = 4.0 * scale;
    let mut block = [0; 18];
    quantize_f32_to_q4_0(&input, &mut block);
    assert_eq!(block[..2], 0x3c02u16.to_le_bytes());
    assert_eq!(block[2..4], [0x0f, 0xc5]);
    assert_eq!(block[4..], [0x88; 14]);
}

#[test]
fn q8_smollm2_activations_match_ggml_reference_bytes() {
    // Pinned SmolLM2-360M-Instruct Q8_0 GGUF (see SMOLLM2_CPU_LOGITS.md),
    // token 14297, first 64 outputs of layer 0 input RMSNorm (Transformers 4.57.6).
    // Expected blocks from quantize_row_q8_0_ref in llama-cpp-python 0.3.9.
    let input = [
        0x3c8a75c3, 0xbb1c944e, 0x00000000, 0x3cba2cd9, 0xbd66f08f, 0x3c32d21a, 0x3ca78d3f,
        0x3bd454bf, 0xbcc7cd3f, 0xbccd82a7, 0x3af641ae, 0x3bb6ad07, 0x3c53db48, 0x3c03faf8,
        0x3bb9d1bf, 0x3b344daf, 0x3c873a43, 0x3bd454bf, 0xbb6805a7, 0x3d1d7fa7, 0xbbf04bbe,
        0x3c7f1804, 0x3be01aaa, 0x3af6bb26, 0xbb6383b7, 0xbdd9f72d, 0x3c9f5656, 0x3baed8cf,
        0xba84daed, 0x3b03136c, 0xbca4c585, 0x3b519a4f, 0xbc232be6, 0x3c015889, 0x3b0983db,
        0xbd987df0, 0xbba18319, 0xbba69348, 0xb97be24e, 0xbc9bb9c0, 0x3dae9dec, 0x3bd07c2e,
        0x3c8883e3, 0x394ede45, 0xbbe93499, 0x3c6d4a41, 0xbc0ef611, 0x3bdd55a6, 0xbbf52953,
        0x3a70fde2, 0xbb4204ce, 0x3c44e97a, 0x3a05c556, 0xbc2c3110, 0x3b72034c, 0xbaadefa6,
        0x3b30260b, 0xbd1493d9, 0x3b3a4668, 0xb96b8bac, 0xbce19999, 0x3be6d2a1, 0x393f7744,
        0xbc7dc191,
    ]
    .map(f32::from_bits);
    let expected = [
        0xdd, 0x12, 0x14, 0xfd, 0x00, 0x1b, 0xbd, 0x0d, 0x18, 0x08, 0xe3, 0xe2, 0x02, 0x07, 0x0f,
        0x0a, 0x07, 0x03, 0x14, 0x08, 0xfc, 0x2e, 0xf7, 0x13, 0x08, 0x02, 0xfc, 0x81, 0x17, 0x06,
        0xff, 0x02, 0xe8, 0x04, 0x80, 0x11, 0xf1, 0x0c, 0x03, 0x91, 0xf9, 0xf8, 0x00, 0xe4, 0x7f,
        0x09, 0x19, 0x00, 0xf5, 0x16, 0xf3, 0x0a, 0xf5, 0x01, 0xfc, 0x12, 0x01, 0xf0, 0x06, 0xfe,
        0x04, 0xca, 0x04, 0x00, 0xd7, 0x0a, 0x00, 0xe9,
    ];
    let mut blocks = [0; 68];
    quantize_f32_to_q8_0(&input, &mut blocks);
    assert_eq!(blocks, expected);
}

#[test]
fn q8_stored_smollm2_embedding_decodes_exactly() {
    // First stored token_embd.weight block for token 14297 in the same GGUF.
    // Expected binary32 bits from the independent gguf 0.17.1 decoder.
    let stored = [
        0xad, 0x1a, 0x3a, 0xdf, 0x00, 0x49, 0x59, 0xc4, 0x32, 0xec, 0x37, 0xbe, 0xfa, 0x0e, 0x13,
        0xd5, 0xe6, 0xfb, 0x0c, 0xec, 0xf4, 0xd1, 0xdb, 0xd2, 0x21, 0xf6, 0x07, 0xe7, 0x1b, 0x0b,
        0x04, 0x0a, 0x7f, 0xed,
    ];
    let expected = [
        0x3e419900, 0xbddc4d00, 0x00000000, 0x3e73aa80, 0x3e948940, 0xbe484600, 0x3e26e500,
        0xbd858400, 0x3e379580, 0xbe5c4d00, 0xbca03800, 0x3d3aec00, 0x3d7dae00, 0xbe0f8780,
        0xbdad9200, 0xbc858400, 0x3d203800, 0xbd858400, 0xbd203800, 0xbe1ce180, 0xbdf70100,
        0xbe198b00, 0x3ddc4d00, 0xbd058400, 0x3cbaec00, 0xbda6e500, 0x3db43f00, 0x3d12de00,
        0x3c55a000, 0x3d058400, 0x3ed3f4c0, 0xbd7dae00,
    ];
    let mut output = [0.0; 32];
    dequantize_q8_0(&stored, &mut output);
    assert_eq!(output.map(f32::to_bits), expected);
}
