const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATIONS: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn permute(state: &mut [u64; 25]) {
    for round_constant in ROUND_CONSTANTS {
        let mut parity = [0u64; 5];
        for x in 0..5 {
            parity[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut delta = [0u64; 5];
        for x in 0..5 {
            delta[x] = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= delta[x];
            }
        }

        let mut rotated = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                rotated[y + 5 * ((2 * x + 3 * y) % 5)] =
                    state[x + 5 * y].rotate_left(ROTATIONS[x + 5 * y]);
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] = rotated[x + 5 * y]
                    ^ ((!rotated[(x + 1) % 5 + 5 * y]) & rotated[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= round_constant;
    }
}

#[derive(Clone)]
struct Sponge<const RATE: usize> {
    state: [u64; 25],
    position: usize,
}

impl<const RATE: usize> Sponge<RATE> {
    const fn new() -> Self {
        Self {
            state: [0; 25],
            position: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        if self.position != 0 {
            let (prefix, rest) = input.split_at(input.len().min(RATE - self.position));
            self.absorb_partial(prefix);
            if self.position < RATE {
                return;
            }
            permute(&mut self.state);
            self.position = 0;
            input = rest;
        }

        let (blocks, tail) = input.as_chunks::<RATE>();
        for block in blocks {
            // Every supported rate is a whole number of little-endian lanes.
            for (lane, bytes) in self.state.iter_mut().zip(block.as_chunks::<8>().0) {
                *lane ^= u64::from_le_bytes(*bytes);
            }
            permute(&mut self.state);
        }
        self.absorb_partial(tail);
    }

    fn absorb_partial(&mut self, input: &[u8]) {
        for &byte in input {
            let lane = self.position / 8;
            let shift = (self.position % 8) * 8;
            self.state[lane] ^= (byte as u64) << shift;
            self.position += 1;
        }
    }

    fn finalize(mut self, domain: u8, output: &mut [u8]) {
        self.finalize_in_place(domain, output);
    }

    fn finalize_in_place(&mut self, domain: u8, output: &mut [u8]) {
        let lane = self.position / 8;
        let shift = (self.position % 8) * 8;
        self.state[lane] ^= (domain as u64) << shift;
        let final_position = RATE - 1;
        self.state[final_position / 8] ^= 0x80u64 << ((final_position % 8) * 8);
        permute(&mut self.state);

        self.squeeze(0, output);
    }

    fn squeeze(&mut self, mut position: usize, output: &mut [u8]) {
        for byte in output {
            if position == RATE {
                permute(&mut self.state);
                position = 0;
            }
            *byte = (self.state[position / 8] >> ((position % 8) * 8)) as u8;
            position += 1;
        }
    }
}

macro_rules! fixed_hash {
    ($name:ident, $rate:expr, $size:expr) => {
        #[derive(Clone)]
        pub struct $name(Sponge<$rate>);

        impl $name {
            pub const fn new() -> Self {
                Self(Sponge::new())
            }
            pub fn update(&mut self, input: &[u8]) {
                self.0.update(input);
            }
            pub fn finalize(self) -> [u8; $size] {
                let mut output = [0u8; $size];
                self.0.finalize(0x06, &mut output);
                output
            }
            pub fn digest(input: &[u8]) -> [u8; $size] {
                let mut hash = Self::new();
                hash.update(input);
                hash.finalize()
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

macro_rules! extendable_hash {
    ($name:ident, $rate:expr) => {
        pub struct $name(Sponge<$rate>);

        impl $name {
            pub const fn new() -> Self {
                Self(Sponge::new())
            }
            pub fn update(&mut self, input: &[u8]) {
                self.0.update(input);
            }
            pub fn finalize(self, output: &mut [u8]) {
                self.0.finalize(0x1f, output);
            }
            pub fn digest(input: &[u8], output: &mut [u8]) {
                let mut hash = Self::new();
                hash.update(input);
                hash.finalize(output);
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

fixed_hash!(Sha3_256, 136, 32);
fixed_hash!(Sha3_512, 72, 64);
extendable_hash!(Shake128, 168);
extendable_hash!(Shake256, 136);

impl Shake128 {
    /// Visit whole 168-byte output blocks until the callback returns false.
    pub fn for_each_block(input: &[u8], mut visit: impl FnMut(&[u8; 168]) -> bool) {
        let mut sponge = Sponge::<168>::new();
        sponge.update(input);
        let mut block = [0u8; 168];
        sponge.finalize_in_place(0x1f, &mut block);
        while visit(&block) {
            sponge.squeeze(168, &mut block);
        }
    }
}

impl Shake256 {
    /// Squeeze and pass the owned state to the caller's erasure routine.
    pub(crate) fn finalize_secret(mut self, output: &mut [u8], erase: impl FnOnce(&mut [u64])) {
        self.0.finalize_in_place(0x1f, output);
        erase(&mut self.0.state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode<const N: usize>(hex: &str) -> [u8; N] {
        let mut output = [0u8; N];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        output
    }

    #[test]
    fn sha3_empty_vectors() {
        assert_eq!(
            Sha3_256::digest(b""),
            decode("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
        assert_eq!(
            Sha3_512::digest(b""),
            decode(
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
            )
        );
    }

    #[test]
    fn shake_empty_vectors() {
        let mut shake128 = [0u8; 32];
        Shake128::digest(b"", &mut shake128);
        assert_eq!(
            shake128,
            decode("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        );

        let mut shake256 = [0u8; 64];
        Shake256::digest(b"", &mut shake256);
        assert_eq!(
            shake256,
            decode(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
            )
        );
    }

    #[test]
    fn unaligned_split_updates_match_independent_vectors() {
        let buffer: [u8; 354] =
            core::array::from_fn(|n| (n.wrapping_sub(1) as u8).wrapping_mul(37).wrapping_add(11));
        let data = &buffer[1..];
        for (length, hex) in [
            (
                71,
                "bf5828621a2ea8d1d96d5a0100852a995705cd5a60bf13e8d5161dd8fc051f0a51c5c0cae86438659f1a0fb30efc8a1ed01a837fd93725245f24f3efcc79e1de",
            ),
            (
                72,
                "7163023fb85589362e8f184399accaa14e0d17da87dcc69cece725c9bef23b0e4dfb12ed015213d3e6f5c5cc98f23c20303dd5a2091df35815f5f242e7a9bfeb",
            ),
            (
                73,
                "c2823e8b428215ecacce41592b976554f6dbdb5aeba524cdcda69d3e86ac791f7750c24720fc0ffec0966909c519fb53a915f8c9c7b9caba1d2b25d5a3b97cab",
            ),
            (
                143,
                "184fc1e3dd25ba031bf141c649b7b235d73a43bd6eb469fcca15e7b7b209eb4277ddfba7bdb7a87cec74d960c6b6aa26bbc2e1922ad2d995eb7a5222d6bed1a0",
            ),
            (
                144,
                "aa338f9f30a37ff886c24a7b4beec1694f3a59a1dc4757e035155525dd791fd9f8e0247228421e60b4c6fa6fb11f1790c4ae40c90883dc5eafd0da054d2f09b8",
            ),
            (
                145,
                "39359856a4904c9273d5a33fd6927213abd7ba2d608748c4963ee796ee6aede8dd193c820de4b4e0c49880ce63ed09d4058f1c6ec1797c1c00c659c883980b8c",
            ),
            (
                353,
                "b379ff30b6d48f838c1d9a9794a4862842563d34b7eea3aa183f908cb983ff5a1c0e859439e4c85cbf86cd70460b5774c0eb3d1cca6758e124685ba6f4cdf73f",
            ),
        ] {
            let expected = decode::<64>(hex);
            for split in 0..=length {
                let mut sha = Sha3_512::new();
                sha.update(&data[..split]);
                sha.update(&[]);
                sha.update(&data[split..length]);
                assert_eq!(sha.finalize(), expected);
            }
        }
        for chunk_size in [1, 7, 8, 9, 71, 72, 73, 135, 136, 137, 167, 168, 169, 353] {
            let mut sha = Sha3_256::new();
            let mut xof128 = Shake128::new();
            let mut xof256 = Shake256::new();
            for chunk in data.chunks(chunk_size) {
                sha.update(chunk);
                xof128.update(chunk);
                xof256.update(chunk);
            }
            let mut out = [0; 48];
            assert_eq!(
                sha.finalize(),
                decode("2b77d7bc22d4aac2da5a063ad7a243622933e3f3c59d9cbe11fc3c05db17a7aa")
            );
            xof128.finalize(&mut out);
            assert_eq!(
                out,
                decode(
                    "3c55182c21b2fb90700bef32bda76c5b59ee7fbb9ee4d9decd8af317015dbe51cd24099fc50220abbb263da0d1f99fa9"
                )
            );
            xof256.finalize(&mut out);
            assert_eq!(
                out,
                decode(
                    "6a08888862b237611aa4abecb7543b058a57e1a3b0955ec6e2f7b35cb1a701a193e51739cf46867a87c0bcc9b249016c"
                )
            );
        }
    }

    #[test]
    fn incremental_absorption_matches_one_shot() {
        let mut hash = Sha3_512::new();
        hash.update(b"model ");
        hash.update(b"weights");
        assert_eq!(hash.finalize(), Sha3_512::digest(b"model weights"));
    }
}
