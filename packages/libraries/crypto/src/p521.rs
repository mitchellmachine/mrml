//! Verification with public P-521 inputs only. Arithmetic is variable time.
//! Domain parameters are from SEC 2 v2.0 §2.6.1. Verification follows
//! FIPS 186-5 §6.4.2.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum P521Error {
    InvalidPoint,
    InvalidSignature,
}

type U521 = [u64; 9];

const P: U521 = [
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_0000_01ff,
];
const N: U521 = [
    0xbb6f_b71e_9138_6409,
    0x3bb5_c9b8_899c_47ae,
    0x7fcc_0148_f709_a5d0,
    0x5186_8783_bf2f_966b,
    0xffff_ffff_ffff_fffa,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_0000_01ff,
];
const B: U521 = [
    0xef45_1fd4_6b50_3f00,
    0x3573_df88_3d2c_34f1,
    0x1652_c0bd_3bb1_bf07,
    0x5619_3951_ec7e_937b,
    0xb8b4_8991_8ef1_09e1,
    0xa2da_725b_99b3_15f3,
    0x929a_21a0_b685_40ee,
    0x953e_b961_8e1c_9a1f,
    0x0000_0000_0000_0051,
];
const GX: U521 = [
    0xf97e_7e31_c2e5_bd66,
    0x3348_b3c1_856a_429b,
    0xfe1d_c127_a2ff_a8de,
    0xa14b_5e77_efe7_5928,
    0xf828_af60_6b4d_3dba,
    0x9c64_8139_053f_b521,
    0x9e3e_cb66_2395_b442,
    0x858e_06b7_0404_e9cd,
    0x0000_0000_0000_00c6,
];
const GY: U521 = [
    0x88be_9476_9fd1_6650,
    0x353c_7086_a272_c240,
    0xc550_b901_3fad_0761,
    0x97ee_7299_5ef4_2640,
    0x17af_bd17_273e_662c,
    0x98f5_4449_579b_4468,
    0x5c8a_5fb4_2c7d_1bd9,
    0x3929_6a78_9a3b_c004,
    0x0000_0000_0000_0118,
];

fn from_be(bytes: &[u8]) -> Option<U521> {
    if bytes.is_empty() || bytes.len() > 66 {
        return None;
    }
    let mut out = [0; 9];
    for (index, byte) in bytes.iter().rev().enumerate() {
        out[index / 8] |= u64::from(*byte) << (8 * (index & 7));
    }
    Some(out)
}

fn compare(a: U521, b: U521) -> core::cmp::Ordering {
    for index in (0..9).rev() {
        if a[index] != b[index] {
            return a[index].cmp(&b[index]);
        }
    }
    core::cmp::Ordering::Equal
}

fn subtract_raw(a: U521, b: U521) -> U521 {
    let mut out = [0; 9];
    let mut borrow = 0u128;
    for index in 0..9 {
        let value = (1u128 << 64) + u128::from(a[index]) - u128::from(b[index]) - borrow;
        out[index] = value as u64;
        borrow = 1 - (value >> 64);
    }
    out
}

fn add_mod(a: U521, b: U521, modulus: U521) -> U521 {
    let threshold = subtract_raw(modulus, b);
    if compare(a, threshold) != core::cmp::Ordering::Less {
        subtract_raw(a, threshold)
    } else {
        let mut out = [0; 9];
        let mut carry = 0u128;
        for index in 0..9 {
            let value = u128::from(a[index]) + u128::from(b[index]) + carry;
            out[index] = value as u64;
            carry = value >> 64;
        }
        out
    }
}

fn sub_mod(a: U521, b: U521, modulus: U521) -> U521 {
    if compare(a, b) != core::cmp::Ordering::Less {
        subtract_raw(a, b)
    } else {
        subtract_raw(modulus, subtract_raw(b, a))
    }
}

fn mul_mod(mut a: U521, b: U521, modulus: U521) -> U521 {
    let mut out = [0; 9];
    for bit in 0..521 {
        if (b[bit / 64] >> (bit & 63)) & 1 != 0 {
            out = add_mod(out, a, modulus);
        }
        a = add_mod(a, a, modulus);
    }
    out
}

fn inverse(value: U521, modulus: U521) -> Option<U521> {
    if value == [0; 9] || compare(value, modulus) != core::cmp::Ordering::Less {
        return None;
    }
    let exponent = subtract_raw(modulus, [2, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut base = value;
    let mut out = [1, 0, 0, 0, 0, 0, 0, 0, 0];
    for bit in 0..521 {
        if (exponent[bit / 64] >> (bit & 63)) & 1 != 0 {
            out = mul_mod(out, base, modulus);
        }
        base = mul_mod(base, base, modulus);
    }
    Some(out)
}

#[derive(Clone, Copy)]
struct Affine {
    x: U521,
    y: U521,
}
#[derive(Clone, Copy)]
struct Jacobian {
    x: U521,
    y: U521,
    z: U521,
}

impl Jacobian {
    const fn infinity() -> Self {
        Self {
            x: [0; 9],
            y: [1, 0, 0, 0, 0, 0, 0, 0, 0],
            z: [0; 9],
        }
    }
    fn from_affine(point: Affine) -> Self {
        Self {
            x: point.x,
            y: point.y,
            z: [1, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }
    fn double(self) -> Self {
        if self.z == [0; 9] || self.y == [0; 9] {
            return Self::infinity();
        }
        let delta = mul_mod(self.z, self.z, P);
        let gamma = mul_mod(self.y, self.y, P);
        let beta = mul_mod(self.x, gamma, P);
        let product = mul_mod(sub_mod(self.x, delta, P), add_mod(self.x, delta, P), P);
        let alpha = add_mod(product, add_mod(product, product, P), P);
        let two_beta = add_mod(beta, beta, P);
        let four_beta = add_mod(two_beta, two_beta, P);
        let eight_beta = add_mod(four_beta, four_beta, P);
        let x = sub_mod(mul_mod(alpha, alpha, P), eight_beta, P);
        let gamma2 = mul_mod(gamma, gamma, P);
        let eight_gamma2 = add_mod(
            add_mod(gamma2, gamma2, P),
            add_mod(
                add_mod(gamma2, gamma2, P),
                add_mod(add_mod(gamma2, gamma2, P), add_mod(gamma2, gamma2, P), P),
                P,
            ),
            P,
        );
        let y = sub_mod(mul_mod(alpha, sub_mod(four_beta, x, P), P), eight_gamma2, P);
        let yz = add_mod(self.y, self.z, P);
        let z = sub_mod(sub_mod(mul_mod(yz, yz, P), gamma, P), delta, P);
        Self { x, y, z }
    }
    fn add_affine(self, other: Affine) -> Self {
        if self.z == [0; 9] {
            return Self::from_affine(other);
        }
        let zz = mul_mod(self.z, self.z, P);
        let u = mul_mod(other.x, zz, P);
        let s = mul_mod(other.y, mul_mod(self.z, zz, P), P);
        if u == self.x {
            return if s == self.y {
                self.double()
            } else {
                Self::infinity()
            };
        }
        let h = sub_mod(u, self.x, P);
        let hh = mul_mod(h, h, P);
        let i = add_mod(add_mod(hh, hh, P), add_mod(hh, hh, P), P);
        let j = mul_mod(h, i, P);
        let difference = sub_mod(s, self.y, P);
        let r = add_mod(difference, difference, P);
        let v = mul_mod(self.x, i, P);
        let x = sub_mod(sub_mod(mul_mod(r, r, P), j, P), add_mod(v, v, P), P);
        let y = sub_mod(
            mul_mod(r, sub_mod(v, x, P), P),
            mul_mod(add_mod(self.y, self.y, P), j, P),
            P,
        );
        let zh = add_mod(self.z, h, P);
        let z = sub_mod(sub_mod(mul_mod(zh, zh, P), zz, P), hh, P);
        Self { x, y, z }
    }
    fn affine(self) -> Option<Affine> {
        let inverse = inverse(self.z, P)?;
        let inverse2 = mul_mod(inverse, inverse, P);
        Some(Affine {
            x: mul_mod(self.x, inverse2, P),
            y: mul_mod(self.y, mul_mod(inverse2, inverse, P), P),
        })
    }
}

fn scalar(point: Affine, value: U521) -> Jacobian {
    let mut out = Jacobian::infinity();
    for bit in (0..521).rev() {
        out = out.double();
        if (value[bit / 64] >> (bit & 63)) & 1 != 0 {
            out = out.add_affine(point);
        }
    }
    out
}


/// Verify ECDSA P-521 over a 64-byte SHA-512 digest and canonical-width
/// public values. The digest fits below the 521-bit order without truncation.
pub fn ecdsa_p521_sha512_verify_digest(
    point: &[u8; 133],
    digest: &[u8; 64],
    r: &[u8; 66],
    s: &[u8; 66],
) -> Result<(), P521Error> {
    let key_error = P521Error::InvalidPoint;
    let sig_error = P521Error::InvalidSignature;
    if point[0] != 4 {
        return Err(key_error);
    }
    let public = Affine {
        x: from_be(&point[1..67]).ok_or(key_error)?,
        y: from_be(&point[67..]).ok_or(key_error)?,
    };
    if compare(public.x, P) != core::cmp::Ordering::Less
        || compare(public.y, P) != core::cmp::Ordering::Less
    {
        return Err(key_error);
    }
    // P-521 has prime group order and cofactor one. The finite on-curve
    // check therefore also establishes membership in the intended subgroup.
    let x3 = mul_mod(mul_mod(public.x, public.x, P), public.x, P);
    let three_x = add_mod(public.x, add_mod(public.x, public.x, P), P);
    if mul_mod(public.y, public.y, P) != add_mod(sub_mod(x3, three_x, P), B, P) {
        return Err(key_error);
    }

    let r = from_be(r).ok_or(sig_error)?;
    let s = from_be(s).ok_or(sig_error)?;
    if r == [0; 9] || compare(r, N) != core::cmp::Ordering::Less {
        return Err(sig_error);
    }
    let w = inverse(s, N).ok_or(sig_error)?;
    let z = from_be(digest).ok_or(sig_error)?;
    let left = scalar(Affine { x: GX, y: GY }, mul_mod(z, w, N));
    let right = scalar(public, mul_mod(r, w, N)).affine().ok_or(sig_error)?;
    let sum = left.add_affine(right).affine().ok_or(sig_error)?;
    // The affine x-coordinate is less than P, and P is less than 2N.
    let x = if compare(sum.x, N) == core::cmp::Ordering::Less {
        sum.x
    } else {
        subtract_raw(sum.x, N)
    };
    (x == r).then_some(()).ok_or(sig_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sha512;

    // Public point and signatures from RFC 6979 §A.2.7 (SHA-512).
    const PUBLIC_POINT: &str = concat!("04", "01894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4", "00493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5");
    const SAMPLE_R: &str = "00C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA";
    const SAMPLE_S: &str = "00617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A";
    const TEST_R: &str = "013E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D";
    const TEST_S: &str = "01FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3";

    fn hex<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), N * 2);
        core::array::from_fn(|i| u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn verifies_public_rfc6979_vectors_and_rejects_changed_digest() {
        let point = hex(PUBLIC_POINT);
        for (message, r, s) in [
            (b"sample".as_slice(), hex(SAMPLE_R), hex(SAMPLE_S)),
            (b"test".as_slice(), hex(TEST_R), hex(TEST_S)),
        ] {
            let mut digest = Sha512::digest(message);
            assert_eq!(ecdsa_p521_sha512_verify_digest(&point, &digest, &r, &s), Ok(()));
            digest[0] ^= 1;
            assert_eq!(
                ecdsa_p521_sha512_verify_digest(&point, &digest, &r, &s),
                Err(P521Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn rejects_out_of_range_coordinates_off_curve_points_and_bad_scalars() {
        let point = hex(PUBLIC_POINT);
        let r = hex(SAMPLE_R);
        let s = hex(SAMPLE_S);
        let digest = Sha512::digest(b"sample");
        let mut off_curve = point;
        off_curve[132] ^= 1;
        let mut out_of_field = point;
        out_of_field[1..67].fill(0xff);
        out_of_field[1] = 1;
        for key in [off_curve, out_of_field, [0; 133]] {
            assert_eq!(
                ecdsa_p521_sha512_verify_digest(&key, &digest, &r, &s),
                Err(P521Error::InvalidPoint)
            );
        }
        for (r, s) in [([0; 66], s), (r, [0; 66]), ([0xff; 66], s), (r, [0xff; 66])] {
            assert_eq!(
                ecdsa_p521_sha512_verify_digest(&point, &digest, &r, &s),
                Err(P521Error::InvalidSignature)
            );
        }
    }
}
