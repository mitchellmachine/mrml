use std::{fs::File, io::Read, path::Path};
const MAX_SAMPLES: usize = 22050 * 10;

pub fn load(path: &Path, rate: u32) -> Result<Vec<i16>, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let maximum = MAX_SAMPLES * 2 + 4096;
    if !meta.is_file() || meta.len() > maximum as u64 {
        return Err("expected bounded regular WAV file".into());
    }
    let mut b = Vec::with_capacity(meta.len() as usize);
    file.take(maximum as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    if b.len() > maximum {
        return Err("WAV exceeds lab bound".into());
    }
    if b.get(..4) != Some(b"RIFF")
        || b.get(8..12) != Some(b"WAVE")
        || u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize + 8 != b.len()
    {
        return Err("expected complete RIFF WAVE".into());
    }
    let mut pos = 12;
    let mut format = None;
    let mut data = None;
    while pos < b.len() {
        let chunk = b.get(pos..pos + 8).ok_or("short WAV chunk header")?;
        let len = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
        pos += 8;
        let bytes = b.get(pos..pos + len).ok_or("short WAV chunk")?;
        match &chunk[..4] {
            b"fmt " => {
                if format.is_some() || len < 16 {
                    return Err("invalid WAV format chunk".into());
                }
                format = Some(bytes);
            }
            b"data" => {
                if data.replace(bytes).is_some() {
                    return Err("duplicate WAV data".into());
                }
            }
            _ => {}
        }
        pos += len + (len & 1);
    }
    let f = format.ok_or("missing WAV format")?;
    if pos != b.len()
        || f[..4] != [1, 0, 1, 0]
        || f[4..8] != rate.to_le_bytes()
        || f[8..12] != (rate * 2).to_le_bytes()
        || f[12..16] != [2, 0, 16, 0]
    {
        return Err("expected mono PCM16 at declared rate".into());
    }
    let bytes = data.ok_or("missing PCM samples")?;
    if bytes.is_empty() || bytes.len() % 2 != 0 || bytes.len() > rate as usize * 20 {
        return Err("invalid PCM extent".into());
    }
    Ok(bytes
        .chunks_exact(2)
        .map(|s| i16::from_le_bytes([s[0], s[1]]))
        .collect())
}

/// Fixed 320/441 rational conversion. Normalize each phase for unity DC gain.
/// Extend the first/last sample at boundaries; round and saturate once to PCM16.
pub struct To16k {
    phases: Vec<[f64; 65]>,
}
impl To16k {
    pub fn new() -> Self {
        let pi = std::f64::consts::PI;
        let cutoff = 0.46 * 16000.0 / 22050.0;
        let phases = (0..320)
            .map(|phase| {
                let mut taps = [0.0; 65];
                for (i, w) in taps.iter_mut().enumerate() {
                    let x = i as f64 - 32.0 - phase as f64 / 320.0;
                    if x.abs() > 32.0 {
                        continue;
                    }
                    let window =
                        0.42 + 0.5 * (pi * x / 32.0).cos() + 0.08 * (2.0 * pi * x / 32.0).cos();
                    let lowpass = if x == 0.0 {
                        2.0 * cutoff
                    } else {
                        (2.0 * pi * cutoff * x).sin() / (pi * x)
                    };
                    *w = window * lowpass;
                }
                let sum: f64 = taps.iter().sum();
                for w in &mut taps {
                    *w /= sum
                }
                taps
            })
            .collect();
        Self { phases }
    }
    pub fn convert(&self, input: &[i16]) -> Vec<i16> {
        if input.is_empty() {
            return Vec::new();
        }
        let n = (input.len() * 320 + 220) / 441;
        (0..n)
            .map(|i| {
                let center = (i * 441 / 320) as isize;
                let taps = &self.phases[i * 441 % 320];
                let sample: f64 = taps
                    .iter()
                    .enumerate()
                    .map(|(j, w)| {
                        let k = (center + j as isize - 32).clamp(0, input.len() as isize - 1);
                        w * f64::from(input[k as usize])
                    })
                    .sum();
                sample.round().clamp(-32768.0, 32767.0) as i16
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalized_pcm_preserves_dc_and_duration_and_attenuates_aliases() {
        let filter = To16k::new();
        assert_eq!(filter.convert(&[1287; 441]), vec![1287; 320]);
        assert_eq!(filter.convert(&[0; 22050]).len(), 16000);
        let amplitude = |hz: f64| {
            let input: Vec<_> = (0..22050)
                .map(|i| {
                    (12000.0 * (std::f64::consts::TAU * hz * i as f64 / 22050.0).sin()).round()
                        as i16
                })
                .collect();
            let output = filter.convert(&input);
            output[100..15900]
                .iter()
                .map(|v| i32::from(*v).abs())
                .max()
                .unwrap()
        };
        assert!((11900..=12100).contains(&amplitude(1000.0)));
        assert!(amplitude(9500.0) < 20);
    }
}
pub fn noise() -> Vec<i16> {
    let mut state = 0x243f6a88u32;
    (0..44100)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            ((state >> 16) as i16) / 8
        })
        .collect()
}
