//! Offline renderer for one local warning. The caller supplies the current
//! owner volume for each period and needs its own authorized playback route.
use crate::pcm::Period;

/// One two-second sweep at the diagnostic PCM rate of 48 kHz.
#[derive(Default)]
pub struct WarningTone {
    period: u16,
    phase: u32,
}

impl WarningTone {
    pub fn silence(&mut self) {
        self.period = 2000;
    }

    /// Stereo S16LE. Volume is 0..=100 percent, with a conservative peak
    /// ceiling of 4096. Muted time elapses so unmuting cannot replay the alarm.
    pub fn next_period(&mut self, volume_percent: u8, muted: bool) -> Option<Period> {
        if self.period >= 2000 {
            return None;
        }
        let ramp = self.period.min(1999 - self.period) as u32;
        let frequency = 420 + ramp * 480 / 999;
        let volume = if muted { 0 } else { volume_percent.min(100) };
        let mut output = [0; crate::pcm::PERIOD_BYTES];
        for (index, stereo) in output.chunks_exact_mut(4).enumerate() {
            let frame = u32::from(self.period) * 48 + index as u32;
            let envelope = frame.min(95999 - frame).min(480) as i32;
            let triangle = 12000 - (self.phase as i32 - 24000).abs();
            let amplitude = triangle * 4096 / 12000 * i32::from(volume) / 100;
            let sample = ((amplitude * envelope / 480) as i16).to_le_bytes();
            stereo[..2].copy_from_slice(&sample);
            stereo[2..].copy_from_slice(&sample);
            self.phase = (self.phase + frequency) % 48000;
        }
        self.period += 1;
        Some(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_stereo_warning_rises_falls_and_ends_in_silence() {
        let mut tone = WarningTone::default();
        let mut crossings = [0; 4];
        let mut last = 0;
        for period in 0..2000 {
            let bytes = tone.next_period(50, false).unwrap();
            for frame in bytes.chunks_exact(4) {
                assert_eq!(frame[..2], frame[2..]);
                let sample = i16::from_le_bytes([frame[0], frame[1]]);
                assert!(sample.unsigned_abs() <= 2048);
                if last <= 0 && sample > 0 {
                    crossings[period / 500] += 1;
                }
                last = sample;
            }
        }
        assert!(crossings[1] > crossings[0] + 80);
        assert!(crossings[2] > crossings[3] + 80);
        assert_eq!(last, 0);
        assert!(tone.next_period(100, false).is_none());
    }

    #[test]
    fn mute_zero_volume_and_silence_control() {
        let mut tone = WarningTone::default();
        assert_eq!(tone.next_period(100, true), Some([0; 192]));
        assert_eq!(tone.next_period(0, false), Some([0; 192]));
        assert_ne!(tone.next_period(100, false), Some([0; 192]));
        tone.silence();
        assert!(tone.next_period(100, false).is_none());
    }
}
