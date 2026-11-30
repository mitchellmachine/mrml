#![no_std]
#![forbid(unsafe_code)]

//! USB-IF Audio Device Class 1.0, full-speed synchronous stereo LPCM.
//! Input is the broker-delimited descriptor span of exactly one alternate
//! setting. The USB owner separately validates the whole configuration,
//! active interface, terminal graph, speed and endpoint ownership.

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct PlaybackAlt {
    pub interface: u8,
    pub alternate: u8,
    pub endpoint: u8,
    pub terminal: u8,
}

fn descriptor<'a>(input: &mut &'a [u8], kind: u8, length: usize) -> Option<&'a [u8]> {
    let (d, tail) = input.split_at_checked(length)?;
    if d[..2] != [length as u8, kind] {
        return None;
    }
    *input = tail;
    Some(d)
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct CaptureAlt {
    pub interface: u8,
    pub alternate: u8,
    pub endpoint: u8,
    pub terminal: u8,
}
pub fn full_speed_pcm48(span: &[u8]) -> Option<PlaybackAlt> {
    let (interface, alternate, endpoint, terminal) = parse_pcm48(span, false)?;
    Some(PlaybackAlt {
        interface,
        alternate,
        endpoint,
        terminal,
    })
}
/// One synchronous full-speed UAC1 stereo IN alternate. Discovery does not
/// authorize opening the endpoint or establish the terminal's physical role.
pub fn full_speed_capture_pcm48(span: &[u8]) -> Option<CaptureAlt> {
    let (interface, alternate, endpoint, terminal) = parse_pcm48(span, true)?;
    Some(CaptureAlt {
        interface,
        alternate,
        endpoint,
        terminal,
    })
}
fn parse_pcm48(mut span: &[u8], input: bool) -> Option<(u8, u8, u8, u8)> {
    let interface = descriptor(&mut span, 4, 9)?;
    if interface[3] == 0 || interface[4..8] != [1, 1, 2, 0] {
        return None;
    }
    let general = descriptor(&mut span, 0x24, 7)?;
    if general[2] != 1 || general[3] == 0 || general[5..7] != [1, 0] {
        return None;
    }
    let format = descriptor(&mut span, 0x24, 11)?;
    if format[2..] != [2, 1, 2, 2, 16, 1, 0x80, 0xbb, 0] {
        return None;
    }
    let ep = descriptor(&mut span, 5, 9)?;
    if !(1..=15).contains(&(ep[2] & 0x7f))
        || (ep[2] & 0x80 != 0) != input
        || ep[3..] != [0x0d, 192, 0, 1, 0, 0]
    {
        return None;
    }
    let class_ep = descriptor(&mut span, 0x25, 7)?;
    if class_ep[2..] != [1, 0, 0, 0, 0] || !span.is_empty() {
        return None;
    }
    Some((interface[2], interface[3], ep[2], general[3]))
}

/// Trusted broker checks the exact client capture grant and connection on each
/// read. An output pipe cannot implement this operation by virtue of playback.
pub trait IsochronousIn {
    type Error;
    fn receive_frame(&mut self, pcm: &mut [u8; 192]) -> Result<usize, Self::Error>;
}
pub struct Capture<P>(Option<P>);
impl<P: IsochronousIn> Capture<P> {
    pub fn from_bound_input(pipe: P) -> Self {
        Self(Some(pipe))
    }
    pub fn withdraw(&mut self) {
        self.0.take();
    }
    pub fn receive(&mut self) -> Option<[u8; 192]> {
        let mut frame = [0; 192];
        if matches!(self.0.as_mut()?.receive_frame(&mut frame), Ok(192)) {
            Some(frame)
        } else {
            self.withdraw();
            None
        }
    }
}
/// A broker implementation retains the exact generation-bound endpoint and
/// rechecks its lease for each submission. No address or IN operation exists.
pub trait IsochronousOut {
    type Error;
    fn send_frame(&mut self, pcm: &[u8; 192]) -> Result<usize, Self::Error>;
}

pub struct Playback<P> {
    pipe: Option<P>,
}
impl<P: IsochronousOut> Playback<P> {
    pub fn from_bound_pipe(pipe: P) -> Self {
        Self { pipe: Some(pipe) }
    }
    pub fn withdraw(&mut self) {
        self.pipe.take();
    }
    pub fn submit(&mut self, pcm: &[u8; 192]) -> bool {
        let Some(pipe) = self.pipe.as_mut() else {
            return false;
        };
        if matches!(pipe.send_frame(pcm), Ok(192)) {
            true
        } else {
            self.withdraw();
            false
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const ALT: [u8; 43] = [
        9, 4, 2, 1, 1, 1, 2, 0, 0, 7, 0x24, 1, 7, 0, 1, 0, 11, 0x24, 2, 1, 2, 2, 16, 1, 0x80, 0xbb,
        0, 9, 5, 3, 13, 192, 0, 1, 0, 0, 7, 0x25, 1, 0, 0, 0, 0,
    ];
    #[test]
    fn exact_output_only() {
        assert_eq!(
            full_speed_pcm48(&ALT),
            Some(PlaybackAlt {
                interface: 2,
                alternate: 1,
                endpoint: 3,
                terminal: 7
            })
        );
        for n in 0..ALT.len() {
            assert!(full_speed_pcm48(&ALT[..n]).is_none());
        }
        for (at, value) in [(29, 0x83), (29, 0), (30, 5), (31, 191), (23, 2), (3, 0)] {
            let mut a = ALT;
            a[at] = value;
            assert!(full_speed_pcm48(&a).is_none());
        }
    }
    struct Pipe(usize);
    impl IsochronousOut for Pipe {
        type Error = ();
        fn send_frame(&mut self, _: &[u8; 192]) -> Result<usize, ()> {
            Ok(self.0)
        }
    }
    #[test]
    fn withdrawal_and_short_completion() {
        let mut p = Playback::from_bound_pipe(Pipe(192));
        assert!(p.submit(&[0; 192]));
        p.withdraw();
        assert!(!p.submit(&[0; 192]));
        let mut short = Playback::from_bound_pipe(Pipe(191));
        assert!(!short.submit(&[0; 192]));
        assert!(short.pipe.is_none());
    }
    #[test]
    fn input_requires_a_distinct_pipe_and_discards_short_reads() {
        let mut span = ALT;
        span[29] = 0x83;
        assert_eq!(full_speed_capture_pcm48(&span).unwrap().endpoint, 0x83);
        assert!(full_speed_capture_pcm48(&ALT).is_none());
        assert!(full_speed_pcm48(&span).is_none());
        struct Input(usize);
        impl IsochronousIn for Input {
            type Error = ();
            fn receive_frame(&mut self, b: &mut [u8; 192]) -> Result<usize, ()> {
                b.fill(17);
                Ok(self.0)
            }
        }
        let mut short = Capture::from_bound_input(Input(191));
        assert!(short.receive().is_none() && short.0.is_none());
        let mut capture = Capture::from_bound_input(Input(192));
        assert_eq!(capture.receive(), Some([17; 192]));
        capture.withdraw();
        assert!(capture.receive().is_none());
    }
}
