//! Single-stream PCM payload for delivery through an authenticated local peer.
//! A request carries no client, port, grant, address or recipient. The receiver
//! binds these once outside the frame. The format is 48 stereo S16LE frames.
use crate::{Direction, Endpoint, Grants, Router};
pub const PERIOD_BYTES: usize = 192;
pub const HEADER_BYTES: usize = 10;
pub type Period = [u8; PERIOD_BYTES];
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidRequest,
    DriverUnavailable,
}
pub fn header(direction: Direction, sequence: u64) -> [u8; HEADER_BYTES] {
    let mut bytes = [0; HEADER_BYTES];
    bytes[0] = 1;
    bytes[1] = direction as u8;
    bytes[2..].copy_from_slice(&sequence.to_le_bytes());
    bytes
}
/// Encode one output period for an already-bound receiver. The receiver checks
/// the client, sequence, and current grant independently of these bytes.
pub fn output_request(seq: u64, pcm: &Period) -> [u8; HEADER_BYTES + PERIOD_BYTES] {
    let mut request = [0; HEADER_BYTES + PERIOD_BYTES];
    request[..HEADER_BYTES].copy_from_slice(&header(Direction::Output, seq));
    request[HEADER_BYTES..].copy_from_slice(pcm);
    request
}

pub struct StreamPort {
    client: u64,
    stream: u64,
    endpoint: Endpoint,
    next: Option<u64>,
}
impl StreamPort {
    pub(crate) fn open<const P: usize, const S: usize>(
        router: &mut Router<P, S>,
        client: u64,
        endpoint: Endpoint,
        grant: u64,
        auth: &impl Grants,
    ) -> Option<Self> {
        let stream = router.open(client, endpoint, grant, auth)?;
        Some(Self {
            client,
            stream,
            endpoint,
            next: Some(1),
        })
    }
    fn begin<const P: usize, const S: usize>(
        &mut self,
        router: &mut Router<P, S>,
        client: u64,
        direction: Direction,
        bytes: &[u8],
        auth: &impl Grants,
    ) -> Result<(), Error> {
        if client != self.client || self.endpoint.direction != direction {
            return Err(Error::Denied);
        }
        let next = self.next.ok_or(Error::Denied)?;
        if bytes != header(direction, next) {
            return Err(Error::InvalidRequest);
        }
        if router.transfer(client, self.stream, direction, auth) != Some(self.endpoint) {
            self.next = None;
            return Err(Error::Denied);
        }
        self.next = next.checked_add(1);
        Ok(())
    }
    pub fn playback<const P: usize, const S: usize>(
        &mut self,
        router: &mut Router<P, S>,
        client: u64,
        request: &[u8],
        auth: &impl Grants,
        driver: impl FnOnce(Endpoint, &Period) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let (prefix, payload) = request
            .split_at_checked(HEADER_BYTES)
            .ok_or(Error::InvalidRequest)?;
        let period = payload.try_into().map_err(|_| Error::InvalidRequest)?;
        self.begin(router, client, Direction::Output, prefix, auth)?;
        if let Err(error) = driver(self.endpoint, period) {
            self.close(router);
            return Err(error);
        }
        if router.transfer(client, self.stream, Direction::Output, auth) != Some(self.endpoint) {
            self.close(router);
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub fn capture<const P: usize, const S: usize>(
        &mut self,
        router: &mut Router<P, S>,
        client: u64,
        request: &[u8],
        auth: &impl Grants,
        driver: impl FnOnce(Endpoint, &mut Period) -> Result<(), Error>,
    ) -> Result<Period, Error> {
        self.begin(router, client, Direction::Input, request, auth)?;
        let mut period = [0; PERIOD_BYTES];
        if let Err(e) = driver(self.endpoint, &mut period) {
            self.close(router);
            return Err(e);
        }
        if router.transfer(client, self.stream, Direction::Input, auth) != Some(self.endpoint) {
            self.close(router);
            return Err(Error::Denied);
        }
        Ok(period)
    }
    pub fn close<const P: usize, const S: usize>(&mut self, router: &mut Router<P, S>) {
        self.next = None;
        router.close(self.client, self.stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    struct Permission {
        live: Cell<bool>,
        endpoint: Endpoint,
    }
    impl Grants for Permission {
        fn permits(&self, client: u64, endpoint: Endpoint, grant: u64) -> bool {
            self.live.get() && client == 7 && endpoint == self.endpoint && grant == 17
        }
    }
    #[test]
    fn capture_rechecks_after_driver_reply_and_never_redirects_on_unplug() {
        let mut r = Router::<2, 2>::default();
        let mic = r.attach(3, Direction::Input).unwrap();
        let second = r.attach(4, Direction::Input).unwrap();
        let auth = Permission {
            live: Cell::new(true),
            endpoint: mic,
        };
        let mut p = StreamPort::open(&mut r, 7, mic, 17, &auth).unwrap();
        let request = header(Direction::Input, 1);
        assert_eq!(
            p.capture(&mut r, 8, &request, &auth, |_, _| panic!()),
            Err(Error::Denied)
        );
        assert_eq!(
            p.capture(&mut r, 7, &request, &auth, |e, pcm| {
                assert_eq!(e, mic);
                pcm.fill(27);
                Ok(())
            }),
            Ok([27; 192])
        );
        assert_eq!(
            p.capture(&mut r, 7, &request, &auth, |_, _| panic!()),
            Err(Error::InvalidRequest)
        );
        assert_eq!(
            p.capture(&mut r, 7, &header(Direction::Input, 2), &auth, |_, pcm| {
                pcm.fill(44);
                auth.live.set(false);
                Ok(())
            }),
            Err(Error::Denied)
        );
        auth.live.set(true);
        assert_eq!(
            p.capture(
                &mut r,
                7,
                &header(Direction::Input, 3),
                &auth,
                |_, _| panic!()
            ),
            Err(Error::Denied)
        );
        let mut replacement = StreamPort::open(&mut r, 7, mic, 17, &auth).unwrap();
        assert!(r.unplug(mic));
        assert_eq!(r.default_for(Direction::Input), Some(second));
        assert_eq!(
            replacement.capture(&mut r, 7, &request, &auth, |_, _| panic!()),
            Err(Error::Denied)
        );
    }
    #[test]
    fn playback_accepts_exactly_one_selected_period_per_sequence() {
        let mut r = Router::<1, 1>::default();
        let speaker = r.attach(6, Direction::Output).unwrap();
        let auth = Permission {
            live: Cell::new(true),
            endpoint: speaker,
        };
        let mut port = StreamPort::open(&mut r, 7, speaker, 17, &auth).unwrap();
        let mut request = [13; HEADER_BYTES + PERIOD_BYTES];
        request[..HEADER_BYTES].copy_from_slice(&header(Direction::Output, 1));
        assert_eq!(
            port.playback(
                &mut r,
                7,
                &request[..request.len() - 1],
                &auth,
                |_, _| panic!()
            ),
            Err(Error::InvalidRequest)
        );
        assert_eq!(
            port.capture(
                &mut r,
                7,
                &header(Direction::Input, 1),
                &auth,
                |_, _| panic!()
            ),
            Err(Error::Denied)
        );
        port.playback(&mut r, 7, &request, &auth, |e, p| {
            assert_eq!(e, speaker);
            assert_eq!(p, &[13; 192]);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            port.playback(&mut r, 7, &request, &auth, |_, _| panic!()),
            Err(Error::InvalidRequest)
        );
        request[..HEADER_BYTES].copy_from_slice(&header(Direction::Output, 2));
        assert_eq!(
            port.playback(&mut r, 7, &request, &auth, |_, _| Err(
                Error::DriverUnavailable
            )),
            Err(Error::DriverUnavailable)
        );
        assert_eq!(
            port.playback(&mut r, 7, &request, &auth, |_, _| panic!()),
            Err(Error::Denied)
        );
    }
}

#[cfg(test)]
#[path = "pcm_service_fixture.rs"]
mod service_fixture;
