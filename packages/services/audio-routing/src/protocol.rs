//! Version-one control request payload. Authenticated transport supplies the
//! caller identity and capabilities out of band. Integers never confer rights.
use crate::{Direction, Endpoint};
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Enumerate { index: u16 },
    GetDefault(Direction),
    ResolvePort { port: u16, direction: Direction },
    SetDefault(Endpoint),
    Open(Endpoint),
    Close { stream: u64 },
}
impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&1, body) = bytes.split_first()? else {
            return None;
        };
        match body {
            [1, lo, hi] => Some(Self::Enumerate {
                index: u16::from_le_bytes([*lo, *hi]),
            }),
            [6, lo, hi, d @ (0 | 1)] => Some(Self::ResolvePort {
                port: u16::from_le_bytes([*lo, *hi]),
                direction: if *d == 0 {
                    Direction::Output
                } else {
                    Direction::Input
                },
            }),
            [2, 0] => Some(Self::GetDefault(Direction::Output)),
            [2, 1] => Some(Self::GetDefault(Direction::Input)),
            [3, record @ ..] => Some(Self::SetDefault(Endpoint::decode(record)?)),
            [4, record @ ..] => Some(Self::Open(Endpoint::decode(record)?)),
            [5, serial @ ..] => {
                let stream = u64::from_le_bytes(serial.try_into().ok()?);
                (stream != 0).then_some(Self::Close { stream })
            }
            _ => None,
        }
    }
}
/// Authorization for directory inspection or changing a default is supplied
/// by the authenticated control transport, separately from PCM stream grants.
pub trait ControlGrants: crate::Grants {
    fn inspect(&self, client: u64, grant: u64) -> bool;
    fn select_default(&self, client: u64, endpoint: Endpoint, grant: u64) -> bool;
}
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Endpoint(Option<Endpoint>),
    Opened(u64),
    Applied,
}
pub fn dispatch<const P: usize, const S: usize>(
    router: &mut crate::Router<P, S>,
    client: u64,
    grant: u64,
    request: Request,
    auth: &impl ControlGrants,
) -> Option<Reply> {
    match request {
        Request::Enumerate { index } if auth.inspect(client, grant) => {
            Some(Reply::Endpoint(router.enumerate().nth(usize::from(index))))
        }
        Request::ResolvePort { port, direction } if auth.inspect(client, grant) => {
            Some(Reply::Endpoint(
                router
                    .enumerate()
                    .find(|e| e.port == port && e.direction == direction),
            ))
        }
        Request::GetDefault(d) if auth.inspect(client, grant) => {
            Some(Reply::Endpoint(router.default_for(d)))
        }
        Request::SetDefault(e)
            if auth.select_default(client, e, grant) && router.select_default(e) =>
        {
            Some(Reply::Applied)
        }
        Request::Open(e) => Some(Reply::Opened(router.open(client, e, grant, auth)?)),
        Request::Close { stream } if router.close(client, stream) => Some(Reply::Applied),
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_requests_only() {
        assert_eq!(
            Request::decode(&[1, 1, 3, 0]),
            Some(Request::Enumerate { index: 3 })
        );
        assert_eq!(
            Request::decode(&[1, 2, 1]),
            Some(Request::GetDefault(Direction::Input))
        );
        for b in [
            &[2, 2, 1][..],
            &[1, 2, 2],
            &[1, 2, 0, 0],
            &[1, 4],
            &[1, 5, 1],
        ] {
            assert_eq!(Request::decode(b), None)
        }
        let e = Endpoint {
            port: 8,
            generation: 3,
            direction: Direction::Output,
        };
        let mut b = [0; 14];
        b[..2].copy_from_slice(&[1, 4]);
        b[2..].copy_from_slice(&e.encode());
        assert_eq!(Request::decode(&b), Some(Request::Open(e)));
        b[6..].fill(0);
        assert_eq!(Request::decode(&b), None);
    }
}

#[cfg(test)]
#[path = "port_selection_tests.rs"]
mod port_selection_tests;
