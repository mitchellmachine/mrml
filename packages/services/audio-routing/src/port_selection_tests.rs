//! Hosted service entry: decode control frames, dispatch, then transfer synthetic
//! samples using the stream identifiers returned to the requesting clients.
use super::*;
use crate::{
    Grants, Router,
    inventory::{Event, Publisher},
};
use Direction::{Input, Output};
type Directory = Router<4, 4>;
struct Policy;
impl Grants for Policy {
    fn permits(&self, c: u64, e: Endpoint, g: u64) -> bool {
        match e.direction {
            Input => c == 7 && g == 17,
            Output => c == 8 && g == 18,
        }
    }
}
impl ControlGrants for Policy {
    fn inspect(&self, c: u64, g: u64) -> bool {
        c == 1 && g == 11
    }
    fn select_default(&self, c: u64, _: Endpoint, g: u64) -> bool {
        c == 1 && g == 12
    }
}
fn call(r: &mut Directory, c: u64, g: u64, b: &[u8]) -> Option<Reply> {
    dispatch(r, c, g, Request::decode(b)?, &Policy)
}
fn lookup(r: &mut Directory, port: u16, d: Direction) -> Option<Endpoint> {
    let [lo, hi] = port.to_le_bytes();
    match call(r, 1, 11, &[1, 6, lo, hi, d as u8]) {
        Some(Reply::Endpoint(e)) => e,
        other => panic!("unexpected lookup {other:?}"),
    }
}
fn endpoint_call(r: &mut Directory, c: u64, g: u64, op: u8, e: Endpoint) -> Option<Reply> {
    let mut b = [0; 14];
    b[..2].copy_from_slice(&[1, op]);
    b[2..].copy_from_slice(&e.encode());
    call(r, c, g, &b)
}
fn open(r: &mut Directory, e: Endpoint) -> u64 {
    let (c, g) = if e.direction == Input {
        (7, 17)
    } else {
        (8, 18)
    };
    match endpoint_call(r, c, g, 4, e) {
        Some(Reply::Opened(id)) => id,
        _ => panic!("open failed"),
    }
}
#[test]
fn independent_ports_survive_default_removal_and_reconnect() {
    let mut r = Directory::default();
    let mut pubs = [
        Publisher::new(10, Input),
        Publisher::new(10, Output),
        Publisher::new(20, Input),
        Publisher::new(30, Output),
    ];
    for p in &mut pubs {
        assert!(p.receive(&Event::Attach(1).encode(), &mut r));
    }
    let a = lookup(&mut r, 10, Input).unwrap();
    let b = lookup(&mut r, 10, Output).unwrap();
    let c = lookup(&mut r, 20, Input).unwrap();
    let d = lookup(&mut r, 30, Output).unwrap();
    for e in [c, d] {
        assert_eq!(endpoint_call(&mut r, 1, 12, 3, e), Some(Reply::Applied));
    }
    let [ai, bo, ci, do_] = [a, b, c, d].map(|e| open(&mut r, e));
    for period in 0..3 {
        for (stream, e) in [(ai, a), (ci, c)] {
            let input = r
                .capture_period(7, stream, &Policy, |selected, pcm| {
                    assert_eq!(selected, e);
                    pcm.fill(selected.port as i16 + period);
                    Some(())
                })
                .unwrap();
            assert_eq!(input, [e.port as i16 + period; 48]);
        }
        for (stream, e) in [(bo, b), (do_, d)] {
            let samples = [period + e.port as i16; 48];
            r.play_period(8, stream, &Policy, &samples, |selected, data| {
                assert_eq!(selected, e);
                assert_eq!(data, &samples);
                Some(())
            })
            .unwrap();
        }
    }
    for (index, e, fallback, other_default, stream, client) in
        [(2, c, a, d, ci, 7), (3, d, b, a, do_, 8)]
    {
        assert!(pubs[index].receive(&Event::Withdraw(1).encode(), &mut r));
        assert_eq!(
            call(&mut r, 1, 11, &[1, 2, e.direction as u8]),
            Some(Reply::Endpoint(Some(fallback)))
        );
        assert_eq!(
            call(&mut r, 1, 11, &[1, 2, other_default.direction as u8]),
            Some(Reply::Endpoint(Some(other_default)))
        );
        assert!(r.transfer(client, stream, e.direction, &Policy).is_none());
        assert!(pubs[index].receive(&Event::Attach(2).encode(), &mut r));
        assert_ne!(lookup(&mut r, e.port, e.direction), Some(e));
        assert_eq!(r.default_for(e.direction), Some(fallback));
        assert!(endpoint_call(&mut r, client, if client == 7 { 17 } else { 18 }, 4, e).is_none());
        assert!(!pubs[index].receive(&Event::Withdraw(1).encode(), &mut r));
    }
    assert_eq!(r.transfer(7, ai, Input, &Policy), Some(a));
    assert_eq!(r.transfer(8, bo, Output, &Policy), Some(b));
    pubs[0].disconnect(&mut r);
    pubs[2].disconnect(&mut r);
    assert_eq!(call(&mut r, 1, 11, &[1, 2, 1]), Some(Reply::Endpoint(None)));
    assert_eq!(r.default_for(Output), Some(b));
}
#[test]
fn absent_direction_is_visible_only_to_inspectors_and_cannot_open() {
    let mut r = Directory::default();
    let mut output = Publisher::new(513, Output);
    let mut input = Publisher::new(514, Input);
    for p in [&mut output, &mut input] {
        assert!(p.receive(&Event::Attach(1).encode(), &mut r));
    }
    assert_eq!(lookup(&mut r, 513, Input), None);
    assert_eq!(lookup(&mut r, 514, Output), None);
    assert_eq!(call(&mut r, 7, 17, &[1, 6, 1, 2, 1]), None);
    assert_eq!(call(&mut r, 1, 11, &[1, 6, 1, 2, 2]), None);
    for (port, actual, wrong, c, g) in [(513, Output, Input, 7, 17), (514, Input, Output, 8, 18)] {
        let e = lookup(&mut r, port, actual).unwrap();
        let fabricated = Endpoint {
            direction: wrong,
            ..e
        };
        assert_eq!(endpoint_call(&mut r, c, g, 4, fabricated), None);
        assert_eq!(endpoint_call(&mut r, 1, 12, 3, fabricated), None);
        assert_eq!(r.default_for(actual), Some(e));
    }
}

#[test]
fn revoked_selected_input_does_not_disclose_the_pending_period() {
    use core::cell::Cell;
    struct Revocable(Cell<bool>);
    impl Grants for Revocable {
        fn permits(&self, c: u64, e: Endpoint, g: u64) -> bool {
            self.0.get() && Policy.permits(c, e, g)
        }
    }
    let auth = Revocable(Cell::new(true));
    let mut r = Directory::default();
    let a = r.attach(7, Input).unwrap();
    let stream = open(&mut r, a);
    assert_eq!(
        r.capture_period(7, stream, &auth, |_, samples| {
            samples.fill(516);
            auth.0.set(false);
            Some(())
        }),
        None
    );
    auth.0.set(true);
    assert!(
        r.capture_period(7, stream, &auth, |_, _| panic!("stale input ran"))
            .is_none()
    );
}
