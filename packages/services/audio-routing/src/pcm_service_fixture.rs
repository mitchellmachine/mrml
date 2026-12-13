//! Process-local protocol exercise. Each receiver owns its own directory and
//! grant table. Only the USB endpoint backend is a generated sample source/sink.
use super::*;
use core::cell::Cell;
use mrml_audio_usb::{Capture, IsochronousIn, IsochronousOut, Playback};

struct Permission {
    principal: u64,
    endpoint: Endpoint,
    grant: u64,
    live: Cell<bool>,
}
impl Grants for Permission {
    fn permits(&self, client: u64, e: Endpoint, g: u64) -> bool {
        self.live.get() && (client, e, g) == (self.principal, self.endpoint, self.grant)
    }
}
struct Edge {
    directory: Router<1, 1>,
    permission: Permission,
    port: StreamPort,
}
impl Edge {
    fn new(principal: u64, port: u16, direction: Direction, grant: u64) -> Self {
        let mut directory = Router::default();
        let endpoint = directory.attach(port, direction).unwrap();
        let permission = Permission {
            principal,
            endpoint,
            grant,
            live: Cell::new(true),
        };
        let port =
            StreamPort::open(&mut directory, principal, endpoint, grant, &permission).unwrap();
        Self {
            directory,
            permission,
            port,
        }
    }
    fn key(&self) -> (u64, u64) {
        (self.port.client, self.port.stream)
    }
    fn cancel(&mut self) {
        self.port.close(&mut self.directory)
    }
    fn reopen(&mut self) -> StreamPort {
        let old = self.key();
        let p = &self.permission;
        p.live.set(true);
        let next =
            StreamPort::open(&mut self.directory, p.principal, p.endpoint, p.grant, p).unwrap();
        assert_ne!((next.client, next.stream), old);
        core::mem::replace(&mut self.port, next)
    }
}
fn signal(seed: i16) -> Period {
    let mut pcm = [0; PERIOD_BYTES];
    for (i, frame) in pcm.chunks_exact_mut(4).enumerate() {
        let left = seed + 23 * i as i16;
        frame[..2].copy_from_slice(&left.to_le_bytes());
        frame[2..].copy_from_slice(&(-left - 3).to_le_bytes());
    }
    pcm
}
fn check(pcm: &Period, seed: i16) {
    for i in 0..48 {
        let offset = 4 * i;
        assert_eq!(
            i16::from_le_bytes([pcm[offset], pcm[offset + 1]]),
            seed + 23 * i as i16
        );
        assert_eq!(
            i16::from_le_bytes([pcm[offset + 2], pcm[offset + 3]]),
            -seed - 23 * i as i16 - 3
        );
    }
}
struct Sink<'a>(&'a Cell<Option<Period>>);
impl IsochronousOut for Sink<'_> {
    type Error = ();
    fn send_frame(&mut self, pcm: &Period) -> Result<usize, ()> {
        self.0.set(Some(*pcm));
        Ok(PERIOD_BYTES)
    }
}
struct Source<'a> {
    seed: i16,
    calls: &'a Cell<usize>,
}
impl IsochronousIn for Source<'_> {
    type Error = ();
    fn receive_frame(&mut self, pcm: &mut Period) -> Result<usize, ()> {
        self.calls.set(self.calls.get() + 1);
        *pcm = signal(self.seed);
        Ok(PERIOD_BYTES)
    }
}

#[test]
fn playback_crosses_two_scoped_receivers_and_rejects_replay() {
    let mut client = Edge::new(7, 12, Direction::Output, 11);
    let mut driver = Edge::new(8, 3, Direction::Output, 29);
    assert_ne!(client.key(), driver.key());
    let observed = Cell::new(None);
    let mut usb = Playback::from_bound_pipe(Sink(&observed));
    for sequence in 1..=2 {
        let seed = -300 + (sequence as i16) * 71;
        let request = output_request(sequence, &signal(seed));
        client
            .port
            .playback(
                &mut client.directory,
                7,
                &request,
                &client.permission,
                |client_endpoint, period| {
                    assert_eq!(client_endpoint, client.permission.endpoint);
                    driver.port.playback(
                        &mut driver.directory,
                        8,
                        &output_request(sequence, period),
                        &driver.permission,
                        |driver_endpoint, pcm| {
                            assert_eq!(driver_endpoint, driver.permission.endpoint);
                            usb.submit(pcm)
                                .then_some(())
                                .ok_or(Error::DriverUnavailable)
                        },
                    )
                },
            )
            .unwrap();
        check(&observed.take().unwrap(), seed);
        assert_eq!(
            driver.port.playback(
                &mut driver.directory,
                8,
                &request,
                &driver.permission,
                |_, _| panic!("driver replay")
            ),
            Err(Error::InvalidRequest)
        );
        assert_eq!(
            client.port.playback(
                &mut client.directory,
                7,
                &request,
                &client.permission,
                |_, _| panic!("client replay")
            ),
            Err(Error::InvalidRequest)
        );
    }
    let cancelled = output_request(3, &signal(143));
    let reply = client.port.playback(
        &mut client.directory,
        7,
        &cancelled,
        &client.permission,
        |_, pcm| {
            driver.permission.live.set(false);
            driver.port.playback(
                &mut driver.directory,
                8,
                &output_request(3, pcm),
                &driver.permission,
                |_, _| panic!("withdrawn playback reached the sink"),
            )
        },
    );
    assert_eq!(reply, Err(Error::Denied));
    assert!(observed.take().is_none());
    driver.permission.live.set(true);
    assert_eq!(
        client.port.playback(
            &mut client.directory,
            7,
            &cancelled,
            &client.permission,
            |_, _| panic!("cancelled client retried")
        ),
        Err(Error::Denied)
    );
    client.cancel();
    driver.cancel();
    usb.withdraw();
    assert!(!usb.submit(&signal(1)));
}

#[derive(Clone, Copy, PartialEq)]
enum Withdrawal {
    None,
    BeforeDriverReply,
    BeforeClientReply,
}
#[test]
fn capture_reply_requires_both_grants_and_old_bindings_stay_dead() {
    for withdrawal in [
        Withdrawal::None,
        Withdrawal::BeforeDriverReply,
        Withdrawal::BeforeClientReply,
    ] {
        let mut client = Edge::new(7, 12, Direction::Input, 11);
        let mut driver = Edge::new(8, 3, Direction::Input, 29);
        assert_ne!(client.key(), driver.key());
        let calls = Cell::new(0);
        let mut usb = Capture::from_bound_input(Source {
            seed: -617,
            calls: &calls,
        });
        let request = header(Direction::Input, 1);
        let result = client.port.capture(
            &mut client.directory,
            7,
            &request,
            &client.permission,
            |_, destination| {
                let reply = driver.port.capture(
                    &mut driver.directory,
                    8,
                    &request,
                    &driver.permission,
                    |_, staged| {
                        *staged = usb.receive().ok_or(Error::DriverUnavailable)?;
                        if withdrawal == Withdrawal::BeforeDriverReply {
                            driver.permission.live.set(false)
                        }
                        Ok(())
                    },
                )?;
                *destination = reply;
                if withdrawal == Withdrawal::BeforeClientReply {
                    client.permission.live.set(false)
                }
                Ok(())
            },
        );
        assert_eq!(calls.get(), 1);
        if withdrawal == Withdrawal::None {
            check(&result.unwrap(), -617)
        } else {
            assert_eq!(result, Err(Error::Denied))
        }
        client.cancel();
        driver.cancel();
        usb.withdraw();
        assert!(usb.receive().is_none());
        let mut old_client = client.reopen();
        let mut old_driver = driver.reopen();
        for (stale, edge) in [
            (&mut old_client, &mut client),
            (&mut old_driver, &mut driver),
        ] {
            assert_eq!(
                stale.capture(
                    &mut edge.directory,
                    edge.permission.principal,
                    &request,
                    &edge.permission,
                    |_, _| panic!("stale source invoked")
                ),
                Err(Error::Denied)
            );
            stale.close(&mut edge.directory);
            let fresh = edge
                .port
                .capture(
                    &mut edge.directory,
                    edge.permission.principal,
                    &request,
                    &edge.permission,
                    |_, pcm| {
                        *pcm = signal(31);
                        Ok(())
                    },
                )
                .unwrap();
            check(&fresh, 31);
        }
        assert_eq!(calls.get(), 1);
    }
}

#[test]
fn withdrawn_output_never_acknowledges_or_replays_an_accepted_period() {
    for revoke_driver in [false, true] {
        let mut client = Edge::new(7, 12, Direction::Output, 11);
        let mut driver = Edge::new(8, 3, Direction::Output, 29);
        let observed = Cell::new(None);
        let mut usb = Playback::from_bound_pipe(Sink(&observed));
        let request = output_request(1, &signal(-24));
        let ack = client.port.playback(
            &mut client.directory,
            7,
            &request,
            &client.permission,
            |_, pcm| {
                let forwarded = output_request(1, pcm);
                driver.port.playback(
                    &mut driver.directory,
                    8,
                    &forwarded,
                    &driver.permission,
                    |_, data| {
                        assert!(usb.submit(data));
                        if revoke_driver {
                            driver.permission.live.set(false)
                        }
                        Ok(())
                    },
                )?;
                if !revoke_driver {
                    client.permission.live.set(false)
                }
                Ok(())
            },
        );
        assert_eq!(ack, Err(Error::Denied));
        check(&observed.take().unwrap(), -24);
        client.permission.live.set(true);
        assert_eq!(
            client.port.playback(
                &mut client.directory,
                7,
                &request,
                &client.permission,
                |_, _| panic!("duplicate period")
            ),
            Err(Error::Denied)
        );
        assert!(observed.get().is_none());
    }
}

#[test]
fn warning_periods_require_the_bound_output_even_after_mute_changes() {
    let mut edge = Edge::new(7, 12, Direction::Output, 11);
    let endpoint = edge.permission.endpoint;
    let mut tone = crate::warning_tone::WarningTone::default();
    let observed = Cell::new(None);
    let mut usb = Playback::from_bound_pipe(Sink(&observed));
    for (sequence, muted) in [(1, false), (2, true), (3, false)] {
        let period = tone.next_period(25, muted).unwrap();
        let request = output_request(sequence, &period);
        assert_eq!(
            edge.port.playback(
                &mut edge.directory,
                8,
                &request,
                &edge.permission,
                |_, _| panic!("unexpected delivery to sibling")
            ),
            Err(Error::Denied)
        );
        edge.port
            .playback(
                &mut edge.directory,
                7,
                &request,
                &edge.permission,
                |dest, pcm| {
                    assert_eq!(dest, endpoint);
                    usb.submit(pcm)
                        .then_some(())
                        .ok_or(Error::DriverUnavailable)
                },
            )
            .unwrap();
        let delivered = observed.take().unwrap();
        assert_eq!(delivered, period);
        assert_eq!(delivered == [0; PERIOD_BYTES], muted);
    }
    edge.permission.live.set(false);
    let request = output_request(4, &tone.next_period(25, false).unwrap());
    assert_eq!(
        edge.port.playback(
            &mut edge.directory,
            7,
            &request,
            &edge.permission,
            |_, _| panic!("withdrawn output received a warning")
        ),
        Err(Error::Denied)
    );
    assert!(observed.take().is_none());
}

// Scripted producer marks describe observations on one timeline. A bracket
// spanning the deadline does not establish when the thread became runnable.
#[derive(Clone, Copy)]
enum WaitMarks {
    Unmarked,
    NoSleep { first_check: u64 },
    Sleep { enter: u64, returned: u64 },
}

#[derive(Debug, PartialEq, Eq)]
enum SinkDeadline {
    Met,
    AlreadyLateAtCheck,
    InsideSleepBracket,
    AfterSleepReturn,
    DuringService,
    UnknownBeforeService,
}

fn sink_deadline(
    deadline: u64,
    marks: WaitMarks,
    producer_start: u64,
    sink_accepted: u64,
) -> SinkDeadline {
    if sink_accepted <= deadline {
        return SinkDeadline::Met;
    }
    if producer_start <= deadline {
        return SinkDeadline::DuringService;
    }
    match marks {
        WaitMarks::NoSleep { first_check } if first_check > deadline => {
            SinkDeadline::AlreadyLateAtCheck
        }
        WaitMarks::Sleep { enter, returned } if enter <= deadline && deadline < returned => {
            SinkDeadline::InsideSleepBracket
        }
        WaitMarks::Sleep { returned, .. } if returned <= deadline => SinkDeadline::AfterSleepReturn,
        _ => SinkDeadline::UnknownBeforeService,
    }
}

#[test]
fn scripted_producer_marks_classify_release_to_sink_deadlines() {
    use SinkDeadline::*;
    use WaitMarks::*;

    // One or ten 1 ms wire packets per release. Use microseconds on a
    // scripted timeline and the final packet as the fixture sink endpoint.
    for packets in [1_u64, 10] {
        let release = packets * 1_000;
        let deadline = release + packets * 1_000;
        let wake = Sleep {
            enter: release - 20,
            returned: deadline + 1,
        };
        let early_return = Sleep {
            enter: release - 20,
            returned: deadline,
        };
        for (marks, start, last_accept, expected) in [
            (Unmarked, release, deadline, Met),
            (Unmarked, release, deadline + 1, DuringService),
            (Unmarked, deadline + 2, deadline + 12, UnknownBeforeService),
            (wake, deadline + 2, deadline + 12, InsideSleepBracket),
            (early_return, deadline + 2, deadline + 12, AfterSleepReturn),
            (
                NoSleep {
                    first_check: deadline + 1,
                },
                deadline + 2,
                deadline + 12,
                AlreadyLateAtCheck,
            ),
        ] {
            let mut client = Edge::new(7, 12, Direction::Output, 11);
            let mut driver = Edge::new(8, 3, Direction::Output, 29);
            let observed = Cell::new(None);
            let mut usb = Playback::from_bound_pipe(Sink(&observed));
            let mut sink_accepted = None;
            for sequence in 1..=packets {
                let seed = -300 + sequence as i16 * 71;
                let request = output_request(sequence, &signal(seed));
                client
                    .port
                    .playback(
                        &mut client.directory,
                        7,
                        &request,
                        &client.permission,
                        |client_endpoint, period| {
                            assert_eq!(client_endpoint, client.permission.endpoint);
                            driver.port.playback(
                                &mut driver.directory,
                                8,
                                &output_request(sequence, period),
                                &driver.permission,
                                |driver_endpoint, pcm| {
                                    assert_eq!(driver_endpoint, driver.permission.endpoint);
                                    if !usb.submit(pcm) {
                                        return Err(Error::DriverUnavailable);
                                    }
                                    let stamp = last_accept - (packets - sequence);
                                    assert!(stamp >= start);
                                    sink_accepted = Some(stamp);
                                    Ok(())
                                },
                            )
                        },
                    )
                    .unwrap();
                check(&observed.take().unwrap(), seed);
            }
            let accepted = sink_accepted.unwrap();
            assert_eq!(accepted, last_accept);
            assert_eq!(
                sink_deadline(deadline, marks, start, accepted),
                expected,
                "{packets} packets"
            );
        }
    }
}
