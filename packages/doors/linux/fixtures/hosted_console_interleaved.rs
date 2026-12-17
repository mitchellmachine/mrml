//! Interleave two caller-owned Linux console sessions under a bounded output budget.

#![forbid(unsafe_code)]

use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    console::{ConsoleDrive, ConsoleSession},
    descriptor::WriteByteCount,
    input::FiniteInput,
};

struct BoundedSink {
    bytes: [u8; 6],
    budget: usize,
    occupied: usize,
}

impl BoundedSink {
    fn new(budget: usize) -> Self {
        Self {
            bytes: [b'.'; 6],
            budget,
            occupied: 0,
        }
    }

    fn offer(&mut self, pending: &[u8]) -> Option<WriteByteCount> {
        let available = self.budget.checked_sub(self.occupied)?;
        let accepted = pending.len().min(available);
        let end = append(
            &mut self.bytes,
            self.occupied,
            self.budget,
            &pending[..accepted],
        )?;
        let count = WriteByteCount::from_prefix_growth(
            pending.len() as u64,
            self.occupied as u64,
            end as u64,
        )?;
        self.occupied = end;
        Some(count)
    }

    fn read_into(&mut self, destination: &mut [u8]) -> usize {
        let count = destination.len().min(self.occupied);
        destination[..count].copy_from_slice(&self.bytes[..count]);
        self.bytes.copy_within(count..self.occupied, 0);
        self.occupied -= count;
        count
    }
}

struct HostedCaller<'session, 'input> {
    session: ConsoleSession<'session, 'input>,
    sink: BoundedSink,
    wait: Option<LinuxWaitStatus>,
}

impl HostedCaller<'_, '_> {
    fn drive(
        &mut self,
        expected_offer: Option<&[u8]>,
        observe_wait: impl FnOnce() -> LinuxWaitStatus,
    ) -> ConsoleDrive {
        let sink = &mut self.sink;
        let progress = self
            .session
            .drive(|pending| {
                assert_eq!(Some(pending), expected_offer);
                sink.offer(pending)
            })
            .unwrap();
        if progress == ConsoleDrive::Eof && self.wait.is_none() {
            self.wait = Some(observe_wait());
        }
        progress
    }
}

fn progress(bytes: i64) -> ConsoleDrive {
    ConsoleDrive::Progress(WriteByteCount::new(bytes).unwrap())
}

fn unexpected_wait() -> LinuxWaitStatus {
    panic!("wait was observed outside the first EOF of this session")
}

#[test]
fn saturated_session_preserves_peer_progress_and_independent_waits() {
    let mut left_input = FiniteInput::new(b"abcdef");
    let mut right_input = FiniteInput::new(b"XYZ!?");
    let mut left_scratch = [0; 4];
    let mut right_scratch = [0; 3];
    let mut left = HostedCaller {
        session: ConsoleSession::new(&mut left_input, &mut left_scratch).unwrap(),
        sink: BoundedSink::new(2),
        wait: None,
    };
    let mut right = HostedCaller {
        session: ConsoleSession::new(&mut right_input, &mut right_scratch).unwrap(),
        sink: BoundedSink::new(5),
        wait: None,
    };

    assert_eq!(left.drive(Some(b"abcd"), unexpected_wait), progress(2));
    assert_eq!(right.drive(Some(b"XYZ"), unexpected_wait), progress(3));
    assert_eq!(
        left.drive(Some(b"cd"), unexpected_wait),
        ConsoleDrive::WouldBlock
    );
    assert_eq!(&left.sink.bytes, b"ab....");
    assert_eq!(&right.sink.bytes, b"XYZ...");
    assert_eq!(right.sink.occupied, 3);
    assert_eq!(right.wait, None);

    // The peer still offers its own next bytes after the saturated drive.
    assert_eq!(right.drive(Some(b"!?"), unexpected_wait), progress(2));
    assert_eq!(
        right.drive(None, || LinuxWaitStatus::from_raw(7 << 8).unwrap()),
        ConsoleDrive::Eof
    );
    let right_wait = Some(LinuxWaitStatus::Terminated(LinuxTermination::Exited(7)));
    assert_eq!(right.wait, right_wait);
    assert_eq!(left.wait, None);
    assert_eq!(
        left.drive(Some(b"cd"), unexpected_wait),
        ConsoleDrive::WouldBlock
    );

    // Make the remaining space in the same caller-owned buffer available.
    left.sink.budget = left.sink.bytes.len();
    assert_eq!(left.drive(Some(b"cd"), unexpected_wait), progress(2));
    assert_eq!(left.drive(Some(b"ef"), unexpected_wait), progress(2));
    assert_eq!(right.drive(None, unexpected_wait), ConsoleDrive::Eof);
    assert_eq!(right.wait, right_wait);
    assert_eq!(
        left.drive(None, || LinuxWaitStatus::from_raw(0).unwrap()),
        ConsoleDrive::Eof
    );
    let left_wait = Some(LinuxWaitStatus::Terminated(LinuxTermination::Exited(0)));
    assert_eq!(left.wait, left_wait);
    assert_eq!(left.drive(None, unexpected_wait), ConsoleDrive::Eof);
    assert_eq!(left.wait, left_wait);
    assert_eq!(&left.sink.bytes, b"abcdef");
    assert_eq!(&right.sink.bytes, b"XYZ!?.");
}

#[test]
fn fixed_capacity_sink_resumes_after_consumer_reads() {
    let mut input = FiniteInput::new(b"abcd");
    let mut scratch = [0; 4];
    let mut caller = HostedCaller {
        session: ConsoleSession::new(&mut input, &mut scratch).unwrap(),
        sink: BoundedSink::new(2),
        wait: None,
    };
    let mut drained = *b"....";

    assert_eq!(caller.drive(Some(b"abcd"), unexpected_wait), progress(2));
    assert_eq!(
        caller.drive(Some(b"cd"), unexpected_wait),
        ConsoleDrive::WouldBlock
    );
    assert_eq!(&caller.sink.bytes[..caller.sink.occupied], b"ab");

    assert_eq!(caller.sink.read_into(&mut drained[..1]), 1);
    assert_eq!(&drained, b"a...");
    assert_eq!(&caller.sink.bytes[..caller.sink.occupied], b"b");
    assert_eq!(caller.drive(Some(b"cd"), unexpected_wait), progress(1));
    assert_eq!(
        caller.drive(Some(b"d"), unexpected_wait),
        ConsoleDrive::WouldBlock
    );
    assert_eq!(&caller.sink.bytes[..caller.sink.occupied], b"bc");

    assert_eq!(caller.sink.read_into(&mut drained[1..3]), 2);
    assert_eq!(&drained, b"abc.");
    assert_eq!(caller.drive(Some(b"d"), unexpected_wait), progress(1));
    assert_eq!(caller.sink.read_into(&mut drained[3..]), 1);
    assert_eq!(&drained, b"abcd");
    assert_eq!(caller.sink.occupied, 0);
    assert_eq!(caller.wait, None);
}
