//! Drive independently admitted requests with one read per handle per turn.
//!
//! A pending read retains the stream and its reply offset. Give the other
//! ready handles a turn while waiting for owner progress. The fixed number
//! of turns in this example stands in for scheduler notifications.

use core::{
    cell::Cell,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    task::Poll,
};
use mrml_tor::{
    Connect, ConsumerSlot, ConsumerSlotStatus, Destination, Error, FixedReply, FixedReplyProgress,
    Isolation, RetirementStatus,
};

use super::{CloseOffer, FixtureOwner, Step};

/// Dispatch, read, and retire two socket-free requests.
pub fn run() {
    let mut replies = [[0; 4]; 2];
    let mut output = [[0; 4]; 2];
    run_with_buffers(&mut replies, &mut output);
    assert_eq!(output, [*b"slow", *b"fast"]);
}

/// Run the bounded exchange with caller-owned reply and result storage.
///
/// Each reader borrows one stream and reply buffer. Completed replies are
/// copied to the result array after their respective owners confirm drain.
pub fn run_with_buffers(replies: &mut [[u8; 4]; 2], output: &mut [[u8; 4]; 2]) {
    let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
    let requests = [1, 2].map(|label| Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    });
    let slots = requests.map(|request| ConsumerSlot::new(destination, request.isolation));
    assert!(
        slots
            .iter()
            .all(|slot| slot.status() == ConsumerSlotStatus::Available)
    );

    let inputs = [*b"slow", *b"fast"];
    let ready = [Cell::new(false), Cell::new(true)];
    let drained = [Cell::new(false), Cell::new(false)];
    let fast_close = Cell::new(CloseOffer::Blocked);
    let [mut slow, mut fast] = [0, 1].map(|index| {
        let mut stream = slots[index]
            .connect(requests[index], |admitted| {
                Ok(FixtureOwner {
                    admitted,
                    step: Step::Begin,
                    input: &inputs[index],
                    echoed: 0,
                    echo_ready: &ready[index],
                    drained: &drained[index],
                    close_offer: (index == 1).then_some(&fast_close),
                })
            })
            .unwrap();
        assert_eq!(stream.poll_send_end(), Err(Error::NotOpen));
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(&inputs[index]), Ok(Poll::Ready(4)));
        stream
    });

    let prior_output = *output;
    let [slow_reply, fast_reply] = replies;
    let budget = NonZeroUsize::MIN;
    let reading = |filled| FixedReplyProgress::Reading {
        filled,
        remaining: 4 - filled,
    };
    let progress_steps = [
        reading(1),
        reading(2),
        reading(3),
        FixedReplyProgress::Complete,
    ];
    {
        let mut slow_reader = FixedReply::new(&mut slow, slow_reply);
        {
            let mut fast_reader = FixedReply::new(&mut fast, fast_reply);
            for expected in progress_steps {
                assert_eq!(slow_reader.poll_step(budget), Ok(Poll::Pending));
                assert_eq!(slow_reader.progress(), reading(0));
                assert_eq!(fast_reader.poll_step(budget), Ok(Poll::Ready(expected)));
            }
        }

        assert_eq!(*fast_reply, inputs[1]);
        assert_eq!(fast.poll_send_end(), Ok(Poll::Pending));
        assert_eq!(fast_close.get(), CloseOffer::Blocked);
        assert_eq!(fast.poll_write(b"more"), Err(Error::Cancelled));
        assert_eq!(slots[1].status(), ConsumerSlotStatus::Reserved);
        assert!(matches!(
            slots[1].connect(requests[1], |_| -> Result<FixtureOwner<'_>, Error> {
                panic!("the closing stream still owns the reservation")
            }),
            Err(Error::Unavailable)
        ));

        ready[0].set(true);
        for expected in progress_steps {
            assert_eq!(slow_reader.poll_step(budget), Ok(Poll::Ready(expected)));
        }
    }

    assert_eq!(*slow_reply, inputs[0]);
    let mut slow_retirement = slow.retire_with(*slow_reply);
    assert_eq!(slow_retirement.poll_complete(), Ok(Poll::Pending));
    assert_eq!(output[0], prior_output[0]);
    drained[0].set(true);
    assert_eq!(slots[0].status(), ConsumerSlotStatus::Reserved);
    output[0] = match slow_retirement.poll_complete().unwrap() {
        Poll::Ready(reply) => reply,
        Poll::Pending => panic!("slow owner has acknowledged drain"),
    };
    assert_eq!(slow_retirement.poll_complete(), Err(Error::Cancelled));
    assert_eq!(output[0], inputs[0]);
    assert_eq!(output[1], prior_output[1]);
    assert_eq!(slots[0].status(), ConsumerSlotStatus::Available);
    assert_eq!(slots[1].status(), ConsumerSlotStatus::Reserved);

    fast_close.set(CloseOffer::Ready);
    assert_eq!(fast.poll_send_end(), Ok(Poll::Ready(())));
    assert_eq!(fast_close.get(), CloseOffer::Accepted);
    assert_eq!(fast.poll_send_end(), Ok(Poll::Ready(())));
    assert_eq!(fast.poll_write(b"more"), Err(Error::Cancelled));

    let mut fast_retirement = fast.retire_with(*fast_reply);
    assert_eq!(fast_retirement.poll_complete(), Ok(Poll::Pending));
    drained[1].set(true);
    assert_eq!(fast_retirement.status(), RetirementStatus::Pending);
    assert_eq!(slots[1].status(), ConsumerSlotStatus::Reserved);
    assert_eq!(output[1], prior_output[1]);
    output[1] = match fast_retirement.poll_complete().unwrap() {
        Poll::Ready(reply) => reply,
        Poll::Pending => panic!("fast owner has acknowledged drain"),
    };
    assert_eq!(fast_retirement.poll_complete(), Err(Error::Cancelled));
    assert_eq!(fast_retirement.status(), RetirementStatus::Delivered);
    assert_eq!(slots[1].status(), ConsumerSlotStatus::Available);
    assert_eq!(*output, inputs);
}

#[cfg(test)]
#[test]
fn bounded_turns_advance_a_ready_peer_while_the_other_waits() {
    run();
}
