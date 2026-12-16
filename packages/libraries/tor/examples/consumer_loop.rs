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

#[cfg(test)]
#[test]
fn ready_owners_advance_one_step_per_turn_and_deliver_in_drain_order() {
    let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
    let requests = [1, 2].map(|label| Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    });
    let slots = requests.map(|request| ConsumerSlot::new(destination, request.isolation));
    let inputs = [*b"ab", *b"xy"];
    let ready = Cell::new(true);
    let drained = [Cell::new(false), Cell::new(false)];
    let [mut left, mut right] = [0, 1].map(|index| {
        let mut stream = slots[index]
            .connect(requests[index], |admitted| {
                Ok(FixtureOwner {
                    admitted,
                    step: Step::Begin,
                    input: &inputs[index],
                    echoed: 0,
                    echo_ready: &ready,
                    drained: &drained[index],
                    close_offer: None,
                })
            })
            .unwrap();
        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert_eq!(stream.poll_write(&inputs[index]), Ok(Poll::Ready(2)));
        stream
    });

    let mut left_reply = [0; 2];
    let mut right_reply = [0; 2];
    {
        let mut left_reader = FixedReply::new(&mut left, &mut left_reply);
        let mut right_reader = FixedReply::new(&mut right, &mut right_reply);
        let initial = FixedReplyProgress::Reading {
            filled: 0,
            remaining: 2,
        };
        let halfway = FixedReplyProgress::Reading {
            filled: 1,
            remaining: 1,
        };
        let complete = FixedReplyProgress::Complete;
        let budget = NonZeroUsize::MIN;
        for (before, after) in [(initial, halfway), (halfway, complete)] {
            assert_eq!(left_reader.progress(), before);
            assert_eq!(right_reader.progress(), before);
            assert_eq!(left_reader.poll_step(budget), Ok(Poll::Ready(after)));
            assert_eq!(right_reader.progress(), before);
            assert_eq!(right_reader.poll_step(budget), Ok(Poll::Ready(after)));
            assert_eq!(left_reader.progress(), after);
        }
    }
    assert_eq!([left_reply, right_reply], inputs);

    let mut left_result = left.retire_with(left_reply);
    let mut right_result = right.retire_with(right_reply);
    assert_eq!(left_result.poll_complete(), Ok(Poll::Pending));
    assert_eq!(right_result.poll_complete(), Ok(Poll::Pending));
    drained[1].set(true);
    assert_eq!(left_result.poll_complete(), Ok(Poll::Pending));
    assert_eq!(right_result.poll_complete(), Ok(Poll::Ready(inputs[1])));
    assert_eq!(right_result.status(), RetirementStatus::Delivered);
    assert_eq!(right_result.poll_complete(), Err(Error::Cancelled));
    assert_eq!(slots[0].status(), ConsumerSlotStatus::Reserved);
    assert_eq!(slots[1].status(), ConsumerSlotStatus::Available);

    drained[0].set(true);
    assert_eq!(left_result.poll_complete(), Ok(Poll::Ready(inputs[0])));
    assert_eq!(left_result.status(), RetirementStatus::Delivered);
    assert_eq!(left_result.poll_complete(), Err(Error::Cancelled));
    assert_eq!(slots[0].status(), ConsumerSlotStatus::Available);
}

#[cfg(test)]
#[test]
fn cancellation_before_first_progress_leaves_the_other_reply_intact() {
    use mrml_tor::StreamStatus;

    let destination = Destination::new("echo.example", NonZeroU16::MIN).unwrap();
    let requests = [1, 2].map(|label| Connect {
        destination,
        isolation: Isolation(NonZeroU64::new(label).unwrap()),
        deadline: 10 + label,
    });
    let slots = requests.map(|request| ConsumerSlot::new(destination, request.isolation));
    let ready = Cell::new(false);
    let drained = [Cell::new(false), Cell::new(false)];
    let payload = b"ok";
    let [mut cancelled, mut active] = [0, 1].map(|index| {
        slots[index]
            .connect(requests[index], |admitted| {
                Ok(FixtureOwner {
                    admitted,
                    step: Step::Begin,
                    input: payload,
                    echoed: 0,
                    echo_ready: &ready,
                    drained: &drained[index],
                    close_offer: None,
                })
            })
            .unwrap()
    });

    assert_eq!(active.poll_open(), Ok(Poll::Pending));
    assert_eq!(active.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(active.poll_write(payload), Ok(Poll::Ready(payload.len())));
    let mut reply = [0; 2];
    let mut reader = FixedReply::new(&mut active, &mut reply);
    let budget = NonZeroUsize::MIN;
    assert_eq!(reader.poll_step(budget), Ok(Poll::Pending));
    let initial_progress = FixedReplyProgress::Reading {
        filled: 0,
        remaining: 2,
    };
    assert_eq!(reader.progress(), initial_progress);

    // The first session is cancelled before its opening exchange is polled.
    assert_eq!(cancelled.status(), StreamStatus::Opening);
    cancelled.cancel();
    assert_eq!(cancelled.poll_retire(), Ok(Poll::Pending));
    assert_eq!(reader.progress(), initial_progress);
    assert_eq!(reader.poll_step(budget), Ok(Poll::Pending));
    assert_eq!(reader.progress(), initial_progress);

    ready.set(true);
    assert_eq!(
        reader.poll_step(budget),
        Ok(Poll::Ready(FixedReplyProgress::Reading {
            filled: 1,
            remaining: 1,
        }))
    );
    assert_eq!(
        reader.poll_step(budget),
        Ok(Poll::Ready(FixedReplyProgress::Complete))
    );
    assert_eq!(&reply, payload);
    let mut result = active.retire_with(reply);
    assert_eq!(result.poll_complete(), Ok(Poll::Pending));
    drained[1].set(true);
    assert_eq!(result.poll_complete(), Ok(Poll::Ready(*payload)));
    assert_eq!(slots[1].status(), ConsumerSlotStatus::Available);

    assert_eq!(cancelled.poll_retire(), Ok(Poll::Pending));
    assert_eq!(slots[0].status(), ConsumerSlotStatus::Reserved);
    drained[0].set(true);
    assert_eq!(cancelled.poll_retire(), Ok(Poll::Ready(())));
    assert_eq!(slots[0].status(), ConsumerSlotStatus::Available);
}
