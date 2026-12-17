//! Shared output view and notice transport for hosted Doors fixtures.

use mrml_doors_common::console_bytes::append;
use mrml_doors_linux::{console::ConsoleWriteFinish, descriptor::WriteByteCount};

pub struct BufferedOutput<'a> {
    pub storage: &'a mut [u8],
    pub occupied: usize,
}

impl BufferedOutput<'_> {
    pub fn offer(&mut self, pending: &[u8], limit: usize) -> Option<WriteByteCount> {
        let prefix = &pending[..pending.len().min(limit)];
        let budget = self.storage.len();
        let end = append(self.storage, self.occupied, budget, prefix)?;
        let count = WriteByteCount::from_prefix_growth(
            pending.len() as u64,
            self.occupied as u64,
            end as u64,
        )?;
        self.occupied = end;
        Some(count)
    }

    pub fn offer_available(&mut self, pending: &[u8]) -> Option<WriteByteCount> {
        self.offer(pending, self.storage.len() - self.occupied)
    }

    pub fn drain_into(&mut self, destination: &mut [u8]) -> usize {
        let count = destination.len().min(self.occupied);
        destination[..count].copy_from_slice(&self.storage[..count]);
        self.storage.copy_within(count..self.occupied, 0);
        self.occupied -= count;
        count
    }

    pub fn bytes(&self) -> &[u8] {
        &self.storage[..self.occupied]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadInterest {
    Idle,
    Armed,
    Ready,
    Eof,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ReadyRead {
    Pending,
    Bytes(usize),
    Eof,
}

/// One caller owns both the queue and the writer's finish transition.
pub struct ReadyOutput<'a> {
    queue: BufferedOutput<'a>,
    pub interest: ReadInterest,
    finished: bool,
}

impl<'a> ReadyOutput<'a> {
    pub fn new(storage: &'a mut [u8]) -> Self {
        Self {
            queue: BufferedOutput {
                storage,
                occupied: 0,
            },
            interest: ReadInterest::Idle,
            finished: false,
        }
    }

    pub fn arm_read(&mut self) {
        if self.interest == ReadInterest::Idle {
            self.interest = ReadInterest::Armed;
            self.mark_readable();
        }
    }

    pub fn offer_available(&mut self, bytes: &[u8]) -> Option<WriteByteCount> {
        if self.finished {
            return None;
        }
        let count = self.queue.offer_available(bytes)?;
        self.mark_readable();
        Some(count)
    }

    pub fn finish_with(&mut self, finish: impl FnOnce() -> ConsoleWriteFinish) -> ConsoleWriteFinish {
        let result = finish();
        if result == ConsoleWriteFinish::Finished {
            self.finished = true;
            self.mark_readable();
        }
        result
    }

    pub fn read_ready(&mut self, destination: &mut [u8]) -> ReadyRead {
        if destination.is_empty() || self.interest != ReadInterest::Ready {
            return ReadyRead::Pending;
        }
        let count = self.queue.drain_into(destination);
        if count == 0 {
            debug_assert!(self.finished);
            self.interest = ReadInterest::Eof;
            ReadyRead::Eof
        } else {
            self.interest = ReadInterest::Idle;
            ReadyRead::Bytes(count)
        }
    }

    fn mark_readable(&mut self) {
        if self.interest == ReadInterest::Armed && (self.finished || self.queue.occupied != 0) {
            self.interest = ReadInterest::Ready;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ViewRegistration {
    pub stream: usize,
    pub generation: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum DispatchTurn {
    Discarded(ViewRegistration),
    Read(ViewRegistration, ReadyRead),
}

/// A fixture view owns the two queues and the lifetime of their registrations.
/// Notices are local to this owner and contain no snapshot of bytes or EOF.
pub struct HostedOutputView<'a> {
    pub sinks: [ReadyOutput<'a>; 2],
    active: [Option<ViewRegistration>; 2],
    pending: [Option<ViewRegistration>; 2],
    generation: u64,
}

impl<'a> HostedOutputView<'a> {
    pub fn new(sinks: [ReadyOutput<'a>; 2]) -> Self {
        Self {
            sinks,
            active: [None; 2],
            pending: [None; 2],
            generation: 0,
        }
    }

    pub fn arm(&mut self, stream: usize) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("view generations exhausted");
        self.active[stream] = Some(ViewRegistration {
            stream,
            generation: self.generation,
        });
        self.sinks[stream].arm_read();
    }

    pub fn disconnect(&mut self, stream: usize) {
        // The next registration can still observe queued bytes or producer finish.
        self.active[stream] = None;
    }

    pub fn ready_notice(&self, stream: usize) -> Option<ViewRegistration> {
        if self.sinks[stream].interest == ReadInterest::Ready {
            self.active[stream]
        } else {
            None
        }
    }

    pub fn queue_ready(&mut self, stream: usize) {
        let Some(notice) = self.ready_notice(stream) else {
            return;
        };
        if self
            .pending
            .iter()
            .flatten()
            .any(|queued| queued.stream == stream)
        {
            return;
        }
        let slot = self
            .pending
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("view keeps at most one notice per stream");
        *slot = Some(notice);
    }

    pub fn take_notice(&mut self) -> Option<ViewRegistration> {
        let notice = self.pending[0].take()?;
        self.pending[0] = self.pending[1].take();
        Some(notice)
    }

    pub fn dispatch_turn(&mut self, destinations: &mut [&mut [u8]; 2]) -> Option<DispatchTurn> {
        let notice = self.take_notice()?;
        Some(self.dispatch_notice(notice, destinations))
    }

    pub fn dispatch_notice(
        &mut self,
        notice: ViewRegistration,
        destinations: &mut [&mut [u8]; 2],
    ) -> DispatchTurn {
        let stream = notice.stream;
        if let Some(read) = self.dispatch(notice, destinations[stream]) {
            DispatchTurn::Read(notice, read)
        } else {
            // A replacement can already be ready. Queue it behind the peer.
            self.queue_ready(stream);
            DispatchTurn::Discarded(notice)
        }
    }

    pub fn dispatch(
        &mut self,
        notice: ViewRegistration,
        destination: &mut [u8],
    ) -> Option<ReadyRead> {
        let stream = notice.stream;
        if self.active[stream] != Some(notice) {
            return None;
        }
        let read = self.sinks[stream].read_ready(destination);
        if read != ReadyRead::Pending {
            self.disconnect(stream);
        }
        Some(read)
    }
}

pub fn with_notice_relay(
    consume: impl FnOnce(
        std::sync::mpsc::SyncSender<ViewRegistration>,
        std::sync::mpsc::Receiver<ViewRegistration>,
    ) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    use std::{sync::mpsc::sync_channel, thread};

    thread::scope(|threads| {
        let (submit, submitted) = sync_channel::<ViewRegistration>(0);
        let (deliver, delivered) = sync_channel(1);
        let relay = threads.spawn(move || {
            for notice in submitted {
                if deliver.send(notice).is_err() {
                    break;
                }
            }
        });

        let result = consume(submit, delivered);
        relay.join().map_err(|_| "hosted notice relay panicked")?;
        result
    })
}
