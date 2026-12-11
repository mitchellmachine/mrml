extern crate std;

use super::*;
use crate::{TlsServerConfig, TlsServerStream};
use core::{cell::Cell, num::NonZeroU64};
use mrml_network::guest_dispatch::{Dispatcher, GuestIo, Receipt, Selected};
use mrml_network::guest_update::{Incarnation, IsolatedDuplex, OwnerKey, Provider, TransportError};
use mrml_network_lease::guest::{self, Binding, Peer};
use std::{
    collections::VecDeque,
    sync::mpsc,
    time::{Duration, Instant},
    vec::Vec,
};

const UPDATER: u64 = 3 << 32;
const NETWORK: u64 = 8 << 32;
const ID: NonZeroU64 = NonZeroU64::MIN;
const REQUEST: &[u8] =
    b"GET /updates/metadata HTTP/1.1\r\nHost: mrml.ca\r\nConnection: close\r\n\r\n";

struct MemoryEnd {
    send: mpsc::SyncSender<Vec<u8>>,
    receive: mpsc::Receiver<Vec<u8>>,
    buffered: VecDeque<u8>,
}

fn pair() -> (MemoryEnd, MemoryEnd) {
    let (a, rx_a) = mpsc::sync_channel(8);
    let (b, rx_b) = mpsc::sync_channel(8);
    (
        MemoryEnd {
            send: a,
            receive: rx_b,
            buffered: VecDeque::new(),
        },
        MemoryEnd {
            send: b,
            receive: rx_a,
            buffered: VecDeque::new(),
        },
    )
}

impl MemoryEnd {
    fn copy_pending(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.buffered.len());
        for (slot, byte) in out.iter_mut().zip(self.buffered.drain(..n)) {
            *slot = byte;
        }
        n
    }
}

impl TlsRecordStream for MemoryEnd {
    fn read_exact(&mut self, mut out: &mut [u8]) -> Result<(), TlsError> {
        while !out.is_empty() {
            if self.buffered.is_empty() {
                let bytes = self
                    .receive
                    .recv_timeout(Duration::from_secs(3))
                    .map_err(|_| TlsError::Io)?;
                self.buffered.extend(bytes);
            }
            let n = self.copy_pending(out);
            out = &mut out[n..];
        }
        Ok(())
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), TlsError> {
        // A bounded fixture queue. An unexpected producer volume fails instead
        // of leaving a fixture writer blocked after the client exits.
        self.send.try_send(bytes.to_vec()).map_err(|_| TlsError::Io)
    }
}

struct OwnerEnd<'a> {
    io: MemoryEnd,
    circuit: NonZeroU64,
    deadline: Instant,
    drained: &'a Cell<bool>,
    fenced: bool,
}

impl IsolatedDuplex<Instant> for OwnerEnd<'_> {
    fn circuit(&self) -> NonZeroU64 {
        self.circuit
    }

    fn poll_read(
        &mut self,
        deadline: Instant,
        out: &mut [u8],
    ) -> Result<Poll<usize>, TransportError> {
        assert_eq!(deadline, self.deadline);
        assert!(!self.fenced);
        if self.io.buffered.is_empty() {
            match self.io.receive.try_recv() {
                Ok(bytes) => self.io.buffered.extend(bytes),
                Err(mpsc::TryRecvError::Empty) => return Ok(Poll::Pending),
                Err(mpsc::TryRecvError::Disconnected) => return Ok(Poll::Ready(0)),
            }
        }
        let limit = out.len().min(137);
        Ok(Poll::Ready(self.io.copy_pending(&mut out[..limit])))
    }

    fn poll_write(
        &mut self,
        deadline: Instant,
        input: &[u8],
    ) -> Result<Poll<usize>, TransportError> {
        assert_eq!(deadline, self.deadline);
        assert!(!self.fenced);
        let n = input.len().min(257);
        match self.io.send.try_send(input[..n].to_vec()) {
            Ok(()) => Ok(Poll::Ready(n)),
            Err(mpsc::TrySendError::Full(_)) => Ok(Poll::Pending),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(TransportError),
        }
    }

    fn fence(&mut self) {
        self.fenced = true;
    }

    fn poll_drain(&mut self) -> Poll<()> {
        assert!(self.fenced);
        if self.drained.get() {
            self.io.buffered.clear();
            while self.io.receive.try_recv().is_ok() {}
            assert!(matches!(
                self.io.receive.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

struct Delivery<'a> {
    request: &'a [u8],
    output: &'a mut [u8],
    count: usize,
}

impl GuestIo for Delivery<'_> {
    fn receive(&mut self, input: &mut [u8]) -> Option<Receipt> {
        input
            .get_mut(..self.request.len())?
            .copy_from_slice(self.request);
        Some(Receipt {
            sender: UPDATER,
            bytes: self.request.len(),
        })
    }

    fn reply(&mut self, response: &[u8]) -> bool {
        let Some(out) = self.output.get_mut(..response.len()) else {
            return false;
        };
        out.copy_from_slice(response);
        self.count = response.len();
        true
    }
}

pub struct FixtureLink<'a, 'b> {
    dispatcher: &'a mut Dispatcher<'b>,
    abandon: &'a Cell<bool>,
}

impl InstalledLink for FixtureLink<'_, '_> {
    fn exchange(
        &mut self,
        peer: Peer,
        request: &[u8],
        reply: &mut [u8],
    ) -> Option<guest::Delivery> {
        assert_eq!(peer.task_token(), NETWORK);
        let mut transfer = Delivery {
            request,
            output: reply,
            count: 0,
        };
        self.dispatcher.serve_once(&mut transfer).ok()?;
        Some(guest::Delivery {
            sender: peer,
            bytes: transfer.count,
        })
    }

    fn abandon(&mut self) {
        self.abandon.set(true);
    }
}

/// The existing socket-free Network dispatcher and disposable TLS origin.
pub fn with_installed_fixture<T>(
    response: &[u8],
    binding: Binding,
    deadline: Instant,
    exercise: impl FnOnce(&MetadataOriginPolicy<'_>, Peer, FixtureLink<'_, '_>, &mut dyn FnMut()) -> T,
) -> T {
    let dir = std::path::PathBuf::from(std::env::var_os("MRML_UPDATE_TLS_FIXTURE").unwrap());
    let read = |name| std::fs::read(dir.join(name)).unwrap();
    let config = TlsServerConfig::from_pem(&read("update-chain.pem"), &read("update.key"))
        .unwrap()
        .require_server_name("mrml.ca")
        .unwrap();
    let root = read("root.der");
    let roots = [root.as_slice()];
    let policy = MetadataOriginPolicy {
        roots: &roots,
        trusted_seconds: 1830297600,
    };
    let peer = Peer::from_task_token(NETWORK).unwrap();
    let (owner_end, fixture_origin) = pair();
    let response = response.to_vec();
    let worker = std::thread::spawn(move || {
        let mut server = TlsServerStream::accept_stream(fixture_origin, &config).unwrap();
        let mut request = [0; REQUEST.len()];
        let mut remaining = &mut request[..];
        while !remaining.is_empty() {
            let n = server.read(remaining).unwrap();
            assert_ne!(n, 0);
            remaining = &mut remaining[n..];
        }
        assert_eq!(request, REQUEST);
        server.write_all(&response).unwrap();
        server.fixture_send_close_notify().unwrap();
    });
    let drained = Cell::new(false);
    let abandon = Cell::new(false);
    let mut key = OwnerKey::new(ID);
    let owner_end = OwnerEnd {
        io: owner_end,
        circuit: binding.circuit,
        deadline,
        drained: &drained,
        fenced: false,
    };
    let updater = Incarnation {
        object: ID,
        generation: NonZeroU64::new(3).unwrap(),
    };
    let (provider, admission) =
        Provider::bind(&mut key, updater, deadline, owner_end, Instant::now);
    let mut selected = Selected::new(provider, admission)
        .with_binding(binding)
        .unwrap();
    let mut dispatcher = Dispatcher::from_launch(UPDATER)
        .unwrap()
        .with_selection(&mut selected);
    let link = FixtureLink {
        dispatcher: &mut dispatcher,
        abandon: &abandon,
    };
    let mut worker = Some(worker);
    let result = exercise(&policy, peer, link, &mut || {
        worker.take().unwrap().join().unwrap();
        drained.set(true);
    });
    assert!(drained.get());
    assert!(!abandon.get());
    result
}
