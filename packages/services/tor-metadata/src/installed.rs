//! Read-only metadata response over an already admitted Network lease.

use super::{
    AdmittedStream, Capability, CapabilitySpace, GuestStream, InstalledLink, Poll, ReadError,
    Selection, TorMetadataService,
};
#[cfg(test)]
use crate::intake::response::response_body;
use crate::intake::response::{MAX_RESPONSE_HEAD_BYTES, response_extent};
use mrml_package_format::MAX_SYSTEM_RELEASE_BYTES;
use mrml_runtime::Vector;
use mrml_tls::MetadataOriginPolicy;

const MAX_FRAME: usize = MAX_RESPONSE_HEAD_BYTES + MAX_SYSTEM_RELEASE_BYTES;

enum NextAttempt {
    First,
    Retry,
    Closed,
}

/// One request and at most one retry under its original caller deadline.
pub struct ReleaseRequest {
    original: Selection,
    next: NextAttempt,
}

impl ReleaseRequest {
    pub fn new(original: Selection) -> Self {
        Self {
            original,
            next: NextAttempt::First,
        }
    }

    fn claim(&mut self, selected: Selection) -> Result<bool, ReadError> {
        self.original.check_deadline()?;
        let original = self.original;
        let first = match self.next {
            NextAttempt::First if selected == original => true,
            NextAttempt::Retry
                if selected.endpoint == original.endpoint
                    && selected.consumer == original.consumer
                    && selected.started == original.started
                    && selected.budget == original.budget
                    && selected.operation.provider_generation
                        == original.operation.provider_generation
                    && selected.attempt != original.attempt
                    && selected.circuit != original.circuit
                    && selected.operation.stream != original.operation.stream
                    && selected.operation.operation != original.operation.operation =>
            {
                false
            }
            _ => return Err(ReadError::Denied),
        };
        self.next = NextAttempt::Closed;
        Ok(first)
    }
}

/// Holds both the exact response and its lease until Network confirms drain.
///
/// Dropping this value discards the response and closes the request. The
/// lease holder must keep polling [TorMetadataService::poll_cancel_release]
/// with the original selection until Network acknowledges retirement.
pub struct PendingRelease<'a, L: InstalledLink> {
    request: &'a mut ReleaseRequest,
    lease: &'a mut AdmittedStream<GuestStream<L>>,
    cancelled: &'a dyn Fn() -> bool,
    received: Option<Result<Vector<u8>, ReadError>>,
    first: bool,
}

/// Transport-authenticated HTTP response. The metadata verifier still checks
/// the release signature and owner policy.
pub struct RetiredRelease(Vector<u8>);

impl RetiredRelease {
    pub fn response(&self) -> &[u8] {
        &self.0
    }
}

impl TorMetadataService {
    pub fn begin_installed_release<'a, const N: usize, L: InstalledLink>(
        &self,
        caps: &CapabilitySpace<N>,
        read: Capability,
        request: &'a mut ReleaseRequest,
        selected: Selection,
        lease: Option<&'a mut AdmittedStream<GuestStream<L>>>,
        origin: Option<&MetadataOriginPolicy<'_>>,
        cancelled: &'a dyn Fn() -> bool,
    ) -> Result<PendingRelease<'a, L>, ReadError> {
        self.authorize_read(caps, read)?;
        let (lease, origin) = lease.zip(origin).ok_or(ReadError::Unavailable)?;
        let issued = *lease.binding();
        selected.require(
            self.endpoint,
            issued,
            lease.with_guest_stream(|stream| stream.binding()),
        )?;
        let first = request.claim(selected)?;
        let may_transfer = || !cancelled() && selected.check_deadline().is_ok();
        let received = collect(origin, lease, &may_transfer);
        lease.with_guest_stream(GuestStream::fence);
        Ok(PendingRelease {
            request,
            lease,
            cancelled,
            received: Some(received),
            first,
        })
    }
}

impl<L: InstalledLink> PendingRelease<'_, L> {
    /// Cancellation or expiration discards any buffered response immediately.
    /// Cleanup continues under the same lease even after the request expires.
    pub fn poll_finish(&mut self) -> Poll<Result<RetiredRelease, ReadError>> {
        if self.received.is_none() {
            return Poll::Ready(Err(ReadError::Unavailable));
        }
        if (self.cancelled)() || self.request.original.check_deadline().is_err() {
            self.received = Some(Err(ReadError::Unavailable));
        }
        match self.lease.with_guest_stream(GuestStream::poll_retire) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(())) => {
                let received =
                    self.received
                        .take()
                        .ok_or(ReadError::Unavailable)
                        .and_then(|received| {
                            self.request.original.check_deadline()?;
                            if (self.cancelled)() {
                                return Err(ReadError::Unavailable);
                            }
                            received
                        });
                if self.first && received.is_err() {
                    self.request.next = NextAttempt::Retry;
                }
                Poll::Ready(received.map(RetiredRelease))
            }
            Err(_) => {
                self.received = None;
                Poll::Ready(Err(ReadError::Unavailable))
            }
        }
    }
}

fn collect<L: InstalledLink>(
    origin: &MetadataOriginPolicy<'_>,
    lease: &mut AdmittedStream<GuestStream<L>>,
    may_transfer: &dyn Fn() -> bool,
) -> Result<Vector<u8>, ReadError> {
    let mut response = origin
        .request_installed(lease, may_transfer)
        .map_err(|_| ReadError::TlsRejected)?;
    collect_response(
        |chunk| {
            response
                .read_until_close(chunk)
                .map_err(|_| ReadError::TlsRejected)
        },
        may_transfer,
    )
}

/// The reader reports zero only after authenticated TLS close.
fn collect_response(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, ReadError>,
    may_transfer: &dyn Fn() -> bool,
) -> Result<Vector<u8>, ReadError> {
    let mut bytes = Vector::new();
    let mut chunk = [0; 4096];
    let mut frame_end = None;
    while may_transfer() {
        let n = read(&mut chunk)?;
        if !may_transfer() {
            break;
        }
        if n == 0 {
            return if frame_end == Some(bytes.len()) {
                Ok(bytes)
            } else {
                Err(ReadError::InvalidFrame)
            };
        }

        let checked = bytes.len();
        if n > MAX_FRAME - checked {
            return Err(ReadError::TooLarge);
        }
        if frame_end.is_some_and(|end| checked + n > end) {
            return Err(ReadError::InvalidFrame);
        }
        let chunk = chunk.get(..n).ok_or(ReadError::InvalidFrame)?;
        bytes
            .try_extend_from_slice(chunk)
            .map_err(|_| ReadError::Unavailable)?;
        if frame_end.is_none() {
            frame_end = response_extent(&bytes, checked)?.map(|body| body.end);
            if frame_end.is_some_and(|end| bytes.len() > end) {
                return Err(ReadError::InvalidFrame);
            }
        }
    }
    Err(ReadError::Unavailable)
}

#[cfg(test)]
fn collect_fixture(parts: &[&[u8]]) -> (Result<Vector<u8>, ReadError>, usize) {
    let mut reads = 0;
    let result = collect_response(
        |out| {
            let part = parts.get(reads).ok_or(ReadError::TlsRejected)?;
            reads += 1;
            out[..part.len()].copy_from_slice(part);
            Ok(part.len())
        },
        &|| true,
    );
    (result, reads)
}

#[cfg(test)]
#[test]
fn fragmented_release_requires_exact_length_and_authenticated_close() {
    let (response, reads) = collect_fixture(&[
        b"HTTP/1.1 200 OK\r\nContent-Len",
        b"gth: 5\r\n\r",
        b"\nal",
        b"pha",
        b"",
    ]);
    let expected = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalpha";
    assert_eq!(&response.unwrap()[..], expected);
    assert_eq!(reads, 5);

    let (missing_close, _) = collect_fixture(&[expected]);
    assert!(matches!(missing_close, Err(ReadError::TlsRejected)));
    let (short, _) = collect_fixture(&[&expected[..expected.len() - 1], b""]);
    assert!(matches!(short, Err(ReadError::InvalidFrame)));
}

#[cfg(test)]
#[test]
fn release_collector_refuses_bytes_past_the_declared_length_without_another_read() {
    let complete = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalpha";
    let (trailing, reads) = collect_fixture(&[complete, b"x", b""]);
    assert!(matches!(trailing, Err(ReadError::InvalidFrame)));
    assert_eq!(reads, 2);

    let (same_chunk, reads) = collect_fixture(&[
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalphax",
        b"",
    ]);
    assert!(matches!(same_chunk, Err(ReadError::InvalidFrame)));
    assert_eq!(reads, 1);
}

#[cfg(test)]
#[test]
fn cancelling_one_buffered_release_does_not_interrupt_another() {
    use super::tests::CancelLink;
    use core::{cell::Cell, num::NonZeroU64, time::Duration};
    use mrml_kernel::ObjectId;
    use mrml_network_lease::{
        StreamOperation,
        guest::{self, Binding, Peer},
    };
    use mrml_runtime::Instant;

    let generation = NonZeroU64::MIN;
    let peer = Peer::from_task_token(8 << 32).unwrap();
    let started = Instant::now();
    let select = |number| {
        let id = NonZeroU64::new(number).unwrap();
        Selection {
            endpoint: ObjectId(1),
            consumer: ObjectId(2),
            attempt: id,
            circuit: id,
            operation: StreamOperation {
                provider_generation: generation,
                stream: id,
                operation: id,
                scratch: generation,
            },
            started,
            budget: Duration::from_secs(10),
        }
    };
    let queue = |selected: Selection, frame: &[u8]| {
        let binding = Binding {
            operation: selected.operation,
            circuit: selected.circuit,
        };
        let lease = guest::acquire(
            CancelLink {
                binding,
                exchanges: 0,
            },
            peer,
            binding,
            selected,
        )
        .unwrap();
        let mut request = ReleaseRequest::new(selected);
        let first = request.claim(selected).unwrap();
        let mut buffered = Vector::new();
        buffered.try_extend_from_slice(frame).unwrap();
        (request, lease, buffered, first)
    };

    let cancelled_frame = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ndiscard";
    let successful_frame = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nkeep";
    assert_eq!(response_body(cancelled_frame), Ok(b"discard".as_slice()));
    assert_eq!(response_body(successful_frame), Ok(b"keep".as_slice()));
    let (mut cancelled_request, mut cancelled_lease, discard, cancelled_first) =
        queue(select(1), cancelled_frame);
    let (mut successful_request, mut successful_lease, keep, successful_first) =
        queue(select(2), successful_frame);
    let cancel = Cell::new(false);
    let mut cancelled = PendingRelease {
        request: &mut cancelled_request,
        lease: &mut cancelled_lease,
        cancelled: &|| cancel.get(),
        received: Some(Ok(discard)),
        first: cancelled_first,
    };
    let mut successful = PendingRelease {
        request: &mut successful_request,
        lease: &mut successful_lease,
        cancelled: &|| false,
        received: Some(Ok(keep)),
        first: successful_first,
    };

    cancel.set(true);
    assert!(cancelled.poll_finish().is_pending());
    assert!(matches!(
        cancelled.received.as_ref(),
        Some(Err(ReadError::Unavailable))
    ));
    assert!(successful.poll_finish().is_pending());
    let Poll::Ready(Ok(release)) = successful.poll_finish() else {
        panic!("the uncancelled lease did not return its buffered response");
    };
    assert_eq!(release.response(), successful_frame);
    assert!(matches!(
        successful.poll_finish(),
        Poll::Ready(Err(ReadError::Unavailable))
    ));

    let retry = select(3);
    assert_eq!(cancelled.request.claim(retry), Err(ReadError::Denied));
    assert!(matches!(
        cancelled.poll_finish(),
        Poll::Ready(Err(ReadError::Unavailable))
    ));
    assert!(matches!(
        cancelled.poll_finish(),
        Poll::Ready(Err(ReadError::Unavailable))
    ));
    assert_eq!(cancelled_request.claim(retry), Ok(false));
    assert_eq!(successful_request.claim(retry), Err(ReadError::Denied));
}

#[cfg(test)]
#[test]
fn cancelled_response_is_discarded_and_retry_keeps_the_original_deadline() {
    check_buffered_response_retirement(true);
}

#[cfg(test)]
#[test]
fn successful_buffered_release_is_returned_once_after_retirement() {
    check_buffered_response_retirement(false);
}

#[cfg(test)]
fn check_buffered_response_retirement(cancel: bool) {
    use super::tests::CancelLink;
    use core::{cell::Cell, num::NonZeroU64, time::Duration};
    use mrml_kernel::ObjectId;
    use mrml_network_lease::{
        StreamOperation,
        guest::{self, Binding, Peer},
    };
    use mrml_runtime::Instant;

    let id = NonZeroU64::MIN;
    let fresh = NonZeroU64::new(2).unwrap();
    let operation = StreamOperation {
        provider_generation: id,
        stream: id,
        operation: id,
        scratch: id,
    };
    let original = Selection {
        endpoint: ObjectId(1),
        consumer: ObjectId(2),
        attempt: id,
        circuit: id,
        operation,
        started: Instant::now(),
        budget: Duration::from_secs(10),
    };
    let mut request = ReleaseRequest::new(original);
    let binding = Binding {
        operation,
        circuit: id,
    };
    let peer = Peer::from_task_token(8 << 32).unwrap();
    let mut lease = guest::acquire(
        CancelLink {
            binding,
            exchanges: 0,
        },
        peer,
        binding,
        original,
    )
    .unwrap();
    let first = request.claim(original).unwrap();
    let cancelled = Cell::new(false);
    let frame = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nfixture";
    assert_eq!(response_body(frame), Ok(b"fixture".as_slice()));
    let mut buffered = Vector::new();
    buffered.try_extend_from_slice(frame).unwrap();
    let mut exchange = PendingRelease {
        request: &mut request,
        lease: &mut lease,
        cancelled: &|| cancelled.get(),
        received: Some(Ok(buffered)),
        first,
    };
    assert!(exchange.poll_finish().is_pending());
    cancelled.set(cancel);
    let retired = exchange.poll_finish();
    if cancel {
        assert!(matches!(retired, Poll::Ready(Err(ReadError::Unavailable))));
    } else {
        let Poll::Ready(Ok(release)) = retired else {
            panic!("the bound lease acknowledged retirement without returning the buffered response");
        };
        assert_eq!(release.response(), frame);
    }
    assert!(matches!(
        exchange.poll_finish(),
        Poll::Ready(Err(ReadError::Unavailable))
    ));
    assert_eq!(request.claim(original), Err(ReadError::Denied));
    let retry = Selection {
        attempt: fresh,
        circuit: fresh,
        operation: StreamOperation {
            stream: fresh,
            operation: fresh,
            ..operation
        },
        ..original
    };
    if !cancel {
        assert_eq!(request.claim(retry), Err(ReadError::Denied));
        return;
    }
    assert_eq!(
        request.claim(Selection {
            budget: Duration::from_secs(11),
            ..retry
        }),
        Err(ReadError::Denied)
    );
    assert_eq!(request.claim(retry), Ok(false));
    assert_eq!(request.claim(retry), Err(ReadError::Denied));
}

#[cfg(test)]
#[test]
fn independent_buffered_releases_preserve_identity_and_result_in_reverse_order() {
    use super::tests::CancelLink;
    use core::{num::NonZeroU64, time::Duration};
    use mrml_kernel::ObjectId;
    use mrml_network_lease::{
        StreamOperation,
        guest::{self, Binding, Peer},
    };
    use mrml_runtime::Instant;

    let started = Instant::now();
    let queue = |number: u64, frame: &[u8]| {
        let id = NonZeroU64::new(number).unwrap();
        let binding = Binding {
            circuit: id,
            operation: StreamOperation {
                provider_generation: id,
                stream: id,
                operation: id,
                scratch: id,
            },
        };
        let selected = Selection {
            endpoint: ObjectId(1),
            consumer: ObjectId(number + 1),
            attempt: id,
            circuit: binding.circuit,
            operation: binding.operation,
            started,
            budget: Duration::from_secs(10),
        };
        let peer = Peer::from_task_token((8 << 32) + number).unwrap();
        let lease = guest::acquire(
            CancelLink {
                binding,
                exchanges: 0,
            },
            peer,
            binding,
            selected,
        )
        .unwrap();
        let mut request = ReleaseRequest::new(selected);
        assert_eq!(request.claim(selected), Ok(true));
        assert!(response_body(frame).is_ok());
        let mut buffered = Vector::new();
        buffered.try_extend_from_slice(frame).unwrap();
        (selected, binding, request, lease, buffered)
    };

    let first_frame = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalpha";
    let second_frame = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbeta";
    let (first_selection, first_binding, mut first_request, mut first_lease, first_buffer) =
        queue(1, first_frame);
    let (second_selection, second_binding, mut second_request, mut second_lease, second_buffer) =
        queue(2, second_frame);

    {
        let mut first = PendingRelease {
            request: &mut first_request,
            lease: &mut first_lease,
            cancelled: &|| false,
            received: Some(Ok(first_buffer)),
            first: true,
        };
        let mut second = PendingRelease {
            request: &mut second_request,
            lease: &mut second_lease,
            cancelled: &|| false,
            received: Some(Ok(second_buffer)),
            first: true,
        };

        assert!(second.poll_finish().is_pending());
        let Poll::Ready(Ok(second_response)) = second.poll_finish() else {
            panic!("the second exchange did not retire on its own acknowledgement");
        };
        assert_eq!(second_response.response(), second_frame);

        // The second acknowledgement has no effect on the first exchange's drain.
        assert!(first.poll_finish().is_pending());
        let Poll::Ready(Ok(first_response)) = first.poll_finish() else {
            panic!("the first exchange did not retire on its own acknowledgement");
        };
        assert_eq!(first_response.response(), first_frame);
        assert_eq!(second_response.response(), second_frame);
    }

    assert_eq!(*first_lease.binding(), first_selection);
    assert_eq!(*second_lease.binding(), second_selection);
    assert_eq!(
        first_lease.with_guest_stream(|stream| stream.binding()),
        first_binding
    );
    assert_eq!(
        second_lease.with_guest_stream(|stream| stream.binding()),
        second_binding
    );
}

#[cfg(test)]
#[test]
fn fragmented_collection_releases_only_after_close_and_owner_drain() {
    use super::tests::CancelLink;
    use core::{num::NonZeroU64, time::Duration};
    use mrml_kernel::ObjectId;
    use mrml_network_lease::{
        StreamOperation,
        guest::{self, Binding, Peer},
    };
    use mrml_runtime::Instant;

    let complete = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalpha";
    let split = [
        b"HTTP/1.1 200 OK\r\nContent-Len".as_slice(),
        b"gth: 5\r\n\r",
        b"\nal",
        b"pha",
        b"",
    ];
    let whole = [complete.as_slice(), b""];
    let empty_eof = [b"".as_slice()];
    let empty_body = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"",
    ];
    let short = [&complete[..complete.len() - 1], b""];
    let without_close = [complete.as_slice()];
    let cases = [
        (&whole[..], whole.len(), None),
        (&split[..], split.len(), None),
        (&empty_eof[..], empty_eof.len(), Some(ReadError::InvalidFrame)),
        (&empty_body[..], 1, Some(ReadError::InvalidFrame)),
        (&short[..], short.len(), Some(ReadError::InvalidFrame)),
        (&without_close[..], without_close.len(), Some(ReadError::TlsRejected)),
    ];

    for (parts, expected_parts_read, expected_error) in cases {
        let id = NonZeroU64::MIN;
        let binding = Binding {
            circuit: id,
            operation: StreamOperation {
                provider_generation: id,
                stream: id,
                operation: id,
                scratch: id,
            },
        };
        let selected = Selection {
            endpoint: ObjectId(1),
            consumer: ObjectId(2),
            attempt: id,
            circuit: binding.circuit,
            operation: binding.operation,
            started: Instant::now(),
            budget: Duration::from_secs(10),
        };
        let peer = Peer::from_task_token(8 << 32).unwrap();
        let mut lease = guest::acquire(
            CancelLink {
                binding,
                exchanges: 0,
            },
            peer,
            binding,
            selected,
        )
        .unwrap();
        let mut request = ReleaseRequest::new(selected);
        let first = request.claim(selected).unwrap();

        // The plain reader supplies the same close indication the TLS reader
        // exposes. Retirement is driven separately by the exact guest lease.
        let (received, parts_read) = collect_fixture(parts);
        assert_eq!(parts_read, expected_parts_read);
        lease.with_guest_stream(GuestStream::fence);
        let mut pending = PendingRelease {
            request: &mut request,
            lease: &mut lease,
            cancelled: &|| false,
            received: Some(received),
            first,
        };

        assert!(pending.poll_finish().is_pending());
        let mut scratch = [0xa5; 8];
        assert_eq!(
            pending
                .lease
                .with_guest_stream(|stream| stream.poll_read(&mut scratch)),
            Err(guest::Error::Retired)
        );
        assert_eq!(scratch, [0xa5; 8]);
        match (pending.poll_finish(), expected_error) {
            (Poll::Ready(Ok(retired)), None) => {
                assert_eq!(retired.response(), complete);
                assert_eq!(response_body(retired.response()).unwrap(), b"alpha");
            }
            (Poll::Ready(Err(actual)), Some(expected)) => assert_eq!(actual, expected),
            _ => panic!("return outcome differed after the exact drain acknowledgement"),
        }
        assert!(matches!(
            pending.poll_finish(),
            Poll::Ready(Err(ReadError::Unavailable))
        ));
    }
}
