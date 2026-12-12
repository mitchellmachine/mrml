//! HTTP/2 over a single caller-admitted Tor stream.

use core::task::Poll;
use mrml_tls::{AuthenticatedH2Channel, TlsError, TlsRecordStream, authenticate_h2_over};
use mrml_tor::{CircuitTransport, Destination, OutboundStream, RetiringStream};

/// Owner-selected HTTPS authority, trust inputs, and per-exchange I/O limits.
/// Wire limits count TLS bytes in both directions, including the handshake.
pub struct TorH2Policy<'a> {
    pub authority: Destination<'a>,
    pub roots: &'a [&'a [u8]],
    pub trusted_seconds: u64,
    pub receive_limit: usize,
    pub send_limit: usize,
    pub pending_poll_limit: usize,
}

#[derive(Debug)]
pub enum TorH2Error<E> {
    Authority,
    Tls(TlsError),
    Application(E),
}

/// A bounded borrow of the selected stream for TLS record I/O.
pub struct TorH2RecordIo<'a, 's, C: CircuitTransport> {
    stream: &'a mut OutboundStream<'s, C>,
    receives_left: usize,
    sends_left: usize,
    pending_left: usize,
    on_pending: &'a mut dyn FnMut(),
}

impl<C: CircuitTransport> TorH2RecordIo<'_, '_, C> {
    fn pending(&mut self) -> Result<(), TlsError> {
        self.pending_left = self.pending_left.checked_sub(1).ok_or(TlsError::Io)?;
        (self.on_pending)();
        Ok(())
    }
}

impl<C: CircuitTransport> TlsRecordStream for TorH2RecordIo<'_, '_, C> {
    fn read_exact(&mut self, mut output: &mut [u8]) -> Result<(), TlsError> {
        if output.len() > self.receives_left {
            return Err(TlsError::Io);
        }
        while !output.is_empty() {
            match self.stream.poll_read(output).map_err(|_| TlsError::Io)? {
                Poll::Ready(count) if count > 0 && count <= output.len() => {
                    self.receives_left -= count;
                    output = &mut output[count..];
                }
                Poll::Pending => self.pending()?,
                _ => return Err(TlsError::Io),
            }
        }
        Ok(())
    }

    fn write_all(&mut self, mut input: &[u8]) -> Result<(), TlsError> {
        if input.len() > self.sends_left {
            return Err(TlsError::Io);
        }
        while !input.is_empty() {
            match self.stream.poll_write(input).map_err(|_| TlsError::Io)? {
                Poll::Ready(count) if count > 0 && count <= input.len() => {
                    self.sends_left -= count;
                    input = &input[count..];
                }
                Poll::Pending => self.pending()?,
                _ => return Err(TlsError::Io),
            }
        }
        Ok(())
    }
}

/// Run one bounded exchange on an open Tor stream. Poll the stream open
/// through its admitted owner before calling. This entry point has no
/// connector and cannot follow a redirect to another authority.
///
/// The callback receives only a TLS-authenticated h2 channel for the exact
/// destination. It should stage any application output privately. Poll the
/// returned retirement to receive the result or application error after drain.
/// A retirement error discards the staged value. The existing Tor deadline
/// controls I/O. A pending hook must return promptly and may yield locally.
pub fn run_admitted_tor_h2<'s, C: CircuitTransport, R, E>(
    mut stream: OutboundStream<'s, C>,
    policy: TorH2Policy<'_>,
    mut on_pending: impl FnMut(),
    exchange: impl FnOnce(AuthenticatedH2Channel<TorH2RecordIo<'_, 's, C>>) -> Result<R, E>,
) -> RetiringStream<'s, C, Result<R, TorH2Error<E>>> {
    let result = if stream.matches_destination(policy.authority) {
        let io = TorH2RecordIo {
            stream: &mut stream,
            receives_left: policy.receive_limit,
            sends_left: policy.send_limit,
            pending_left: policy.pending_poll_limit,
            on_pending: &mut on_pending,
        };
        authenticate_h2_over(
            io,
            policy.authority.host(),
            policy.authority.port().get(),
            policy.roots,
            policy.trusted_seconds,
        )
        .map_err(TorH2Error::Tls)
        .and_then(|channel| exchange(channel).map_err(TorH2Error::Application))
    } else {
        Err(TorH2Error::Authority)
    };
    stream.retire_with(result)
}
