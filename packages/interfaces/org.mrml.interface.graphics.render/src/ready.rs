//! Optional transport grouping for a pair of matching Graphics endpoints.
//! The tag versions the grouping convention. Each nested call remains v1.
use super::{REQUEST_BYTES, RESPONSE_BYTES, ReplaceOpaqueError, ReplaceOpaqueRequest};

const GROUP_TAG: &[u8; 8] = b"MRMLRB1\0";
pub const MAX_CALLS: usize = 8;
pub const MAX_REQUEST: usize = GROUP_TAG.len() + MAX_CALLS * REQUEST_BYTES;
pub const MAX_REPLY: usize = MAX_CALLS * RESPONSE_BYTES;

/// Check framing before processing any item. Scalar validation stays at each
/// interface endpoint. A singleton uses its original wire bytes.
pub fn records(frame: &[u8]) -> Option<&[[u8; REQUEST_BYTES]]> {
    if frame.len() == REQUEST_BYTES {
        return Some(frame.as_chunks::<REQUEST_BYTES>().0);
    }
    let (items, trailing) = frame
        .strip_prefix(GROUP_TAG.as_slice())?
        .as_chunks::<REQUEST_BYTES>();
    (trailing.is_empty() && (2..=MAX_CALLS).contains(&items.len())).then_some(items)
}

/// Submit only work already held by the caller. More work can be offered in
/// a later turn after acknowledgement. Never publish an invalid prefix.
pub fn encode<'a>(
    ready: &[ReplaceOpaqueRequest],
    storage: &'a mut [u8; MAX_REQUEST],
) -> Result<&'a [u8], ReplaceOpaqueError> {
    if !(1..=MAX_CALLS).contains(&ready.len()) {
        return Err(ReplaceOpaqueError::InvalidRequest);
    }
    let offset = if ready.len() == 1 {
        0
    } else {
        storage[..GROUP_TAG.len()].copy_from_slice(GROUP_TAG);
        GROUP_TAG.len()
    };
    let length = offset + ready.len() * REQUEST_BYTES;
    for (destination, call) in storage[offset..length]
        .chunks_exact_mut(REQUEST_BYTES)
        .zip(ready)
    {
        destination.copy_from_slice(&call.encode()?);
    }
    Ok(&storage[..length])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    InvalidCount,
    CompletionUncertain,
}

/// Exchange one group through an authenticated blocking transport. Locally
/// invalid calls retain their own error and never reach the provider. The
/// caller exposes results only after a fully validated completion.
pub fn exchange(
    calls: &[ReplaceOpaqueRequest],
    results: &mut [Result<u64, ReplaceOpaqueError>],
    transport: impl FnOnce(&[u8], &mut [u8]) -> Option<usize>,
) -> Result<(), SubmitError> {
    if calls.is_empty() || calls.len() > MAX_CALLS || calls.len() != results.len() {
        return Err(SubmitError::InvalidCount);
    }
    let mut valid = [calls[0]; MAX_CALLS];
    let mut indices = [0; MAX_CALLS];
    let mut count = 0;
    for (i, call) in calls.iter().enumerate() {
        if call.pixel_count().is_ok() {
            valid[count] = *call;
            indices[count] = i;
            count += 1;
        }
    }
    let mut checked = [Err(ReplaceOpaqueError::InvalidRequest); MAX_CALLS];
    if count != 0 {
        let mut frame = [0; MAX_REQUEST];
        let request = encode(&valid[..count], &mut frame).expect("all ready calls were validated");
        let mut responses = [0; MAX_REPLY];
        let expected = count * RESPONSE_BYTES;
        if transport(request, &mut responses[..expected]) != Some(expected) {
            return Err(SubmitError::CompletionUncertain);
        }
        for (&index, reply) in indices[..count]
            .iter()
            .zip(responses.chunks_exact(RESPONSE_BYTES))
        {
            checked[index] = calls[index]
                .decode_response(reply)
                .ok_or(SubmitError::CompletionUncertain)?;
        }
    }
    results.copy_from_slice(&checked[..calls.len()]);
    Ok(())
}

/// Validate the full ordered completion before exposing any result.
pub fn valid_reply(request: &[u8], reply: &[u8]) -> bool {
    let Some(calls) = records(request) else {
        return false;
    };
    reply.len() == calls.len() * RESPONSE_BYTES
        && calls
            .iter()
            .zip(reply.chunks_exact(RESPONSE_BYTES))
            .all(|(call, result)| {
                ReplaceOpaqueRequest::decode(call)
                    .is_ok_and(|r| r.decode_response(result).is_some())
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode_response;

    #[test]
    fn bounds_and_singleton_are_canonical() {
        let draw = ReplaceOpaqueRequest {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
            rgb: 42,
        };
        let mut frame = [0; MAX_REQUEST];
        assert!(encode(&[], &mut frame).is_err());
        assert!(encode(&[draw; MAX_CALLS + 1], &mut frame).is_err());
        assert_eq!(encode(&[draw], &mut frame).unwrap(), draw.encode().unwrap());
        for count in 2..=MAX_CALLS {
            let block = encode(&[draw; MAX_CALLS][..count], &mut frame).unwrap();
            assert_eq!(records(block).unwrap().len(), count);
            assert!(records(&block[..block.len() - 1]).is_none());
            assert!(records(&block[..GROUP_TAG.len() + REQUEST_BYTES]).is_none());
            let mut results = [0; MAX_REPLY];
            for slot in results.chunks_exact_mut(RESPONSE_BYTES) {
                slot.copy_from_slice(&encode_response(Ok(1)));
            }
            assert!(valid_reply(block, &results[..count * RESPONSE_BYTES]));
            assert!(!valid_reply(
                block,
                &results[..(count - 1) * RESPONSE_BYTES]
            ));
            results[(count - 1) * RESPONSE_BYTES + 4] = 1;
            assert!(!valid_reply(block, &results[..count * RESPONSE_BYTES]));
        }
    }

    #[test]
    fn exchange_skips_locally_invalid_draws_and_validates_before_publication() {
        let draw = ReplaceOpaqueRequest {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
            rgb: 42,
        };
        let invalid = ReplaceOpaqueRequest { width: 0, ..draw };
        let calls = [draw, invalid, draw];
        let mut output = [Ok(99); 3];
        exchange(&calls, &mut output, |frame, replies| {
            assert_eq!(records(frame).unwrap().len(), 2);
            replies[..RESPONSE_BYTES].copy_from_slice(&encode_response(Ok(1)));
            replies[RESPONSE_BYTES..]
                .copy_from_slice(&encode_response(Err(ReplaceOpaqueError::PermissionDenied)));
            Some(replies.len())
        })
        .unwrap();
        assert_eq!(
            output,
            [
                Ok(1),
                Err(ReplaceOpaqueError::InvalidRequest),
                Err(ReplaceOpaqueError::PermissionDenied)
            ]
        );
        let previous = output;
        assert_eq!(
            exchange(&calls, &mut output, |_, replies| {
                replies[..RESPONSE_BYTES].copy_from_slice(&encode_response(Ok(1)));
                Some(replies.len())
            }),
            Err(SubmitError::CompletionUncertain)
        );
        assert_eq!(output, previous);
        exchange(&[invalid], &mut output[..1], |_, _| panic!("no ready work")).unwrap();
        exchange(&[draw], &mut output[..1], |frame, reply| {
            assert_eq!(frame, draw.encode().unwrap());
            reply.copy_from_slice(&encode_response(Ok(1)));
            Some(reply.len())
        })
        .unwrap();
        assert_eq!(output[0], Ok(1));
    }
}
