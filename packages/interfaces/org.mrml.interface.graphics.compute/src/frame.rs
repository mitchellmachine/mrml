//! Bounded mrml-call-v1 frames. A borrowed view is relative to a separately
//! authorized input object. Neither caller identity nor authority is on the wire.
use super::*;

const HEADER: usize = 72;
pub const REPLY_BYTES: usize = 16;

fn header(operation: u32, payload: usize) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..8].copy_from_slice(b"MRMLABI\0");
    bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
    bytes[16..48].copy_from_slice(&INTERFACE_FINGERPRINT);
    bytes[48..52].copy_from_slice(&INTERFACE_GENERATION.to_le_bytes());
    bytes[52..56].copy_from_slice(&operation.to_le_bytes());
    bytes[56..64].copy_from_slice(&(payload as u64).to_le_bytes());
    bytes[64..].copy_from_slice(&(REPLY_BYTES as u64).to_le_bytes());
    bytes
}

impl SubmitRowRequest {
    pub fn encode(self) -> [u8; HEADER + 16] {
        let mut frame = [0; HEADER + 16];
        frame[..HEADER].copy_from_slice(&header(OP_SUBMIT_ROW, 16));
        frame[HEADER..HEADER + 8].copy_from_slice(&self.activation.offset().to_le_bytes());
        frame[HEADER + 8..].copy_from_slice(&self.activation.length().to_le_bytes());
        frame
    }

    pub fn decode_reply(&self, frame: &[u8]) -> Option<Result<SubmitRowResponse, SubmitRowError>> {
        let frame: &[u8; REPLY_BYTES] = frame.try_into().ok()?;
        if frame[4..8] != [0; 4] {
            return None;
        }
        let fence = u64::from_le_bytes(frame[8..].try_into().ok()?);
        match (u32::from_le_bytes(frame[..4].try_into().ok()?), fence) {
            (0, 1..) => Some(Ok(fence)),
            (1, 0) => Some(Err(SubmitRowError::InvalidRequest)),
            (2, 0) => Some(Err(SubmitRowError::PermissionDenied)),
            (3, 0) => Some(Err(SubmitRowError::Unavailable)),
            _ => None,
        }
    }
}

impl CollectRowRequest {
    pub fn encode(self) -> [u8; HEADER + 8] {
        let mut frame = [0; HEADER + 8];
        frame[..HEADER].copy_from_slice(&header(OP_COLLECT_ROW, 8));
        frame[HEADER..].copy_from_slice(&self.fence.to_le_bytes());
        frame
    }

    pub fn decode_reply(
        &self,
        frame: &[u8],
    ) -> Option<Result<CollectRowResponse, CollectRowError>> {
        let frame: &[u8; REPLY_BYTES] = frame.try_into().ok()?;
        let status = u32::from_le_bytes(frame[..4].try_into().ok()?);
        if status != 0 && frame[4..] != [0; 12] {
            return None;
        }
        match status {
            0 => {
                let row = CollectRowResponse {
                    value_bits: u32::from_le_bytes(frame[4..8].try_into().ok()?),
                    backend: u32::from_le_bytes(frame[8..12].try_into().ok()?),
                    reason: u32::from_le_bytes(frame[12..].try_into().ok()?),
                };
                (matches!(row.backend, BACKEND_CPU | BACKEND_GPU)
                    && (REASON_CPU_ONLY..=REASON_SESSION_PINNED).contains(&row.reason))
                .then_some(Ok(row))
            }
            1 => Some(Err(CollectRowError::InvalidRequest)),
            2 => Some(Err(CollectRowError::PermissionDenied)),
            3 => Some(Err(CollectRowError::Unavailable)),
            _ => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ComputeCall {
    Submit(SubmitRowRequest),
    Collect(CollectRowRequest),
}

impl ComputeCall {
    pub fn decode(frame: &[u8], input_len: usize) -> Option<Self> {
        let (prefix, body) = frame.split_at_checked(HEADER)?;
        match body.len() {
            16 if prefix == header(OP_SUBMIT_ROW, 16) => {
                let (offset, length) = body.split_at(8);
                let activation = BorrowedReadView::within(
                    u64::from_le_bytes(offset.try_into().ok()?),
                    u64::from_le_bytes(length.try_into().ok()?),
                    input_len as u64,
                )?;
                let request = SubmitRowRequest { activation };
                request.validate().then_some(Self::Submit(request))
            }
            8 if prefix == header(OP_COLLECT_ROW, 8) => Some(Self::Collect(CollectRowRequest {
                fence: u64::from_le_bytes(body.try_into().ok()?),
            })),
            _ => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ComputeReply {
    Submit(Result<SubmitRowResponse, SubmitRowError>),
    Collect(Result<CollectRowResponse, CollectRowError>),
}

impl ComputeReply {
    /// A failed call returns only the little-endian status. For submit, the
    /// fence is aligned at byte 8. Collect returns its three u32 fields in order.
    pub fn encode(self) -> [u8; REPLY_BYTES] {
        let mut bytes = [0; REPLY_BYTES];
        let status = match self {
            Self::Submit(Ok(fence)) => {
                bytes[8..].copy_from_slice(&fence.to_le_bytes());
                0
            }
            Self::Collect(Ok(row)) => {
                bytes[4..8].copy_from_slice(&row.value_bits.to_le_bytes());
                bytes[8..12].copy_from_slice(&row.backend.to_le_bytes());
                bytes[12..].copy_from_slice(&row.reason.to_le_bytes());
                0
            }
            Self::Submit(Err(error)) => error as u32,
            Self::Collect(Err(error)) => error as u32,
        };
        bytes[..4].copy_from_slice(&status.to_le_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_only_accept_exact_completions() {
        let submit = SubmitRowRequest {
            activation: BorrowedReadView::within(0, 128, 128).unwrap(),
        };
        let collect = CollectRowRequest { fence: 9 };
        let submitted = ComputeReply::Submit(Ok(9)).encode();
        assert_eq!(submit.decode_reply(&submitted), Some(Ok(9)));
        assert_eq!(submit.decode_reply(&[0; REPLY_BYTES]), None);
        assert_eq!(submit.decode_reply(&submitted[..15]), None);
        let mut wrong = submitted;
        wrong[4] = 1;
        assert_eq!(submit.decode_reply(&wrong), None);
        let mut denied = ComputeReply::Collect(Err(CollectRowError::PermissionDenied)).encode();
        assert_eq!(
            collect.decode_reply(&denied),
            Some(Err(CollectRowError::PermissionDenied))
        );
        denied[4] = 1;
        assert_eq!(collect.decode_reply(&denied), None);
        assert_eq!(collect.decode_reply(&[0; REPLY_BYTES]), None);
    }

    #[test]
    fn compute_frames_require_the_exact_operation_and_bounded_view() {
        let request = SubmitRowRequest {
            activation: BorrowedReadView::within(4, 128, 132).unwrap(),
        };
        let frame = request.encode();
        assert_eq!(
            ComputeCall::decode(&frame, 132),
            Some(ComputeCall::Submit(request))
        );
        assert_eq!(ComputeCall::decode(&frame, 128), None);
        assert_eq!(ComputeCall::decode(&frame[..frame.len() - 1], 132), None);
        for i in 0..HEADER {
            let mut wrong = frame;
            wrong[i] ^= 1;
            assert_eq!(ComputeCall::decode(&wrong, 132), None);
        }
        let mut overflow = frame;
        overflow[HEADER..HEADER + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(ComputeCall::decode(&overflow, 132), None);
        let collect = CollectRowRequest {
            fence: 0x0102030405060708,
        };
        assert_eq!(
            ComputeCall::decode(&collect.encode(), 0),
            Some(ComputeCall::Collect(collect))
        );
    }
}
