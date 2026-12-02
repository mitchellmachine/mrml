//! Staged call on a single pre-bound render target. The request has no object,
//! address, provider or presentation selector. All integers are little endian.
#![no_std]
#![forbid(unsafe_code)]

#[allow(
    dead_code,
    reason = "the generator also emits view types for calls that only carry scalars"
)]
#[path = "../1.rs"]
mod generated;
pub use generated::{
    INTERFACE_FINGERPRINT, INTERFACE_GENERATION, INTERFACE_NAME, OP_REPLACE_OPAQUE,
    ReplaceOpaqueError, ReplaceOpaqueRequest, ReplaceOpaqueResponse,
};

pub mod ready;

const HEADER_BYTES: usize = 72;
pub const REQUEST_BYTES: usize = HEADER_BYTES + 20;
pub const RESPONSE_BYTES: usize = 16;

fn header() -> [u8; HEADER_BYTES] {
    let mut bytes = [0; HEADER_BYTES];
    bytes[..8].copy_from_slice(b"MRMLABI\0");
    bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
    bytes[16..48].copy_from_slice(&INTERFACE_FINGERPRINT);
    bytes[48..52].copy_from_slice(&INTERFACE_GENERATION.to_le_bytes());
    bytes[52..56].copy_from_slice(&OP_REPLACE_OPAQUE.to_le_bytes());
    bytes[56..64].copy_from_slice(&20u64.to_le_bytes());
    bytes[64..72].copy_from_slice(&(RESPONSE_BYTES as u64).to_le_bytes());
    bytes
}

impl ReplaceOpaqueRequest {
    /// RGB is 0x00RRGGBB. The service additionally checks the target's bounds.
    pub fn pixel_count(&self) -> Result<u64, ReplaceOpaqueError> {
        if self.rgb > 0x00ff_ffff
            || self.width == 0
            || self.height == 0
            || self.x.checked_add(self.width).is_none()
            || self.y.checked_add(self.height).is_none()
        {
            return Err(ReplaceOpaqueError::InvalidRequest);
        }
        Ok(u64::from(self.width) * u64::from(self.height))
    }

    pub fn encode(&self) -> Result<[u8; REQUEST_BYTES], ReplaceOpaqueError> {
        self.pixel_count()?;
        let mut frame = [0; REQUEST_BYTES];
        frame[..HEADER_BYTES].copy_from_slice(&header());
        for (dest, value) in frame[HEADER_BYTES..].chunks_exact_mut(4).zip([
            self.x,
            self.y,
            self.width,
            self.height,
            self.rgb,
        ]) {
            dest.copy_from_slice(&value.to_le_bytes());
        }
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, ReplaceOpaqueError> {
        if frame.len() != REQUEST_BYTES || frame[..HEADER_BYTES] != header() {
            return Err(ReplaceOpaqueError::InvalidRequest);
        }
        let body = &frame[HEADER_BYTES..];
        let word = |i: usize| u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
        let request = Self {
            x: word(0),
            y: word(4),
            width: word(8),
            height: word(12),
            rgb: word(16),
        };
        request.pixel_count()?;
        Ok(request)
    }

    /// A malformed or mismatched completion leaves execution uncertain.
    pub fn decode_response(
        &self,
        frame: &[u8],
    ) -> Option<Result<ReplaceOpaqueResponse, ReplaceOpaqueError>> {
        if frame.len() != RESPONSE_BYTES || frame[4..8] != [0; 4] {
            return None;
        }
        let status = u32::from_le_bytes(frame[..4].try_into().ok()?);
        let count = u64::from_le_bytes(frame[8..].try_into().ok()?);
        match (status, count) {
            (0, n) if n == self.pixel_count().ok()? => Some(Ok(n)),
            (1, 0) => Some(Err(ReplaceOpaqueError::InvalidRequest)),
            (2, 0) => Some(Err(ReplaceOpaqueError::PermissionDenied)),
            _ => None,
        }
    }
}

pub fn encode_response(
    result: Result<ReplaceOpaqueResponse, ReplaceOpaqueError>,
) -> [u8; RESPONSE_BYTES] {
    let mut frame = [0; RESPONSE_BYTES];
    match result {
        Ok(count) => frame[8..].copy_from_slice(&count.to_le_bytes()),
        Err(error) => frame[..4].copy_from_slice(&(error as u32).to_le_bytes()),
    }
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_request_rejects_every_wrong_header_byte_and_invalid_body() {
        let request = ReplaceOpaqueRequest {
            x: 1,
            y: 2,
            width: 3,
            height: 4,
            rgb: 0x123456,
        };
        let frame = request.encode().unwrap();
        assert_eq!(ReplaceOpaqueRequest::decode(&frame), Ok(request));
        for index in 0..HEADER_BYTES {
            let mut wrong = frame;
            wrong[index] ^= 1;
            assert!(ReplaceOpaqueRequest::decode(&wrong).is_err());
        }
        for wrong in [
            ReplaceOpaqueRequest {
                x: u32::MAX,
                ..request
            },
            ReplaceOpaqueRequest {
                height: 0,
                ..request
            },
            ReplaceOpaqueRequest {
                rgb: 0xff000000,
                ..request
            },
        ] {
            assert!(wrong.encode().is_err());
        }
        let mut overlong = [0; REQUEST_BYTES + 1];
        overlong[..REQUEST_BYTES].copy_from_slice(&frame);
        assert!(ReplaceOpaqueRequest::decode(&overlong).is_err());
        assert!(ReplaceOpaqueRequest::decode(&frame[..REQUEST_BYTES - 1]).is_err());
        let mut invalid = frame;
        invalid[REQUEST_BYTES - 1] = 1;
        assert!(ReplaceOpaqueRequest::decode(&invalid).is_err());
    }

    #[test]
    fn completion_is_canonical_and_matches_expected_work() {
        let request = ReplaceOpaqueRequest {
            x: 0,
            y: 0,
            width: 2,
            height: 3,
            rgb: 0,
        };
        for result in [
            Ok(6),
            Err(ReplaceOpaqueError::InvalidRequest),
            Err(ReplaceOpaqueError::PermissionDenied),
        ] {
            assert_eq!(
                request.decode_response(&encode_response(result)),
                Some(result)
            );
        }
        let mut wrong = encode_response(Ok(6));
        wrong[4] = 1;
        assert_eq!(request.decode_response(&wrong), None);
        wrong[4] = 0;
        wrong[0] = 2;
        assert_eq!(request.decode_response(&wrong), None);
        assert_eq!(request.decode_response(&encode_response(Ok(1))), None);
    }
}
