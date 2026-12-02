use super::*;
const CLIENT: TaskId = TaskId::from_token((1 << 32) | 4);
struct Io {
    request: [u8; wire::ready::MAX_REQUEST],
    replies: [u8; wire::ready::MAX_REPLY],
    sends: usize,
    checks: usize,
    deny_at: Option<usize>,
    sender: TaskId,
    caps: usize,
    bytes: usize,
    permit: bool,
    target: [u8; TARGET_BYTES],
    writes: usize,
    fail_write: Option<usize>,
    response: Option<[u8; wire::RESPONSE_BYTES]>,
    fail_reply: bool,
}
fn draw() -> wire::ReplaceOpaqueRequest {
    wire::ReplaceOpaqueRequest {
        x: 1,
        y: 0,
        width: 2,
        height: 2,
        rgb: 0x12ab34,
    }
}
impl Io {
    fn new() -> Self {
        Self {
            request: {
                let mut buf = [0; wire::ready::MAX_REQUEST];
                wire::ready::encode(&[draw()], &mut buf).unwrap();
                buf
            },
            replies: [0; wire::ready::MAX_REPLY],
            sends: 0,
            checks: 0,
            deny_at: None,
            sender: CLIENT,
            caps: 0,
            bytes: wire::REQUEST_BYTES,
            permit: true,
            target: [7; TARGET_BYTES],
            writes: 0,
            fail_write: None,
            response: None,
            fail_reply: false,
        }
    }
}
impl GuestRenderIo for Io {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
        frame.copy_from_slice(&self.request);
        Some(Receipt {
            sender: self.sender,
            bytes: self.bytes,
            capabilities: self.caps,
        })
    }
    fn authorize_target_write(&mut self) -> bool {
        self.checks += 1;
        self.permit && Some(self.checks) != self.deny_at
    }
    fn write_target(&mut self, offset: usize, bytes: &[u8]) -> bool {
        if Some(self.writes) == self.fail_write {
            return false;
        }
        self.target[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.writes += 1;
        true
    }
    fn reply(&mut self, response: &[u8]) -> bool {
        if self.fail_reply {
            return false;
        }
        self.sends += 1;
        self.replies[..response.len()].copy_from_slice(response);
        self.response = response.try_into().ok();
        true
    }
}
#[test]
fn one_shot_preserves_pixels_outside_the_authorized_rectangle() {
    let mut io = Io::new();
    serve_once(&mut io, CLIENT).unwrap();
    assert_eq!(draw().decode_response(&io.response.unwrap()), Some(Ok(4)));
    for row in io.target.chunks_exact(STRIDE) {
        assert_eq!(&row[..4], &[7; 4]);
        assert_eq!(&row[4..12], &[0x12, 0xab, 0x34, 255, 0x12, 0xab, 0x34, 255]);
        assert_eq!(&row[12..], &[7; 4]);
    }
}
#[test]
fn authenticated_sender_and_capability_shape_precede_resource_use() {
    let mut io = Io::new();
    io.sender = TaskId::from_token(CLIENT.token() + (1 << 32));
    assert_eq!(serve_once(&mut io, CLIENT), Err(GuestError::UnexpectedPeer));
    io.sender = CLIENT;
    io.caps = 1;
    assert_eq!(
        serve_once(&mut io, CLIENT),
        Err(GuestError::UnexpectedCapabilities)
    );
    assert_eq!(io.target, [7; TARGET_BYTES]);
    assert_eq!(io.response, None);
}
#[test]
fn denied_and_invalid_calls_leave_the_target_unchanged() {
    let mut io = Io::new();
    io.permit = false;
    serve_once(&mut io, CLIENT).unwrap();
    assert_eq!(
        draw().decode_response(&io.response.unwrap()),
        Some(Err(wire::ReplaceOpaqueError::PermissionDenied))
    );
    io.permit = true;
    io.bytes -= 1;
    serve_once(&mut io, CLIENT).unwrap();
    assert_eq!(
        draw().decode_response(&io.response.unwrap()),
        Some(Err(wire::ReplaceOpaqueError::InvalidRequest))
    );
    assert_eq!(io.writes, 0);
}
#[test]
fn partial_row_publication_and_lost_completion_are_uncertain() {
    let mut io = Io::new();
    io.fail_write = Some(1);
    assert_eq!(
        serve_once(&mut io, CLIENT),
        Err(GuestError::OutputUncertain)
    );
    assert_eq!(io.writes, 1);
    assert_eq!(io.response, None);
    assert_eq!(io.target[STRIDE..], [7; STRIDE]);
    let mut io = Io::new();
    io.fail_reply = true;
    assert_eq!(serve_once(&mut io, CLIENT), Err(GuestError::ReplyUncertain));
    assert_eq!(io.writes, 2);
}

#[test]
fn ready_turn_checks_every_draw_keeps_order_and_publishes_once() {
    let calls = [
        draw(),
        wire::ReplaceOpaqueRequest { x: WIDTH, ..draw() },
        draw(),
        wire::ReplaceOpaqueRequest {
            x: 2,
            width: 1,
            rgb: 0xabcdef,
            ..draw()
        },
    ];
    let mut io = Io::new();
    io.bytes = wire::ready::encode(&calls, &mut io.request).unwrap().len();
    io.deny_at = Some(3);
    serve_once(&mut io, CLIENT).unwrap();
    assert_eq!((io.sends, io.checks, io.writes), (1, 4, 4));
    let expected = [
        Ok(4),
        Err(wire::ReplaceOpaqueError::InvalidRequest),
        Err(wire::ReplaceOpaqueError::PermissionDenied),
        Ok(2),
    ];
    for ((call, status), bytes) in calls
        .iter()
        .zip(expected)
        .zip(io.replies.chunks_exact(wire::RESPONSE_BYTES))
    {
        assert_eq!(call.decode_response(bytes), Some(status));
    }
    for row in io.target.chunks_exact(STRIDE) {
        assert_eq!(
            row,
            &[
                7, 7, 7, 7, 0x12, 0xab, 0x34, 255, 0xab, 0xcd, 0xef, 255, 7, 7, 7, 7
            ]
        );
    }
    let mut io = Io::new();
    io.bytes = wire::ready::encode(&calls, &mut io.request).unwrap().len();
    io.fail_write = Some(2);
    assert_eq!(
        serve_once(&mut io, CLIENT),
        Err(GuestError::OutputUncertain)
    );
    assert_eq!((io.writes, io.sends, io.checks), (2, 0, 3));
}
