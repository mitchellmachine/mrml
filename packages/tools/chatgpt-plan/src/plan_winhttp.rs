//! Fixed-origin Windows HTTPS transport for plan and account requests.
use super::{HOST, Request};
use crate::{Error, MimeKind, Result};
use std::{
    ffi::c_void,
    io, ptr,
    time::{Duration, Instant},
};

type Raw = *mut c_void;
#[link(name = "winhttp", kind = "raw-dylib")]
unsafe extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access: u32,
        proxy: *const u16,
        bypass: *const u16,
        flags: u32,
    ) -> Raw;
    fn WinHttpSetTimeouts(handle: Raw, resolve: i32, connect: i32, send: i32, receive: i32) -> i32;
    fn WinHttpConnect(handle: Raw, server: *const u16, port: u16, reserved: u32) -> Raw;
    fn WinHttpOpenRequest(
        connect: Raw,
        method: *const u16,
        path: *const u16,
        version: *const u16,
        referer: *const u16,
        accept: *const *const u16,
        flags: u32,
    ) -> Raw;
    fn WinHttpSetOption(handle: Raw, option: u32, data: *const c_void, size: u32) -> i32;
    fn WinHttpSendRequest(
        handle: Raw,
        headers: *const u16,
        count: u32,
        body: *const c_void,
        size: u32,
        total: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(handle: Raw, reserved: Raw) -> i32;
    fn WinHttpQueryHeaders(
        handle: Raw,
        query: u32,
        name: *const u16,
        data: Raw,
        size: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpQueryDataAvailable(handle: Raw, available: *mut u32) -> i32;
    fn WinHttpReadData(handle: Raw, buffer: Raw, size: u32, used: *mut u32) -> i32;
    fn WinHttpCloseHandle(handle: Raw) -> i32;
}

fn classify(code: i32) -> Error {
    match code {
        12007 => Error::Dns,
        12002 => Error::NetworkTimeout,
        12029 | 12030 => Error::Connect,
        12037 | 12038 | 12045 | 12057 | 12169 | 12170 | 12175 | 12179 => Error::Tls,
        12166 | 12167 | 12178 | 12180 => Error::Proxy,
        12150 | 12152 | 12153 | 12155 => Error::InvalidResponse,
        _ => Error::Transport,
    }
}
fn last_error() -> Error {
    classify(io::Error::last_os_error().raw_os_error().unwrap_or(0))
}
fn checked(ok: i32) -> Result<()> {
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}
fn request_headers(fields: &[(&str, &str)]) -> Result<(Vec<u16>, u32)> {
    let mut headers = String::new();
    for (name, value) in fields {
        if value.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
            return Err(Error::LocalPolicy);
        }
        headers.push_str(&format!("{name}: {value}\r\n"));
    }
    let headers = wide(&headers);
    let characters = u32::try_from(headers.len() - 1).map_err(|_| Error::LocalPolicy)?;
    Ok((headers, characters))
}

fn response_mime(field: &[u16], bytes: u32, expected: &str) -> Result<()> {
    // WinHttpQueryHeaders reports bytes, excluding the terminating UTF-16 NUL.
    let units = bytes as usize / 2;
    let decoded = (bytes.is_multiple_of(2) && field.get(units) == Some(&0))
        .then(|| String::from_utf16(&field[..units]).ok())
        .flatten();
    crate::check_mime(
        Some(
            decoded
                .as_deref()
                .ok_or(Error::ResponseMime(MimeKind::Malformed))?,
        ),
        expected,
    )
}

fn query_content_type(request: &Handle, expected: &str) -> Result<()> {
    const CONTENT_TYPE: u32 = 1;
    const HEADER_NOT_FOUND: i32 = 12150;
    const INSUFFICIENT_BUFFER: i32 = 122;

    let mut field = [0u16; 256];
    let mut bytes = 0;
    let mut index = 0;
    let found = query_string_header(request, CONTENT_TYPE, None, &mut field, &mut bytes, &mut index);
    if found == 0 {
        return Err(Error::ResponseMime(
            match io::Error::last_os_error().raw_os_error() {
                Some(HEADER_NOT_FOUND) => MimeKind::Missing,
                Some(INSUFFICIENT_BUFFER) => MimeKind::Oversize,
                _ => MimeKind::QueryFailed,
            },
        ));
    }
    response_mime(&field, bytes, expected)?;

    // Check for a second field without copying or accepting its value.
    let next = query_string_header(request, CONTENT_TYPE, None, &mut [], &mut bytes, &mut index);
    if next != 0 {
        return Err(Error::ResponseMime(MimeKind::Combined));
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(HEADER_NOT_FOUND) => Ok(()),
        Some(INSUFFICIENT_BUFFER) => Err(Error::ResponseMime(MimeKind::Combined)),
        _ => Err(Error::ResponseMime(MimeKind::QueryFailed)),
    }
}
fn query_string_header(
    request: &Handle,
    kind: u32,
    name: Option<&[u16]>,
    buffer: &mut [u16],
    bytes: &mut u32,
    index: &mut u32,
) -> i32 {
    let output = if buffer.is_empty() {
        ptr::null_mut()
    } else {
        buffer.as_mut_ptr().cast()
    };
    *bytes = std::mem::size_of_val(buffer) as u32;
    let name = name.map_or(ptr::null(), |name| name.as_ptr());
    // SAFETY: custom names are NUL-terminated and live through the call. The output size is
    // derived from its slice; an empty slice queries the required size.
    unsafe { WinHttpQueryHeaders(request.0, kind, name, output, bytes, index) }
}

fn query_usage_header(request: &Handle, name: &str) -> Option<String> {
    const CUSTOM: u32 = 65535;
    const HEADER_NOT_FOUND: i32 = 12150;

    let name = wide(name);
    let mut field = [0u16; 17];
    let mut bytes = 0;
    let mut index = 0;
    if query_string_header(request, CUSTOM, Some(&name), &mut field, &mut bytes, &mut index) == 0 {
        return None;
    }
    let units = bytes as usize / 2;
    if !bytes.is_multiple_of(2) || field.get(units) != Some(&0) {
        return None;
    }
    if query_string_header(request, CUSTOM, Some(&name), &mut [], &mut bytes, &mut index) != 0
        || io::Error::last_os_error().raw_os_error() != Some(HEADER_NOT_FOUND)
    {
        return None;
    }
    String::from_utf16(&field[..units]).ok()
}

fn open_session() -> Result<Handle> {
    const NO_PROXY: u32 = 1;
    // SAFETY: the NUL-terminated agent string lives through WinHttpOpen.
    Handle::new(unsafe {
        WinHttpOpen(
            wide("mrml-chatgpt-plan/1").as_ptr(),
            NO_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}
struct Handle(Raw);
impl Handle {
    fn new(raw: Raw) -> Result<Self> {
        if raw.is_null() {
            Err(last_error())
        } else {
            Ok(Self(raw))
        }
    }
    fn option(&self, option: u32, values: &[u32]) -> Result<()> {
        // Synchronous option setter copies from this initialized DWORD slice.
        // SAFETY: the owned handle is live and the option buffer is valid for its passed size.
        checked(unsafe {
            WinHttpSetOption(
                self.0,
                option,
                values.as_ptr().cast(),
                std::mem::size_of_val(values) as u32,
            )
        })
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this owned, non-null WinHTTP handle is released once on drop.
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}

pub(super) fn send(
    operation: Request<'_>,
    allow_missing_stream_mime: bool,
    chunk: &mut dyn FnMut(&[u8]) -> Result<()>,
    usage: crate::plan_usage::Capture<'_>,
) -> Result<String> {
    let (method, body) = match &operation {
        Request::Catalog(_) => ("GET", &[][..]),
        Request::Response { body, .. } => ("POST", body.as_bytes()),
    };
    exchange(
        Origin::Https(HOST),
        method,
        operation.path(),
        &operation.headers(),
        body,
        allow_missing_stream_mime && matches!(operation, Request::Response { .. }),
        chunk,
        usage.filter(|_| matches!(operation, Request::Response { .. })),
        |status| {
            operation
                .body_spec(status)
                .map(|spec| spec.map(|(mime, limit)| (Some(mime), limit)))
        },
    )
    .map(|(_, body)| body)
}

pub(super) fn account(request: super::AccountRequest<'_>) -> Result<(u16, String)> {
    let (method, body, headers) = request.parameters();
    exchange(
        Origin::Https("auth.openai.com"),
        method,
        request.path(),
        headers,
        body,
        false,
        &mut |_| Ok(()),
        None,
        |status| request.body_spec(status).map(Some),
    )
}

enum Origin {
    Https(&'static str),
    #[cfg(test)]
    Loopback(u16),
}

fn exchange(
    origin: Origin,
    method: &str,
    path: &str,
    fields: &[(&str, &str)],
    body: &[u8],
    allow_missing_stream_mime: bool,
    observe: &mut dyn FnMut(&[u8]) -> Result<()>,
    usage: crate::plan_usage::Capture<'_>,
    response_spec: impl FnOnce(u16) -> Result<Option<(Option<&'static str>, usize)>>,
) -> Result<(u16, String)> {
    const SECURE: u32 = 0x00800000;
    const SECURE_PROTOCOLS: u32 = 84;
    const TLS12_AND_TLS13: u32 = 0x0800 | 0x2000;
    const FAILED_CONNECTION_RETRIES: u32 = 162;
    const DISABLE_FEATURE: u32 = 63;
    const NO_COOKIES_REDIRECTS_AUTH_OR_KEEPALIVE: u32 = 1 | 2 | 4 | 8;
    const ENABLE_FEATURE: u32 = 79;
    const SSL_REVOCATION: u32 = 1;
    let deadline = Instant::now() + Duration::from_secs(60);
    let session = open_session()?;
    // SAFETY: the synchronous session is live and timeout arguments are integers in milliseconds.
    checked(unsafe { WinHttpSetTimeouts(session.0, 10000, 10000, 15000, 15000) })?;
    session.option(SECURE_PROTOCOLS, &[TLS12_AND_TLS13])?;
    session.option(FAILED_CONNECTION_RETRIES, &[0, 0])?;
    let (host, port, flags) = match origin {
        Origin::Https(host) => (host, 443, SECURE),
        #[cfg(test)]
        Origin::Loopback(port) => ("127.0.0.1", port, 0),
    };
    let host = wide(host);
    // SAFETY: the session and NUL-terminated fixed DNS name are live for the call.
    let connection = Handle::new(unsafe { WinHttpConnect(session.0, host.as_ptr(), port, 0) })?;
    // SAFETY: the live connection and both NUL-terminated strings remain valid for the call.
    let request = Handle::new(unsafe {
        WinHttpOpenRequest(
            connection.0,
            wide(method).as_ptr(),
            wide(path).as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        )
    })?;
    request.option(DISABLE_FEATURE, &[NO_COOKIES_REDIRECTS_AUTH_OR_KEEPALIVE])?;
    if flags == SECURE {
        request.option(ENABLE_FEATURE, &[SSL_REVOCATION])?;
    }
    let (headers, header_characters) = request_headers(fields)?;
    let body_len = u32::try_from(body.len()).map_err(|_| Error::LocalPolicy)?;
    // SAFETY: the synchronous request borrows bounded live header and body buffers of the given sizes.
    checked(unsafe {
        WinHttpSendRequest(
            request.0,
            headers.as_ptr(),
            header_characters,
            body.as_ptr().cast(),
            body_len,
            body_len,
            0,
        )
    })?;
    // SAFETY: the request is still owned and no reserved callback argument is used.
    checked(unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) })?;
    const STATUS_NUMBER: u32 = 19 | 0x20000000;
    let mut status = 0u32;
    let mut size = 4;
    // SAFETY: the numeric query receives a writable DWORD and its exact buffer extent.
    checked(unsafe {
        WinHttpQueryHeaders(
            request.0,
            STATUS_NUMBER,
            ptr::null(),
            (&mut status as *mut u32).cast(),
            &mut size,
            ptr::null_mut(),
        )
    })?;
    let status = u16::try_from(status).map_err(|_| Error::InvalidResponse)?;
    let Some((mime, limit)) = response_spec(status)? else {
        return Ok((status, String::new()));
    };
    let mut missing_stream_mime = false;
    if let Some(mime) = mime {
        match query_content_type(&request, mime) {
            Err(Error::ResponseMime(crate::MimeKind::Missing))
                if allow_missing_stream_mime && status == 200 && mime == "text/event-stream" =>
            {
                missing_stream_mime = true;
            }
            result => result?,
        }
    }
    if let Some((expires, result)) = usage.filter(|_| status == 200 && mime == Some("text/event-stream")) {
        *result = crate::now().ok().and_then(|now| {
            crate::plan_usage::Receipt::read(expires, now, |name| query_usage_header(&request, name))
        });
    }
    let mut buffer = [0u8; 8192];
    let mut body = Vec::new();
    loop {
        if Instant::now() > deadline {
            return Err(Error::NetworkTimeout);
        }
        let mut amount = buffer.len() as u32;
        if mime == Some("text/event-stream") {
            let mut available = 0;
            // SAFETY: the synchronous request is live and the DWORD output is writable.
            checked(unsafe { WinHttpQueryDataAvailable(request.0, &mut available) })?;
            if available != 0 {
                amount = amount.min(available);
            }
        }
        let mut used = 0;
        // SAFETY: the synchronous read writes at most the full live buffer and returns its count.
        checked(unsafe {
            WinHttpReadData(
                request.0,
                buffer.as_mut_ptr().cast(),
                amount,
                &mut used,
            )
        })?;
        if used == 0 {
            break;
        }
        let chunk = buffer.get(..used as usize).ok_or(Error::InvalidResponse)?;
        super::append_chunk(&mut body, chunk, limit)?;
        observe(chunk)?;
    }
    let body = String::from_utf8(body).map_err(|_| Error::ResponseEncoding)?;
    if missing_stream_mime {
        check_headerless_stream(&body)?;
    }
    Ok((status, body))
}

// A missing declaration must not let the SSE parser skip arbitrary leading text.
fn check_headerless_stream(body: &str) -> Result<()> {
    for line in body.strip_prefix('\u{feff}').unwrap_or(body).lines() {
        let field = line.split_once(':').map_or(line, |(field, _)| field);
        if line.contains('\r') || !matches!(field, "" | "data" | "event" | "id" | "retry") {
            return Err(Error::SseFraming);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn serializes_actual_catalogue_and_response_headers_in_utf16_units() {
        let requests = [
            (
                Request::Catalog("Bearer fixture"),
                "Authorization: Bearer fixture\r\nAccept: application/json\r\n",
            ),
            (
                Request::Response {
                    bearer: "Bearer fixture",
                    body: "{}",
                },
                "Authorization: Bearer fixture\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\n",
            ),
        ];
        for (request, expected) in requests {
            let (headers, characters) = request_headers(&request.headers()).unwrap();
            assert_eq!(characters as usize, expected.encode_utf16().count());
            assert_eq!(
                String::from_utf16(&headers[..characters as usize]).unwrap(),
                expected
            );
            assert_eq!(headers.get(characters as usize), Some(&0));
        }
    }

    #[test]
    fn mime_query_uses_byte_count_without_the_terminator() {
        use crate::MimeKind;
        let expected = wide("text/event-stream; charset=utf-8");
        let bytes = ((expected.len() - 1) * 2) as u32;
        assert_eq!(response_mime(&expected, bytes, "text/event-stream"), Ok(()));
        for invalid in [bytes - 1, bytes + 2, u32::MAX] {
            assert_eq!(
                response_mime(&expected, invalid, "text/event-stream"),
                Err(Error::ResponseMime(MimeKind::Malformed))
            );
        }
        let actual = wide("application/json");
        assert_eq!(
            response_mime(
                &actual,
                ((actual.len() - 1) * 2) as u32,
                "text/event-stream"
            ),
            Err(Error::ResponseMime(MimeKind::Json))
        );
    }

    fn loopback_response(headers: &str) -> Result<(u16, String)> {
        loopback_exchange(headers, "OK", false, &mut |_| Ok(()), None)
    }

    fn loopback_exchange(
        headers: &str,
        body: &str,
        allow_missing_stream_mime: bool,
        observe: &mut dyn FnMut(&[u8]) -> Result<()>,
        usage: crate::plan_usage::Capture<'_>,
    ) -> Result<(u16, String)> {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let reply =
            format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len());
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut conn = loop {
                match listener.accept() {
                    Ok((conn, _)) => break conn,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("loopback listener stopped: {:?}", error.kind()),
                }
            };
            conn.set_nonblocking(false).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(&mut conn);
            let mut request = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                request.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            assert!(request.starts_with("POST /v1/responses HTTP/1.1\r\n"));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("\r\naccept: text/event-stream\r\n")
            );
            let mut body = [0; 2];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"{}");
            let split = reply.find("\r\n\r\n").unwrap() + 4;
            conn.write_all(&reply.as_bytes()[..split]).unwrap();
            for chunk in reply.as_bytes()[split..].chunks(128) {
                if conn.write_all(chunk).is_err() {
                    break; // A cancelled reader can close the connection before the fixture ends.
                }
                if reply.len() > 128 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let result = exchange(
            Origin::Loopback(port),
            "POST",
            "/v1/responses",
            &[("Accept", "text/event-stream")],
            b"{}",
            allow_missing_stream_mime,
            observe,
            usage,
            |_| Ok(Some((Some("text/event-stream"), 2048))),
        );
        server.join().unwrap();
        result
    }

    #[test]
    fn queries_real_loopback_content_type() {
        for mime in [
            "text/event-stream",
            "TEXT/EVENT-STREAM; charset=UTF-8",
            "text/event-stream; charset=\"utf-8\"",
            "text/event-stream; note=\"one,two\"",
        ] {
            assert_eq!(
                loopback_response(&format!("Content-Type: {mime}\r\n")),
                Ok((200, "OK".into()))
            );
        }
    }

    #[test]
    fn real_query_distinguishes_non_stream_headers() {
        let large = format!(
            "Content-Type: text/event-stream; label={}\r\n",
            "x".repeat(550)
        );
        for (headers, kind) in [
            ("", MimeKind::Missing),
            ("Content-Type: broken\r\n", MimeKind::Malformed),
            (
                "Content-Type: text/event-stream, text/html\r\n",
                MimeKind::Combined,
            ),
            (
                "Content-Type: text/event-stream\r\nContent-Type: text/html\r\n",
                MimeKind::Combined,
            ),
            ("Content-Type: application/json\r\n", MimeKind::Json),
            (&large, MimeKind::Oversize),
        ] {
            assert_eq!(loopback_response(headers), Err(Error::ResponseMime(kind)));
        }
    }

    #[test]
    fn only_plan_chat_accepts_headerless_completed_sse() {
        const DELTA: &str = "event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_fixture\",\"output_index\":0,\"content_index\":0,\"delta\":\"OK\"}\r\n\r\n";
        const COMPLETED: &str = "event: response.completed\r\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"OK\"}]}]}}\r\n\r\n";
        let stream = format!("{DELTA}{COMPLETED}");
        let reply = |headers: &str, body: &str, allow_missing| {
            loopback_exchange(headers, body, allow_missing, &mut |_| Ok(()), None)
                .and_then(|(_, body)| crate::review::finish_chat(&body))
        };
        assert_eq!(reply("", &stream, true), Ok("OK".into()));
        let mut preview = crate::review::Preview::default();
        let mut before_end = false;
        let mut received = 0;
        let (_, body) = loopback_exchange("", &stream, true, &mut |chunk| {
            received += chunk.len();
            preview.feed(chunk);
            before_end |= received < stream.len() && preview.reply == "OK";
            Ok(())
        }, None).unwrap();
        assert!(before_end);
        assert_eq!(crate::review::finish_chat(&body), Ok("OK".into()));
        let mut cancel = |_: &[u8]| Err(Error::ChatCancelled);
        assert_eq!(
            loopback_exchange("", &stream, true, &mut cancel, None),
            Err(Error::ChatCancelled)
        );
        assert_eq!(reply("", &stream, false), Err(Error::ResponseMime(MimeKind::Missing)));
        assert_eq!(
            reply("Content-Type: application/json\r\n", &stream, true),
            Err(Error::ResponseMime(MimeKind::Json))
        );
        assert_eq!(
            reply("Content-Type: broken\r\n", &stream, true),
            Err(Error::ResponseMime(MimeKind::Malformed))
        );
        assert_eq!(
            reply("Content-Type: text/event-stream\r\nContent-Type: text/event-stream\r\n", &stream, true),
            Err(Error::ResponseMime(MimeKind::Combined))
        );
        for prefix in ["<!DOCTYPE html>\r\n", "{\"text\":\"OK\"}\r\n", "some plain text\r\n"] {
            assert_eq!(reply("", &format!("{prefix}{stream}"), true), Err(Error::SseFraming));
        }
        assert_eq!(reply("", "", true), Err(Error::MissingCompletion));
        assert_eq!(reply("", DELTA, true), Err(Error::MissingCompletion));
        assert_eq!(reply("", stream.trim_end(), true), Err(Error::SseFraming));
    }

    #[test]
    fn reads_only_unique_usage_headers_from_real_winhttp() {
        use crate::plan_usage::Display;

        let now = crate::now().unwrap();
        let valid = format!(
            "Content-Type: text/event-stream\r\nx-codex-primary-used-percent: 37.5\r\nx-codex-primary-window-minutes: 300\r\nx-codex-primary-reset-at: {}\r\n",
            now + 60
        );
        for (extra, admitted) in [
            ("", true),
            ("x-codex-primary-used-percent: 37.5\r\n", false),
        ] {
            let mut receipt = None;
            loopback_exchange(&format!("{valid}{extra}"), "OK", true, &mut |_| Ok(()), Some((now + 120, &mut receipt))).unwrap();
            assert_eq!(receipt.is_some(), admitted);
            let started = Instant::now();
            let mut display = Display::default();
            display.begin(started);
            display.finish(started, receipt);
            assert_eq!(display.label(true, crate::now().unwrap()).contains("37.5%"), admitted);
            assert!(!display.label(false, now).contains("37.5%"));
        }
    }

    #[test]
    fn real_query_failure_is_sanitized() {
        let session = open_session().unwrap();
        // A session handle has no response headers.
        assert_eq!(
            query_content_type(&session, "text/event-stream"),
            Err(Error::ResponseMime(MimeKind::QueryFailed))
        );
    }

    #[test]
    fn network_failures_expose_only_their_category() {
        for (code, expected) in [
            (12007, Error::Dns),
            (12029, Error::Connect),
            (12180, Error::Proxy),
            (12175, Error::Tls),
            (12002, Error::NetworkTimeout),
            (12152, Error::InvalidResponse),
            (99999, Error::Transport),
        ] {
            assert_eq!(classify(code), expected);
        }
    }
}
