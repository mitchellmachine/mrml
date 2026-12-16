//! Fixed-origin Windows HTTPS transport for plan and account requests.
use super::{HOST, Request};
use crate::{Error, Result};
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
    crate::check_mime(decoded.as_deref(), expected)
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

pub(super) fn send(operation: Request<'_>) -> Result<String> {
    let (method, body) = match &operation {
        Request::Catalog(_) => ("GET", &[][..]),
        Request::Response { body, .. } => ("POST", body.as_bytes()),
    };
    exchange(
        HOST,
        method,
        operation.path(),
        &operation.headers(),
        body,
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
        "auth.openai.com",
        method,
        request.path(),
        headers,
        body,
        |status| request.body_spec(status).map(Some),
    )
}

fn exchange(
    host: &str,
    method: &str,
    path: &str,
    fields: &[(&str, &str)],
    body: &[u8],
    response_spec: impl FnOnce(u16) -> Result<Option<(Option<&'static str>, usize)>>,
) -> Result<(u16, String)> {
    const NO_PROXY: u32 = 1;
    const SECURE: u32 = 0x00800000;
    const SECURE_PROTOCOLS: u32 = 84;
    const TLS12_AND_TLS13: u32 = 0x0800 | 0x2000;
    const FAILED_CONNECTION_RETRIES: u32 = 162;
    const DISABLE_FEATURE: u32 = 63;
    const NO_COOKIES_REDIRECTS_AUTH_OR_KEEPALIVE: u32 = 1 | 2 | 4 | 8;
    const ENABLE_FEATURE: u32 = 79;
    const SSL_REVOCATION: u32 = 1;
    let deadline = Instant::now() + Duration::from_secs(60);
    // SAFETY: the NUL-terminated agent string lives through WinHttpOpen. No proxy or callback is supplied.
    let session = Handle::new(unsafe {
        WinHttpOpen(
            wide("mrml-chatgpt-plan/1").as_ptr(),
            NO_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    })?;
    // SAFETY: the synchronous session is live and timeout arguments are integers in milliseconds.
    checked(unsafe { WinHttpSetTimeouts(session.0, 10000, 10000, 15000, 15000) })?;
    session.option(SECURE_PROTOCOLS, &[TLS12_AND_TLS13])?;
    session.option(FAILED_CONNECTION_RETRIES, &[0, 0])?;
    let host = wide(host);
    // SAFETY: the session and NUL-terminated fixed DNS name are live for the call.
    let connection = Handle::new(unsafe { WinHttpConnect(session.0, host.as_ptr(), 443, 0) })?;
    // SAFETY: the live connection and both NUL-terminated strings remain valid for the call.
    let request = Handle::new(unsafe {
        WinHttpOpenRequest(
            connection.0,
            wide(method).as_ptr(),
            wide(path).as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            SECURE,
        )
    })?;
    request.option(DISABLE_FEATURE, &[NO_COOKIES_REDIRECTS_AUTH_OR_KEEPALIVE])?;
    request.option(ENABLE_FEATURE, &[SSL_REVOCATION])?;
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
    const CONTENT_TYPE: u32 = 1;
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
    if let Some(mime) = mime {
        let mut field = [0u16; 256];
        size = std::mem::size_of_val(&field) as u32;
        // SAFETY: the header query uses a writable UTF-16 buffer and reports its actual byte extent.
        let found = unsafe {
            WinHttpQueryHeaders(
                request.0,
                CONTENT_TYPE,
                ptr::null(),
                field.as_mut_ptr().cast(),
                &mut size,
                ptr::null_mut(),
            )
        };
        if found == 0 {
            return Err(match io::Error::last_os_error().raw_os_error() {
                Some(12150 | 122) => Error::ResponseMime(crate::MimeKind::MissingOrInvalid),
                Some(code) => classify(code),
                None => Error::Transport,
            });
        }
        response_mime(&field, size, mime)?;
    }
    let mut buffer = [0u8; 8192];
    let mut body = Vec::new();
    loop {
        if Instant::now() > deadline {
            return Err(Error::NetworkTimeout);
        }
        let mut used = 0;
        // SAFETY: the synchronous read writes at most the full live buffer and returns its count.
        checked(unsafe {
            WinHttpReadData(
                request.0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut used,
            )
        })?;
        if used == 0 {
            break;
        }
        let chunk = buffer.get(..used as usize).ok_or(Error::InvalidResponse)?;
        super::append_chunk(&mut body, chunk, limit)?;
    }
    String::from_utf8(body)
        .map(|body| (status, body))
        .map_err(|_| Error::ResponseEncoding)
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
                Err(Error::ResponseMime(MimeKind::MissingOrInvalid))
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
