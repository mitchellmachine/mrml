use crate::{
    Error, Result,
    oauth::{Attempt, Grant},
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

pub fn open(url: &str) -> Result<()> {
    if !url.starts_with("https://auth.openai.com/api/accounts/authorize?") {
        return Err(Error::Browser);
    }
    #[cfg(windows)]
    {
        use std::{ffi::c_void, ptr};
        #[link(name = "shell32", kind = "raw-dylib")]
        unsafe extern "system" {
            fn ShellExecuteW(
                window: *mut c_void,
                action: *const u16,
                file: *const u16,
                parameters: *const u16,
                directory: *const u16,
                show: i32,
            ) -> isize;
        }
        let url: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
        // SAFETY: the URL has a terminating NUL and remains live through the synchronous call.
        let result = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                ptr::null(),
                url.as_ptr(),
                ptr::null(),
                ptr::null(),
                1,
            )
        };
        if result <= 32 {
            return Err(Error::Browser);
        }
    }
    #[cfg(not(windows))]
    {
        use std::process::{Command, Stdio};
        Command::new("/usr/bin/xdg-open").env_remove("OPENAI_API_KEY")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Browser)?;
    }
    Ok(())
}
pub fn bind() -> Result<TcpListener> {
    let socket = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| Error::Listener)?;
    socket.set_nonblocking(true).map_err(|_| Error::Listener)?;
    Ok(socket)
}
fn query<'a>(request: &'a str, port: u16) -> Result<&'a str> {
    let mut lines = request
        .strip_suffix("\r\n\r\n")
        .ok_or(Error::Callback)?
        .split("\r\n");
    let target = lines
        .next()
        .and_then(|s| s.strip_prefix("GET /auth/callback?"))
        .and_then(|s| s.strip_suffix(" HTTP/1.1"))
        .ok_or(Error::Callback)?;
    if target.is_empty() || !target.bytes().all(|b| b.is_ascii_graphic()) || target.contains('#') {
        return Err(Error::Callback);
    }
    let expected = format!("127.0.0.1:{port}");
    let mut found = false;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or(Error::Callback)?;
        if k.eq_ignore_ascii_case("host") {
            if found || v.trim() != expected {
                return Err(Error::Callback);
            }
            found = true;
        }
        if k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("content-length") && v.trim() != "0"
        {
            return Err(Error::Callback);
        }
    }
    found.then_some(target).ok_or(Error::Callback)
}
fn receive(
    stream: &mut TcpStream,
    port: u16,
    attempt: &Attempt,
    deadline: Instant,
) -> Result<Grant> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| Error::Callback)?;
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    while data.len() < 16384 && Instant::now() < deadline {
        let n = stream.read(&mut buf).map_err(|_| Error::Callback)?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|s| s == b"\r\n\r\n") {
            return attempt.callback(query(
                std::str::from_utf8(&data).map_err(|_| Error::Callback)?,
                port,
            )?);
        }
    }
    Err(Error::Callback)
}
pub fn wait(socket: TcpListener, attempt: &Attempt) -> Result<Grant> {
    let port = socket.local_addr().map_err(|_| Error::Listener)?.port();
    let deadline = Instant::now() + Duration::from_secs(15 * 60);
    while Instant::now() < deadline {
        match socket.accept() {
            Ok((mut stream, peer)) if peer.ip().is_loopback() => {
                let result = receive(
                    &mut stream,
                    port,
                    attempt,
                    deadline.min(Instant::now() + Duration::from_secs(3)),
                );
                let (status, body) = if result.is_ok() {
                    (
                        "200 OK",
                        "Authorization callback received. Return to MRML to check the result.",
                    )
                } else {
                    (
                        "400 Bad Request",
                        "The sign-in callback was declined or invalid. Return to MRML.",
                    )
                };
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                if matches!(
                    result,
                    Ok(_) | Err(Error::Consent | Error::RegistrationMismatch | Error::Identity)
                ) {
                    return result;
                }
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(_) => return Err(Error::Listener),
        }
    }
    Err(Error::Expired)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_exact_host_path_method_and_unique_host() {
        let ok = "GET /auth/callback?code=x HTTP/1.1\r\nHost: 127.0.0.1:48000\r\n\r\n";
        assert_eq!(query(ok, 48000), Ok("code=x"));
        for bad in [
            ok.replace("127.0.0.1", "localhost"),
            ok.replace("GET ", "POST "),
            ok.replace("/auth/", "/"),
            ok.replace("48000", "48001"),
            ok.replace("\r\nHost:", "\r\nHost: 127.0.0.1:48000\r\nHost:"),
        ] {
            assert_eq!(query(&bad, 48000), Err(Error::Callback))
        }
    }
}
