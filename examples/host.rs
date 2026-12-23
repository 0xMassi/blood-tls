use std::ffi::{CStr, c_char, c_void};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const CONNECT: Duration = Duration::from_secs(5);
const READ: Duration = Duration::from_secs(20);
const MAX_RECEIVED: usize = 64 << 20;
const THREADS: usize = 24;

#[link(name = "blood_tls")]
unsafe extern "C" {
    fn blood_tls_fetch(
        context: *mut c_void,
        open: usize,
        close: usize,
        send: usize,
        receive: usize,
        is_ready: usize,
        arrived: usize,
        failed: usize,
        browser: u32,
        limit: u32,
        url: *const u8,
        url_length: usize,
        headers: *const u8,
        headers_length: usize,
        roots: *const u8,
        roots_length: usize,
    ) -> i32;
    fn blood_thread_enter() -> i32;
    fn blood_thread_leave();
    fn blood_cdylib_last_trap() -> i32;
    fn blood_last_trap_msg() -> *const c_char;
}

#[derive(Default)]
struct Options {
    browser: u32,
    limit: u32,
    total: Duration,
    headers: String,
    proxy: Option<String>,
    allow_private: bool,
}

struct Hop {
    url: String,
    status: u32,
    headers: usize,
    body: Vec<u8>,
    at: Duration,
}

struct Host<'a> {
    options: &'a Options,
    start: Instant,
    streams: Vec<Option<TcpStream>>,
    received: usize,
    hops: Vec<Hop>,
    why: String,
}

impl Host<'_> {
    fn left(&self, most: Duration) -> Option<Duration> {
        self.options.total.checked_sub(self.start.elapsed()).filter(|left| !left.is_zero()).map(|left| left.min(most))
    }

    fn refuse(&mut self, why: &str) -> i64 {
        self.why = why.into();
        -1
    }

    fn dial(&self, addresses: &[SocketAddr]) -> Result<TcpStream, String> {
        let mut why = "no address".to_string();
        for address in addresses {
            let wait = self.left(CONNECT).ok_or("out of time")?;
            match TcpStream::connect_timeout(address, wait) {
                Ok(stream) => return stream.set_nodelay(true).map(|()| stream).map_err(|e| e.to_string()),
                Err(error) => why = error.to_string(),
            }
        }
        Err(why)
    }

    fn open(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let addresses: Vec<_> = (bare, port).to_socket_addrs().map_err(|e| e.to_string())?.collect();
        if !self.options.allow_private && addresses.iter().any(|a| !is_public(a.ip())) {
            return Err("private address".into());
        }
        let Some(proxy) = &self.options.proxy else {
            return self.dial(&addresses);
        };
        let hops: Vec<_> = proxy.to_socket_addrs().map_err(|e| e.to_string())?.collect();
        let mut stream = self.dial(&hops)?;
        stream.set_read_timeout(self.left(CONNECT)).map_err(|e| e.to_string())?;
        write!(stream, "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").map_err(|e| e.to_string())?;
        let mut reply = Vec::new();
        let mut byte = [0];
        while !reply.ends_with(b"\r\n\r\n") {
            if reply.len() > 8192 || stream.read(&mut byte).map_err(|e| e.to_string())? == 0 {
                return Err("bad answer from the proxy".into());
            }
            reply.push(byte[0]);
        }
        if reply.get(9..12) != Some(b"200") {
            return Err("refused by the proxy".into());
        }
        Ok(stream)
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..20).contains(&b)))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            if let Some(inner) = ip.to_ipv4_mapped() {
                return is_public(IpAddr::V4(inner));
            }
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return is_public(IpAddr::V4(Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]))));
            }
            s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0xdb8))
        }
    }
}

unsafe fn host<'a>(context: *mut c_void) -> &'a mut Host<'a> {
    unsafe { &mut *context.cast() }
}

unsafe fn bytes<'a>(start: *const u8, length: usize) -> &'a [u8] {
    if length == 0 { &[] } else { unsafe { std::slice::from_raw_parts(start, length) } }
}

extern "C" fn open(context: *mut c_void, name: *const u8, length: usize, port: u32) -> i64 {
    let (host, name) = unsafe { (host(context), bytes(name, length)) };
    host.why.clear();
    match host.open(&String::from_utf8_lossy(name), port as u16) {
        Ok(stream) => {
            host.streams.push(Some(stream));
            host.streams.len() as i64 - 1
        }
        Err(why) => host.refuse(&why),
    }
}

extern "C" fn close(context: *mut c_void, id: i64) {
    unsafe { host(context) }.streams[id as usize] = None;
}

extern "C" fn send(context: *mut c_void, id: i64, start: *const u8, length: usize) -> i64 {
    let (host, data) = unsafe { (host(context), bytes(start, length)) };
    let Some(wait) = host.left(READ) else { return host.refuse("out of time") };
    let Some(stream) = &mut host.streams[id as usize] else { return -1 };
    match stream.set_write_timeout(Some(wait)).and_then(|()| stream.write_all(data)) {
        Ok(()) => 0,
        Err(error) => host.refuse(&error.to_string()),
    }
}

extern "C" fn receive(context: *mut c_void, id: i64, start: *mut u8, length: usize) -> i64 {
    let host = unsafe { host(context) };
    let into = unsafe { std::slice::from_raw_parts_mut(start, length) };
    if host.received >= MAX_RECEIVED {
        return host.refuse("too much data");
    }
    let Some(wait) = host.left(READ) else { return host.refuse("out of time") };
    let Some(stream) = &mut host.streams[id as usize] else { return -1 };
    match stream.set_read_timeout(Some(wait)).and_then(|()| stream.read(into)) {
        Ok(count) => {
            host.received += count;
            count as i64
        }
        Err(error) => host.refuse(&error.to_string()),
    }
}

extern "C" fn is_ready(context: *mut c_void, id: i64, patience: u64) -> i64 {
    let host = unsafe { host(context) };
    let wait = host.left(Duration::from_nanos(patience.max(1000)));
    let Some(stream) = &mut host.streams[id as usize] else { return 0 };
    let mut byte = [0];
    match stream.set_read_timeout(Some(wait.unwrap_or(Duration::from_micros(1)))).and_then(|()| stream.peek(&mut byte)) {
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => 0,
        _ => 1,
    }
}

#[allow(clippy::too_many_arguments)]
extern "C" fn arrived(context: *mut c_void, status: u32, url: *const u8, url_length: usize, headers: *const u8, headers_length: usize, body: *const u8, body_length: usize) {
    let host = unsafe { host(context) };
    let (url, headers, body) = unsafe { (bytes(url, url_length), bytes(headers, headers_length), bytes(body, body_length)) };
    host.hops.push(Hop {
        url: String::from_utf8_lossy(url).into_owned(),
        status,
        headers: String::from_utf8_lossy(headers).lines().count(),
        body: body.to_vec(),
        at: host.start.elapsed(),
    });
}

extern "C" fn failed(context: *mut c_void, start: *const u8, length: usize) {
    let (host, why) = unsafe { (host(context), bytes(start, length)) };
    let why = String::from_utf8_lossy(why);
    host.why = if host.why.is_empty() { why.into_owned() } else { format!("{why}: {}", host.why) };
}

fn fetch(url: &str, options: &Options, roots: &[u8]) -> (Vec<Hop>, Option<String>) {
    let mut host = Host { options, start: Instant::now(), streams: Vec::new(), received: 0, hops: Vec::new(), why: String::new() };
    let is_done = unsafe {
        blood_tls_fetch(
            (&raw mut host).cast(),
            open as *const () as usize,
            close as *const () as usize,
            send as *const () as usize,
            receive as *const () as usize,
            is_ready as *const () as usize,
            arrived as *const () as usize,
            failed as *const () as usize,
            options.browser,
            options.limit,
            url.as_ptr(),
            url.len(),
            options.headers.as_ptr(),
            options.headers.len(),
            roots.as_ptr(),
            roots.len(),
        )
    };
    if is_done == 1 {
        return (host.hops, None);
    }
    if unsafe { blood_cdylib_last_trap() } != 0 {
        let why = unsafe { CStr::from_ptr(blood_last_trap_msg()) };
        host.why = format!("trap: {}", why.to_string_lossy());
    }
    (host.hops, Some(host.why))
}

fn main() {
    let mut options = Options { limit: 20, total: Duration::from_secs(40), ..Options::default() };
    let mut urls = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| panic!("{arg} needs a value"));
        match arg.as_str() {
            "--safari" => options.browser = 1,
            "--allow-private" => options.allow_private = true,
            "--limit" => options.limit = value().parse().expect("a number"),
            "--total" => options.total = Duration::from_secs(value().parse().expect("a number")),
            "--proxy" => options.proxy = Some(value()),
            "-H" => options.headers += &format!("{}\r\n", value()),
            _ => urls.push(arg),
        }
    }
    let roots = std::env::var("SSL_CERT_FILE").unwrap_or("/etc/ssl/cert.pem".into());
    let roots = std::fs::read(&roots).expect("a file of trusted authorities");
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..THREADS.min(urls.len()) {
            scope.spawn(|| {
                unsafe { blood_thread_enter() };
                while let Some(url) = urls.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let (hops, why) = fetch(url, &options, &roots);
                    let mut out = String::new();
                    for hop in &hops {
                        out += &format!("{url} {} {} {} headers {} bytes {:.0} ms\n", hop.url, hop.status, hop.headers, hop.body.len(), hop.at.as_secs_f64() * 1000.0);
                    }
                    if let Some(why) = why {
                        out += &format!("{url} - 000 {why}\n");
                    }
                    print!("{out}");
                }
                unsafe { blood_thread_leave() };
            });
        }
    });
}
