use std::ffi::{CStr, c_char, c_void};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONNECT: Duration = Duration::from_secs(5);
const READ: Duration = Duration::from_secs(20);
const PAUSE: Duration = Duration::from_millis(20);
const MAX_RECEIVED: usize = 64 << 20;
const THREADS: usize = 24;
const MAX_SAME: usize = 6;
const MAX_KEPT: usize = 256;

const MSG_PEEK: i32 = 2;
#[cfg(target_os = "macos")]
const MSG_DONTWAIT: i32 = 0x80;
#[cfg(target_os = "linux")]
const MSG_DONTWAIT: i32 = 0x40;

unsafe extern "C" {
    #[link_name = "recv"]
    fn socket_receive(socket: i32, into: *mut u8, length: usize, flags: i32) -> isize;
}

fn peek_at_once(stream: &TcpStream) -> std::io::Result<usize> {
    let count = unsafe { socket_receive(stream.as_raw_fd(), [0].as_mut_ptr(), 1, MSG_PEEK | MSG_DONTWAIT) };
    usize::try_from(count).map_err(|_| std::io::Error::last_os_error())
}

#[repr(C)]
struct Calls {
    context: *mut c_void,
    open: extern "C" fn(*mut c_void, *const u8, usize, u32) -> i64,
    close: extern "C" fn(*mut c_void, i64),
    keep: Option<extern "C" fn(*mut c_void, i64, *const u8, usize, *const u8, usize, u32)>,
    take: Option<extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize) -> i64>,
    send: extern "C" fn(*mut c_void, i64, *const u8, usize) -> i64,
    receive: extern "C" fn(*mut c_void, i64, *mut u8, usize) -> i64,
    is_ready: extern "C" fn(*mut c_void, i64, u64) -> i64,
    arrived: extern "C" fn(*mut c_void, u32, *const u8, usize, *const u8, usize, *const u8, usize),
    failed: extern "C" fn(*mut c_void, *const u8, usize),
}

#[link(name = "blood_tls")]
unsafe extern "C" {
    fn blood_tls_roots(pem: *const u8, pem_length: usize, out: *mut u8, out_length: usize) -> i64;
    fn blood_tls_fetch(
        calls: *const Calls,
        browser: u32,
        wants_proofs: u32,
        limit: u32,
        method: *const u8,
        method_length: usize,
        url: *const u8,
        url_length: usize,
        headers: *const u8,
        headers_length: usize,
        body: *const u8,
        body_length: usize,
        roots: *const u8,
        roots_length: usize,
    ) -> i32;
    fn blood_thread_enter() -> i32;
    fn blood_thread_leave();
    fn blood_cdylib_last_trap() -> i32;
    fn blood_last_trap_msg() -> *const c_char;
}

#[derive(Clone, Default)]
struct Options {
    browser: u32,
    wants_proofs: bool,
    limit: u32,
    total: Duration,
    cancel: Option<Duration>,
    method: String,
    headers: String,
    body: Vec<u8>,
    proxy: Option<String>,
    allow_private: bool,
    is_fresh: bool,
    hurry: u32,
    idle: Duration,
    wait: Duration,
    roots: Arc<Vec<u8>>,
}

struct Hop {
    url: String,
    status: u32,
    headers: usize,
    body: Vec<u8>,
    at: Duration,
}

#[derive(Default)]
struct Cancel {
    state: Mutex<(bool, Option<Arc<TcpStream>>)>,
}

impl Cancel {
    fn cancel(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 = true;
        if let Some(stream) = &state.1 {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn is_cancelled(&self) -> bool {
        self.state.lock().unwrap().0
    }

    fn watch(&self, stream: &Arc<TcpStream>) {
        let mut state = self.state.lock().unwrap();
        state.1 = Some(stream.clone());
        if state.0 {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

struct Kept {
    key: Vec<u8>,
    stream: Option<Arc<TcpStream>>,
    state: Vec<u8>,
    since: Instant,
    most: Duration,
}

#[derive(Default)]
struct Pool(Mutex<Vec<Kept>>);

impl Pool {
    fn keep(&self, new: Kept) {
        let mut all = self.0.lock().unwrap();
        if all.iter().filter(|kept| kept.key == new.key).count() == MAX_SAME {
            let oldest = all.iter().position(|kept| kept.key == new.key).unwrap();
            all.remove(oldest);
        }
        if all.len() == MAX_KEPT {
            all.remove(0);
        }
        all.push(new);
    }

    fn take(&self, key: &[u8], idle: Duration, room: usize) -> Result<Kept, i64> {
        let mut all = self.0.lock().unwrap();
        all.retain(|kept| kept.stream.is_none() || kept.since.elapsed() < idle.min(kept.most));
        let newest = all.iter().rposition(|kept| kept.key == key).ok_or(-1)?;
        let size = all[newest].state.len();
        if size > room { Err(-(size as i64)) } else { Ok(all.remove(newest)) }
    }
}

struct Host<'a> {
    pool: &'a Pool,
    options: &'a Options,
    cancel: &'a Cancel,
    start: Instant,
    streams: Vec<Option<Arc<TcpStream>>>,
    received: usize,
    hops: Vec<Hop>,
    why: String,
}

impl Host<'_> {
    fn left(&self, most: Duration) -> Option<Duration> {
        if self.cancel.is_cancelled() {
            return None;
        }
        self.options.total.checked_sub(self.start.elapsed()).filter(|left| !left.is_zero()).map(|left| left.min(most))
    }

    fn refuse(&mut self, why: &str) -> i64 {
        self.why = if self.cancel.is_cancelled() { "cancelled".into() } else { why.into() };
        -1
    }

    fn dial(&self, addresses: &[SocketAddr]) -> Result<Arc<TcpStream>, String> {
        let mut why = "no address".to_string();
        for address in addresses {
            let wait = self.left(CONNECT).ok_or("out of time")?;
            match TcpStream::connect_timeout(address, wait) {
                Ok(stream) => {
                    stream.set_nodelay(true).and_then(|()| stream.set_write_timeout(Some(PAUSE))).map_err(|e| e.to_string())?;
                    let stream = Arc::new(stream);
                    self.cancel.watch(&stream);
                    return Ok(stream);
                }
                Err(error) => why = error.to_string(),
            }
        }
        Err(why)
    }

    fn write(&self, mut stream: &TcpStream, mut data: &[u8]) -> Result<(), String> {
        let mut since = Instant::now();
        while !data.is_empty() {
            if since.elapsed() > READ || self.left(READ).is_none() {
                return Err("out of time".into());
            }
            match stream.write(data) {
                Ok(count) => {
                    data = &data[count..];
                    since = Instant::now();
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(())
    }

    fn open(&self, host: &str, port: u16) -> Result<Arc<TcpStream>, String> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let addresses: Vec<_> = (bare, port).to_socket_addrs().map_err(|e| e.to_string())?.collect();
        if !self.options.allow_private && addresses.iter().any(|a| !is_public(a.ip())) {
            return Err("private address".into());
        }
        let Some(proxy) = &self.options.proxy else {
            return self.dial(&addresses);
        };
        let hops: Vec<_> = proxy.to_socket_addrs().map_err(|e| e.to_string())?.collect();
        let connection = self.dial(&hops)?;
        let mut stream = &*connection;
        let start = Instant::now();
        write!(stream, "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").map_err(|e| e.to_string())?;
        let mut reply = Vec::new();
        let mut byte = [0];
        while !reply.ends_with(b"\r\n\r\n") {
            let wait = CONNECT.checked_sub(start.elapsed()).and_then(|most| self.left(most)).filter(|wait| !wait.is_zero()).ok_or("out of time")?;
            stream.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
            if reply.len() > 8192 || stream.read(&mut byte).map_err(|e| e.to_string())? == 0 {
                return Err("bad answer from the proxy".into());
            }
            reply.push(byte[0]);
        }
        if reply.get(9..12) != Some(b"200") {
            return Err("refused by the proxy".into());
        }
        Ok(connection)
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
    if let Some(stream) = unsafe { host(context) }.streams[id as usize].take() {
        let _ = stream.shutdown(Shutdown::Both);
    }
}

fn full_key(host: &Host, key: &[u8]) -> Vec<u8> {
    [&[host.options.allow_private.into()], host.options.proxy.as_deref().unwrap_or("").as_bytes(), b" ", key].concat()
}

extern "C" fn keep(context: *mut c_void, id: i64, key: *const u8, key_length: usize, state: *const u8, state_length: usize, seconds: u32) {
    let (host, key, state) = unsafe { (host(context), bytes(key, key_length), bytes(state, state_length)) };
    let stream = usize::try_from(id).ok().and_then(|id| host.streams[id].take());
    host.cancel.state.lock().unwrap().1 = None;
    let most = if seconds == 0 { Duration::MAX } else { Duration::from_secs(seconds.into()) / host.options.hurry };
    host.pool.keep(Kept { key: full_key(host, key), stream, state: state.to_vec(), since: Instant::now(), most });
}

extern "C" fn take(context: *mut c_void, key: *const u8, key_length: usize, into: *mut u8, into_length: usize) -> i64 {
    let (host, key) = unsafe { (host(context), bytes(key, key_length)) };
    let into = unsafe { std::slice::from_raw_parts_mut(into, into_length) };
    let kept = match host.pool.take(&full_key(host, key), host.options.idle, into.len()) {
        Ok(kept) => kept,
        Err(missing) => return missing,
    };
    into[..kept.state.len()].copy_from_slice(&kept.state);
    let Some(stream) = kept.stream else { return 0 };
    host.cancel.watch(&stream);
    host.streams.push(Some(stream));
    host.streams.len() as i64 - 1
}

extern "C" fn send(context: *mut c_void, id: i64, start: *const u8, length: usize) -> i64 {
    let (host, data) = unsafe { (host(context), bytes(start, length)) };
    let Some(stream) = host.streams[id as usize].clone() else { return -1 };
    match host.write(&stream, data) {
        Ok(()) => 0,
        Err(why) => host.refuse(&why),
    }
}

extern "C" fn receive(context: *mut c_void, id: i64, start: *mut u8, length: usize) -> i64 {
    let host = unsafe { host(context) };
    let into = unsafe { std::slice::from_raw_parts_mut(start, length) };
    if host.received >= MAX_RECEIVED {
        return host.refuse("too much data");
    }
    let Some(wait) = host.left(READ) else { return host.refuse("out of time") };
    let Some(mut stream) = host.streams[id as usize].as_deref() else { return -1 };
    let is_set = match stream.set_read_timeout(Some(wait)) {
        Err(error) if error.kind() == ErrorKind::InvalidInput => Ok(()),
        other => other,
    };
    match is_set.and_then(|()| stream.read(into)) {
        Ok(0) if host.cancel.is_cancelled() => host.refuse("cancelled"),
        Ok(count) => {
            host.received += count;
            count as i64
        }
        Err(error) => host.refuse(&error.to_string()),
    }
}

extern "C" fn is_ready(context: *mut c_void, id: i64, patience: u64) -> i64 {
    let host = unsafe { host(context) };
    let Some(stream) = host.streams[id as usize].as_deref() else { return 0 };
    let mut found = peek_at_once(stream);
    let is_silent = matches!(&found, Err(error) if error.kind() == ErrorKind::WouldBlock);
    let wait = if patience > 0 && is_silent { host.left(Duration::from_nanos(patience.max(1000))) } else { None };
    if let Some(wait) = wait {
        found = stream.set_read_timeout(Some(wait)).and_then(|()| stream.peek(&mut [0]));
    }
    match found {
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

fn fetch(url: &str, options: &Options, pool: &Pool, cancel: &Cancel) -> (Vec<Hop>, Option<String>) {
    let mut host = Host { pool, options, cancel, start: Instant::now(), streams: Vec::new(), received: 0, hops: Vec::new(), why: String::new() };
    let (keep, take) = if options.is_fresh { (None, None) } else { (Some(keep as _), Some(take as _)) };
    let calls = Calls { context: (&raw mut host).cast(), open, close, keep, take, send, receive, is_ready, arrived, failed };
    let is_done = unsafe {
        blood_tls_fetch(
            &calls,
            options.browser,
            options.wants_proofs.into(),
            options.limit,
            options.method.as_ptr(),
            options.method.len(),
            url.as_ptr(),
            url.len(),
            options.headers.as_ptr(),
            options.headers.len(),
            options.body.as_ptr(),
            options.body.len(),
            options.roots.as_ptr(),
            options.roots.len(),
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

fn fetch_or_cancel(url: &str, options: &Options, pool: &Pool) -> (Vec<Hop>, Option<String>) {
    let cancel = Cancel::default();
    let Some(wait) = options.cancel else { return fetch(url, options, pool, &cancel) };
    std::thread::scope(|scope| {
        let (done, is_done) = channel::<()>();
        let watcher = scope.spawn(|| {
            let is_done = is_done;
            let is_late = is_done.recv_timeout(wait) == Err(RecvTimeoutError::Timeout);
            is_late.then(|| (cancel.cancel(), Instant::now()).1)
        });
        let (hops, why) = fetch(url, options, pool, &cancel);
        let end = Instant::now();
        drop(done);
        let since = watcher.join().unwrap().map(|start| end.saturating_duration_since(start));
        (hops, why.map(|why| since.map_or(why.clone(), |since| format!("{why} after {} us", since.as_micros()))))
    })
}

fn read_roots(path: &str) -> Arc<Vec<u8>> {
    let pem = std::fs::read(path).expect("a file of trusted authorities");
    let mut roots = vec![0; pem.len()];
    let length = unsafe { blood_tls_roots(pem.as_ptr(), pem.len(), roots.as_mut_ptr(), roots.len()) };
    roots.truncate(usize::try_from(length).expect("trusted authorities in PEM"));
    Arc::new(roots)
}

fn main() {
    let known = ["/etc/ssl/certs/ca-certificates.crt", "/opt/homebrew/etc/ca-certificates/cert.pem", "/etc/ssl/cert.pem"];
    let system = known.into_iter().find(|path| std::fs::exists(path).unwrap_or(false)).expect("a file of trusted authorities");
    let roots = read_roots(&std::env::var("SSL_CERT_FILE").unwrap_or(system.into()));
    let mut options = Options { limit: 20, method: "GET".into(), total: Duration::from_secs(40), idle: Duration::MAX, hurry: 1, roots, ..Options::default() };
    let mut threads = THREADS;
    let mut is_counted = false;
    let mut urls = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| panic!("{arg} needs a value"));
        match arg.as_str() {
            "--safari" => options.browser = 1,
            "--chrome" => options.browser = 0,
            "--logs" => options.wants_proofs = true,
            "--count" => is_counted = true,
            "--fresh" => options.is_fresh = true,
            "--hurry" => options.hurry = value().parse().expect("a number"),
            "--idle" => options.idle = Duration::from_millis(value().parse().expect("a number")),
            "--wait" => options.wait = Duration::from_millis(value().parse().expect("a number")),
            "--roots" => options.roots = read_roots(&value()),
            "--threads" => threads = value().parse().expect("a number"),
            "--allow-private" => options.allow_private = true,
            "--no-private" => options.allow_private = false,
            "--limit" => options.limit = value().parse().expect("a number"),
            "--total" => options.total = Duration::from_secs(value().parse().expect("a number")),
            "--cancel" => options.cancel = Some(Duration::from_millis(value().parse().expect("a number"))),
            "--proxy" => options.proxy = Some(value()),
            "-X" => options.method = value(),
            "-d" => options.body = value().into_bytes(),
            "--file" => options.body = std::fs::read(value()).expect("a file to send"),
            "-H" => options.headers += &format!("{}\r\n", value()),
            _ => urls.push((arg, options.clone())),
        }
    }
    let pool = Pool::default();
    let next = AtomicUsize::new(0);
    let answered = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..threads.min(urls.len()) {
            scope.spawn(|| {
                unsafe { blood_thread_enter() };
                while let Some((url, options)) = urls.get(next.fetch_add(1, Ordering::Relaxed)) {
                    std::thread::sleep(options.wait);
                    let (hops, why) = fetch_or_cancel(url, options, &pool);
                    if is_counted && why.is_none() && hops.last().is_some_and(|hop| hop.status == 200) {
                        answered.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let mut out = String::new();
                    for hop in &hops {
                        out += &format!("{url} {} {} {} headers {} bytes {:.1} ms\n", hop.url, hop.status, hop.headers, hop.body.len(), hop.at.as_secs_f64() * 1000.0);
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
    if is_counted {
        println!("{} answered 200", answered.into_inner());
    }
}
