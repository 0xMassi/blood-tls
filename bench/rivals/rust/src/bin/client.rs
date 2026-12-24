use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "aws")]
use rustls::crypto::aws_lc_rs as provider;
#[cfg(all(feature = "ring", not(feature = "aws")))]
use rustls::crypto::ring as provider;

use rustls::client::Resumption;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

struct Target<'a> {
    url: &'a str,
    host: &'a str,
    port: u16,
    path: &'a str,
}

fn split(url: &str) -> Result<Target<'_>, Box<dyn Error>> {
    let rest = url.strip_prefix("https://").ok_or("address")?;
    let (authority, path) = rest.split_at(rest.find('/').ok_or("address")?);
    let (host, port) = authority.split_once(':').unwrap_or((authority, "443"));
    Ok(Target { url, host, port: port.parse()?, path })
}

fn is_asked() -> std::io::Result<bool> {
    Ok(std::io::stdin().lock().read_line(&mut String::new())? > 0)
}

fn fetch(target: &Target, config: &Arc<ClientConfig>, known: Option<&[SocketAddr]>) -> Result<(String, Vec<u8>, usize), Box<dyn Error>> {
    let start = Instant::now();
    let addresses = match known {
        Some(known) => known.to_vec(),
        None => (target.host, target.port).to_socket_addrs()?.collect(),
    };
    let resolved = Instant::now();
    let socket = TcpStream::connect(&addresses[..])?;
    socket.set_nodelay(true)?;
    let opened = Instant::now();
    let mut stream = StreamOwned::new(ClientConnection::new(config.clone(), ServerName::try_from(target.host.to_string())?)?, socket);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    let secured = Instant::now();
    if known.is_some() {
        println!("ready");
        if !is_asked()? {
            return Err("nobody asks".into());
        }
    }
    let request = format!("GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n", target.path, target.host, target.port);
    stream.write_all(request.as_bytes())?;
    let mut received = vec![0; 16384];
    let count = stream.read(&mut received)?;
    let first = Instant::now();
    received.truncate(count);
    stream.read_to_end(&mut received)?;
    let cut = received.windows(4).position(|w| w == b"\r\n\r\n").ok_or("response")? + 4;
    let head = std::str::from_utf8(&received[..cut])?;
    let status: u16 = head.get(9..12).ok_or("response")?.parse()?;
    let length: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).ok_or("response")?.parse()?;
    if received.len() - cut != length {
        return Err("response cut short".into());
    }
    let done = Instant::now();
    if known.is_some() {
        return Ok((format!("{} {}", (secured - opened).as_nanos(), (done - first).as_nanos()), received, cut));
    }
    let ms = |from: Instant, to: Instant| (to - from).as_secs_f64() * 1000.0;
    let line = format!(
        "{},{:.3},{:.3},{:.3},0,{:.3},{:.3},{status}",
        target.url,
        ms(start, resolved),
        ms(resolved, opened),
        ms(opened, secured),
        ms(secured, first),
        ms(start, done)
    );
    Ok((line, received, cut))
}

fn stay(target: &Target, config: &Arc<ClientConfig>, times: usize) -> Result<(), Box<dyn Error>> {
    let addresses: Vec<_> = (target.host, target.port).to_socket_addrs()?.collect();
    let socket = TcpStream::connect(&addresses[..])?;
    socket.set_nodelay(true)?;
    let mut stream = StreamOwned::new(ClientConnection::new(config.clone(), ServerName::try_from(target.host.to_string())?)?, socket);
    let fields = std::env::var("FIELDS").unwrap_or_default();
    for _ in 0..times {
        let request = format!("GET {} HTTP/1.1\r\nHost: {}:{}\r\n{fields}\r\n", target.path, target.host, target.port);
        stream.write_all(request.as_bytes())?;
        let (mut received, mut length) = (vec![0; 16384], 0);
        loop {
            let count = stream.read(&mut received[length..])?;
            if count == 0 {
                return Err("closed early".into());
            }
            length += count;
            let Some(cut) = received[..length].windows(4).position(|w| w == b"\r\n\r\n") else { continue };
            let head = std::str::from_utf8(&received[..cut])?;
            let size: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).ok_or("response")?.parse()?;
            if !head.starts_with("HTTP/1.1 200") {
                return Err("status".into());
            }
            if length == cut + 4 + size {
                break;
            }
        }
    }
    stream.conn.send_close_notify();
    stream.flush()?;
    Ok(())
}

fn serve(target: &Target, config: &Arc<ClientConfig>, is_stepped: bool) -> Result<(), Box<dyn Error>> {
    let addresses: Vec<_> = (target.host, target.port).to_socket_addrs()?.collect();
    while is_asked()? {
        if is_stepped {
            println!("{}", fetch(target, config, Some(&addresses))?.0);
            continue;
        }
        let mut socket = TcpStream::connect(&addresses[..])?;
        socket.set_nodelay(true)?;
        let start = Instant::now();
        let mut session = ClientConnection::new(config.clone(), ServerName::try_from(target.host.to_string())?)?;
        while session.is_handshaking() {
            session.complete_io(&mut socket)?;
        }
        let taken = start.elapsed();
        drop(session);
        drop(socket);
        println!("{}", taken.as_nanos());
    }
    Ok(())
}

#[allow(deprecated)]
fn run() -> Result<(), Box<dyn Error>> {
    let mut groups = provider::ALL_KX_GROUPS.to_vec();
    groups.retain(|group| matches!(group.name(), rustls::NamedGroup::X25519 | rustls::NamedGroup::X25519MLKEM768));
    groups.sort_by_key(|group| group.name() == rustls::NamedGroup::X25519);
    let (mut resumption, mut times, mut threads) = (Resumption::disabled(), 1usize, 0usize);
    let (mut serves, mut is_stepped, mut stays) = (false, false, false);
    let mut rest = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--x25519" => groups.retain(|group| group.name() == rustls::NamedGroup::X25519),
            "--resume" => resumption = Resumption::default(),
            "--serve" => serves = true,
            "--steps" => (serves, is_stepped) = (true, true),
            "--keep" => stays = true,
            "--times" => times = args.next().ok_or("a number")?.parse()?,
            "--threads" => threads = args.next().ok_or("a number")?.parse()?,
            _ => rest.push(arg),
        }
    }
    if rest.is_empty() {
        eprintln!("usage: client [--x25519] [--resume] [--serve | --steps] [--keep] [--times N] [--threads N] URL [FILE]");
        std::process::exit(2);
    }
    let target = split(&rest[0])?;
    let trust = std::env::var("SSL_CERT_FILE").unwrap_or("/etc/ssl/cert.pem".into());
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_reader_iter(BufReader::new(std::fs::File::open(trust)?)) {
        roots.add(certificate?)?;
    }
    let provider = rustls::crypto::CryptoProvider { kx_groups: groups, ..provider::default_provider() };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = resumption;
    let config = Arc::new(config);
    if serves {
        return serve(&target, &config, is_stepped);
    }
    if threads > 0 {
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    let done = if stays { stay(&target, &config, times) } else { (0..times).try_for_each(|_| fetch(&target, &config, None).map(|_| ())) };
                    if let Err(why) = done {
                        eprintln!("{}: {why}", target.url);
                        std::process::exit(1);
                    }
                });
            }
        });
        return Ok(());
    }
    for _ in 0..times {
        let (line, received, cut) = fetch(&target, &config, None)?;
        println!("{line}");
        if let Some(file) = rest.get(1) {
            std::fs::write(file, &received[cut..])?;
        }
    }
    Ok(())
}

fn main() {
    if let Err(why) = run() {
        println!(",,,,,,,000");
        eprintln!("{why}");
        std::process::exit(1);
    }
}
