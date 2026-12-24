use std::{env, error::Error, fs, io::Write};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    let root = reqwest::Certificate::from_pem(&fs::read(env::var("SSL_CERT_FILE")?)?)?;
    let client = reqwest::blocking::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(root)
        .timeout(None)
        .build()?;
    let body = client.get(&args[1]).send()?.error_for_status()?.bytes()?;
    fs::OpenOptions::new().write(true).create(true).truncate(true).open(&args[2])?.write_all(&body)?;
    Ok(())
}
