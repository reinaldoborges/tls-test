use rustls::crypto::aws_lc_rs;
use rustls::{ServerConfig, StreamOwned};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

fn serve(config: Arc<ServerConfig>, socket: TcpStream) -> io::Result<()> {
    let connection = rustls::ServerConnection::new(config).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(connection, socket);
    let mut request = [0u8; 4096];
    let _ = tls.read(&mut request)?;
    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
    tls.flush()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let cert_path = args.next().ok_or("usage: rustls-mldsa-peer CERT KEY")?;
    let key_path = args.next().ok_or("usage: rustls-mldsa-peer CERT KEY")?;

    let cert_file = File::open(cert_path)?;
    let certs =
        rustls_pemfile::certs(&mut BufReader::new(cert_file)).collect::<Result<Vec<_>, _>>()?;
    let key_file = File::open(key_path)?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(key_file))?
        .ok_or("no private key found")?;

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let config = Arc::new(config);

    let listener = TcpListener::bind("0.0.0.0:4433")?;
    println!("READY rustls=0.23.49 aws-lc-rs=1.20.0 TLS=1.3 group=X25519");
    io::stdout().flush()?;
    for incoming in listener.incoming() {
        match incoming {
            Ok(socket) => {
                if let Err(error) = serve(config.clone(), socket) {
                    eprintln!("TLS request failed: {error}");
                } else {
                    println!("TLS handshake and HTTP response succeeded");
                    break;
                }
            }
            Err(error) => eprintln!("TCP accept failed: {error}"),
        }
    }
    Ok(())
}
