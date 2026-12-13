use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use reqwest::Url;
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub authorization: String,
    pub body: String,
}

pub struct Mock {
    pub url: String,
    pub fingerprint: String,
    pub pem: String,
    pub requests: Arc<Mutex<Vec<Request>>>,
    accept: JoinHandle<()>,
}

impl Mock {
    pub async fn start(
        san: &str,
        handle: impl Fn(&Request) -> (u16, Value) + Send + Sync + 'static,
    ) -> Result<Self> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![san.into()])?;
        let fingerprint = hex::encode(Sha256::digest(cert.der().as_ref()));
        let pem = cert.pem();
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("https://{}", listener.local_addr()?);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        let handle = Arc::new(handle);
        let accept = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let handle = handle.clone();
                let log = log.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(socket).await {
                        serve(stream, |request| {
                            log.lock().unwrap().push(request.clone());
                            handle(request)
                        })
                        .await
                        .unwrap();
                    }
                });
            }
        });
        Ok(Self {
            url,
            fingerprint,
            pem,
            requests,
            accept,
        })
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    handle: impl FnOnce(&Request) -> (u16, Value),
) -> Result<()> {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    if line.is_empty() {
        return Ok(());
    }
    let mut start = line.split_whitespace();
    let method = start.next().context("no HTTP method")?.to_owned();
    let url = Url::parse(&format!(
        "https://mock{}",
        start.next().context("no HTTP path")?
    ))?;
    let mut authorization = String::new();
    let mut length = 0;
    loop {
        line.clear();
        ensure!(stream.read_line(&mut line).await? > 0, "incomplete headers");
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            match name.to_ascii_lowercase().as_str() {
                "authorization" => authorization = value.trim().into(),
                "content-length" => length = value.trim().parse()?,
                _ => {}
            }
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    let request = Request {
        method,
        path: url.path().to_owned(),
        query: url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect(),
        authorization,
        body: String::from_utf8(body)?,
    };
    let (status, body) = handle(&request);
    let body = body.to_string();
    let response = format!(
        "HTTP/1.1 {status} Mock\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

pub fn data(data: Value) -> (u16, Value) {
    (200, json!({"data":data}))
}

pub fn not_found() -> (u16, Value) {
    (404, json!({"error":"unmatched mock endpoint"}))
}
