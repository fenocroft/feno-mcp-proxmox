use std::{fs, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use reqwest::{Client, Method, StatusCode, Url, header::HeaderValue};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;

use crate::valid_name;

const MAX_RESPONSE: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Source {
    Pve,
    Pbs,
}

impl Source {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pve => "pve",
            Self::Pbs => "pbs",
        }
    }
}

pub struct Endpoint<'a> {
    pub url: &'a str,
    pub token: &'a str,
    pub ca_cert_path: Option<&'a Path>,
    pub fingerprint: Option<&'a str>,
}

pub struct PbsEndpoint<'a> {
    pub endpoint: Endpoint<'a>,
    pub node: Option<&'a str>,
}

pub(crate) struct Pbs {
    pub(crate) api: Api,
    node: OnceCell<String>,
}

impl Pbs {
    pub(crate) fn new(endpoint: PbsEndpoint<'_>) -> Result<Self> {
        if let Some(node) = endpoint.node {
            valid_name(node).context("invalid PBS_NODE")?;
        }
        Ok(Self {
            api: Api::new(endpoint.endpoint, Source::Pbs)?,
            node: OnceCell::new_with(endpoint.node.map(str::to_owned)),
        })
    }

    pub(crate) async fn node(&self) -> Result<&str> {
        let node = self
            .node
            .get_or_try_init(|| async {
                let nodes: Vec<Value> = self
                    .api
                    .get(&["nodes"], &[])
                    .await
                    .context("could not discover PBS node; set PBS_NODE")?;
                let [row] = nodes.as_slice() else {
                    anyhow::bail!("PBS did not report exactly one node; set PBS_NODE");
                };
                let node = row["node"]
                    .as_str()
                    .context("PBS did not report a node name; set PBS_NODE")?;
                valid_name(node).context("PBS reported an invalid node name; set PBS_NODE")?;
                Ok::<_, anyhow::Error>(node.to_owned())
            })
            .await?;
        Ok(node)
    }

    pub(crate) fn configured_node(&self) -> Option<&str> {
        self.node.get().map(String::as_str)
    }
}

pub(crate) struct Api {
    pub(crate) source: Source,
    pub(crate) base: Url,
    client: Client,
    auth: HeaderValue,
    token: String,
    secret: String,
}

#[derive(Debug)]
pub(crate) struct HttpError(pub(crate) StatusCode, Source);

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} returned HTTP {}", self.1.name(), self.0.as_u16())
    }
}

impl std::error::Error for HttpError {}

#[derive(Deserialize)]
pub(crate) struct Envelope<T> {
    pub(crate) data: T,
    pub(crate) total: Option<Value>,
}

impl Api {
    pub(crate) fn new(endpoint: Endpoint<'_>, source: Source) -> Result<Self> {
        let prefix = source.name();
        let base = Url::parse(endpoint.url).with_context(|| format!("invalid {prefix} URL"))?;
        ensure!(
            base.scheme() == "https"
                && base.host().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.path() == "/"
                && base.query().is_none()
                && base.fragment().is_none(),
            "{prefix} URL must be an HTTPS origin"
        );
        let (scheme, separator) = match source {
            Source::Pve => ("PVEAPIToken", '='),
            Source::Pbs => ("PBSAPIToken", ':'),
        };
        let (id, secret) = endpoint
            .token
            .split_once(separator)
            .with_context(|| format!("invalid {prefix} API token format"))?;
        ensure!(
            id.split_once('!').is_some_and(|(owner, token_id)| {
                owner
                    .split_once('@')
                    .is_some_and(|(user, realm)| !user.is_empty() && !realm.is_empty())
                    && !token_id.is_empty()
            }) && !secret.is_empty()
                && endpoint.token.len() <= 1024
                && endpoint.token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid {prefix} API token format"
        );
        let mut auth = HeaderValue::from_str(&format!("{scheme}={}", endpoint.token))
            .map_err(|_| anyhow::anyhow!("invalid {prefix} API token header"))?;
        auth.set_sensitive(true);
        let tls = tls_config(endpoint.ca_cert_path, endpoint.fingerprint)
            .with_context(|| format!("invalid {prefix} TLS configuration"))?;
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            source,
            base,
            client,
            auth,
            token: endpoint.token.into(),
            secret: secret.into(),
        })
    }

    pub(crate) async fn get<T: DeserializeOwned>(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T> {
        Ok(self.request(Method::GET, path, query).await?.data)
    }

    pub(crate) async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &[&str],
        fields: &[(&str, &str)],
    ) -> Result<Envelope<T>> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("HTTPS origin can hold path segments")
            .clear()
            .extend(["api2", "json"])
            .extend(path.iter().copied());
        let mut request = self
            .client
            .request(method.clone(), url)
            .header(reqwest::header::AUTHORIZATION, self.auth.clone());
        request = if method == Method::POST {
            request.form(fields)
        } else {
            request.query(fields)
        };
        let source = self.source.name();
        let mut response = request
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("{source} request failed (connection, TLS or timeout)"))?;
        if !response.status().is_success() {
            return Err(HttpError(response.status(), self.source).into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("{source} response interrupted"))?
        {
            ensure!(
                bytes.len() + chunk.len() <= MAX_RESPONSE,
                "{source} response exceeds size limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid {source} API response"))
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        text.replace(&self.token, "[REDACTED]")
            .replace(&self.secret, "[REDACTED]")
    }
}

fn tls_config(ca: Option<&Path>, fingerprint: Option<&str>) -> Result<ClientConfig> {
    // Ring provides conventional TLS 1.2/1.3 suites on both native musl targets.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let mut roots = RootCertStore::empty();
    if let Some(ca) = ca {
        let pem = fs::read(ca).context("could not read CA PEM")?;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            roots.add(cert.context("invalid CA PEM")?)?;
        }
        ensure!(!roots.is_empty(), "CA PEM contains no certificates");
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let Some(fingerprint) = fingerprint else {
        return Ok(builder.with_root_certificates(roots).with_no_client_auth());
    };
    let fingerprint = fingerprint.trim();
    let mut pin = [0; 32];
    hex::decode_to_slice(fingerprint.replace(':', ""), &mut pin)
        .map_err(|_| anyhow::anyhow!("fingerprint must contain 32 hexadecimal bytes"))?;
    let chain = ca
        .map(|_| {
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()
        })
        .transpose()?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedLeaf {
            pin,
            chain,
            algorithms: provider.signature_verification_algorithms,
        }))
        .with_no_client_auth())
}

#[derive(Debug)]
struct PinnedLeaf {
    pin: [u8; 32],
    chain: Option<Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedLeaf {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        use rustls::CertificateError;
        if Sha256::digest(end_entity.as_ref())[..] != self.pin {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        if let Some(chain) = &self.chain {
            return chain.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
        }
        verify_server_name(&ParsedCertificate::try_from(end_entity)?, server_name)?;
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| CertificateError::BadEncoding)?;
        let now = i64::try_from(now.as_secs()).map_err(|_| CertificateError::Expired)?;
        let validity = cert.validity();
        if now < validity.not_before.timestamp() {
            return Err(CertificateError::NotValidYet.into());
        }
        if now > validity.not_after.timestamp() {
            return Err(CertificateError::Expired.into());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
