use crate::config::{Config, Custody};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};
use zeroize::Zeroizing;

/// RFC 9421 + RFC 9530 proof headers for one `POST /a2a` transmission
/// (the wallet's primary profile, `ADR-0015`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct HttpMessageHeaders {
    #[serde(rename = "content-digest")]
    pub content_digest: String,
    #[serde(rename = "a2a-target-did")]
    pub a2a_target_did: String,
    #[serde(rename = "signature-input")]
    pub signature_input: String,
    #[serde(rename = "signature")]
    pub signature: String,
}

impl HttpMessageHeaders {
    pub fn apply(self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request
            .header("Content-Digest", self.content_digest)
            .header("A2A-Target-DID", self.a2a_target_did)
            .header("Signature-Input", self.signature_input)
            .header("Signature", self.signature)
    }
}

/// One content-bound proof for an exact request body, in the wallet's
/// primary RFC 9421 profile or the compact bearer profile.
pub enum Proof {
    HttpMessage(HttpMessageHeaders),
    Bearer(String),
}

pub fn nonce() -> String {
    B64.encode(rand::random::<[u8; 24]>())
}
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
pub async fn cli(cfg: &Config, dir: &Path, args: &[&str], body: &[u8]) -> Result<Vec<u8>> {
    let mut proc = Command::new(&cfg.signet)
        .arg("--dir")
        .arg(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("Could not launch Signet verifier/signer")?;
    let mut stdin = proc.stdin.take().context("Missing subprocess input")?;
    let stdout = proc.stdout.take().context("Missing subprocess output")?;
    timeout(Duration::from_secs(20), async {
        let write = async {
            stdin.write_all(body).await?;
            drop(stdin);
            Ok::<_, anyhow::Error>(())
        };
        let read = async {
            let limit = 2 * 1024 * 1024;
            let mut bytes = Vec::new();
            stdout.take(limit + 1).read_to_end(&mut bytes).await?;
            ensure!(bytes.len() <= limit as usize, "Oversize verifier output");
            Ok::<_, anyhow::Error>(bytes)
        };
        let (_, bytes) = tokio::try_join!(write, read)?;
        ensure!(
            proc.wait().await?.success(),
            "Signet verification or signing failed"
        );
        Ok(bytes)
    })
    .await?
}
fn sign_jwk(cfg: &Config, path: &Path, raw: &[u8]) -> Result<String> {
    use p256::ecdsa::signature::Signer;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            path.metadata()?.permissions().mode() & 0o077 == 0,
            "Restrict the key file to its owner"
        );
    }
    let bytes = Zeroizing::new(std::fs::read(path)?);
    #[derive(serde::Deserialize)]
    struct Jwk<'a> {
        d: &'a str,
        kty: &'a str,
        crv: &'a str,
        kid: Option<&'a str>,
    }
    let jwk: Jwk<'_> = serde_json::from_slice(&bytes)?;
    let secret = Zeroizing::new(B64.decode(jwk.d)?);
    let alg = match (jwk.kty, jwk.crv) {
        ("OKP", "Ed25519") => "EdDSA",
        ("EC", "P-256") => "ES256",
        _ => bail!("Unsupported JWK"),
    };
    let fallback = format!("{}#authentication", cfg.agent);
    let kid = jwk.kid.unwrap_or(&fallback);
    ensure!(
        kid.split_once('#')
            .is_some_and(|(did, id)| did == cfg.agent && !id.is_empty()),
        "Key ID must belong to agent"
    );
    let ts = now();
    let header = json!({"alg":alg,"typ":"request-proof+jwt","kid":kid});
    let claims = json!({"iss":cfg.agent,"aud":cfg.wallet,"purpose":"request-integrity","content_sha256":digest(raw),"iat":ts,"exp":ts+120,"jti":nonce()});
    let input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&header)?),
        B64.encode(serde_json::to_vec(&claims)?)
    );
    let signature = if alg == "EdDSA" {
        use ed25519_dalek::Signer as _;
        ed25519_dalek::SigningKey::from_bytes(secret.as_slice().try_into()?)
            .sign(input.as_bytes())
            .to_bytes()
            .to_vec()
    } else {
        let key = p256::ecdsa::SigningKey::from_slice(&secret)?;
        let sig: p256::ecdsa::Signature = key.sign(input.as_bytes());
        sig.to_bytes().to_vec()
    };
    Ok(format!("{input}.{}", B64.encode(signature)))
}
pub async fn proof(cfg: &Config, raw: &[u8]) -> Result<Proof> {
    match &cfg.custody {
        Custody::Cli(dir, pass) => {
            // `--rfc9421` is the wallet's primary proof profile (ADR-0015).
            let raw_proof = cli(
                cfg,
                dir,
                &[
                    "sign-request",
                    "--wallet",
                    &cfg.wallet,
                    "--passphrase-file",
                    pass.to_str().context("Invalid key path")?,
                    "--rfc9421",
                ],
                raw,
            )
            .await?;
            let parsed: HttpMessageHeaders = serde_json::from_slice(&raw_proof)
                .context("Invalid RFC 9421 proof from signer")?;
            Ok(Proof::HttpMessage(parsed))
        }
        Custody::Key(path) => Ok(Proof::Bearer(sign_jwk(cfg, path, raw)?)),
        Custody::Socket(path) => {
            #[cfg(unix)]
            {
                use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
                let req = json!({"purpose":"request-integrity","aud":cfg.wallet,"content_sha256":digest(raw),"body_base64url":B64.encode(raw)});
                let proof = timeout(Duration::from_secs(10), async {
                    let mut socket = tokio::net::UnixStream::connect(path).await?;
                    let mut data = serde_json::to_vec(&req)?;
                    data.push(b'\n');
                    socket.write_all(&data).await?;
                    let mut line = String::new();
                    BufReader::new(socket.take(16384))
                        .read_line(&mut line)
                        .await?;
                    let response: Value = serde_json::from_str(&line)?;
                    Ok::<_, anyhow::Error>(
                        response["proof"]
                            .as_str()
                            .context("Missing local proof")?
                            .to_owned(),
                    )
                })
                .await??;
                Ok(Proof::Bearer(proof))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                bail!("Unix signer sockets require Unix")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Custody};
    #[test]
    fn jwk_proof_binds_exact_bytes_and_nonce() {
        use ed25519_dalek::Verifier;
        let key = ed25519_dalek::SigningKey::from_bytes(&[13; 32]);
        let temp = tempfile::NamedTempFile::new().unwrap();
        let cfg = Config {
            wallet: "did:webvh:wallet:example.org".into(),
            agent: "did:webvh:agent:client.example".into(),
            endpoint: "https://example.org/a2a".parse().unwrap(),
            signet: "signet".into(),
            custody: Custody::Key(temp.path().into()),
            cache_dir: None,
            namespace: "wallet".into(),
            max_ops: 32,
            local: false,
        };
        serde_json::to_writer(
            temp.as_file(),
            &json!({"kty":"OKP","crv":"Ed25519","d":B64.encode(key.as_bytes())}),
        )
        .unwrap();
        let body = b"{\"id\": 1}";
        let jwt = sign_jwk(&cfg, temp.path(), body).unwrap();
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&B64.decode(sig).unwrap()).unwrap();
        key.verifying_key()
            .verify(input.as_bytes(), &signature)
            .unwrap();
        let claims: Value =
            serde_json::from_slice(&B64.decode(input.split_once('.').unwrap().1).unwrap()).unwrap();
        assert_eq!(claims["content_sha256"], digest(body));
        assert_ne!(claims["content_sha256"], digest(b"{\"id\":1}"));
        assert_ne!(jwt, sign_jwk(&cfg, temp.path(), body).unwrap());
    }
}
