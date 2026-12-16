//! Owner-approved HTTPS transport for one origin-bound provider account.
use crate::{http_auth, identity};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use url::{Host, Url};

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Private,
    Loopback,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    access: Access,
    allowed_addresses: Vec<String>,
    #[serde(default)]
    ca_pem: Option<String>,
    // Vault-only. Account insertion rejects caller-supplied state.
    #[serde(default)]
    state: Option<State>,
    #[serde(skip)]
    revoked: Arc<AtomicBool>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    generation: String,
    approved: bool,
}

#[derive(Clone)]
pub struct Connection {
    pub(crate) provider: String,
    pub(crate) origin: String,
    pub(crate) network: Network,
}

#[derive(Serialize, Clone, Debug)]
pub struct Review {
    pub handle: String,
    pub provider: String,
    pub origin: String,
    pub access: Access,
    pub addresses: BTreeSet<IpAddr>,
    pub ca_sha256: Option<String>,
    pub approved: bool,
    pub review_id: String,
}

impl Network {
    pub(crate) fn initialize(&mut self) -> Result<()> {
        ensure!(self.state.is_none(), "network state is wallet-managed");
        self.reset(false);
        Ok(())
    }

    pub(crate) fn reset(&mut self, approved: bool) {
        self.state = Some(State {
            generation: identity::nonce(),
            approved,
        });
        self.revoked = Arc::default();
    }

    pub(crate) fn invalidate(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub(crate) fn active(&self) -> bool {
        self.state.as_ref().is_some_and(|s| s.approved) && !self.revoked.load(Ordering::Acquire)
    }

    pub(crate) fn same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.revoked, &other.revoked)
    }

    fn pins(&self) -> Result<BTreeSet<IpAddr>> {
        let mut pins = BTreeSet::new();
        for raw in &self.allowed_addresses {
            let (address, prefix) = raw
                .split_once('/')
                .map_or((raw.as_str(), None), |(a, p)| (a, Some(p)));
            let ip: IpAddr = address.parse()?;
            ensure!(
                prefix.is_none_or(|p| p == if ip.is_ipv4() { "32" } else { "128" }),
                "expected one host"
            );
            let valid = match (self.access, ip) {
                (Access::Loopback, ip) => ip.is_loopback(),
                (Access::Private, IpAddr::V4(ip)) => ip.is_private(),
                (Access::Private, IpAddr::V6(ip)) => {
                    // Cloud metadata services also have unique-local addresses.
                    const EC2: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);
                    const GCE: Ipv6Addr = Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254);
                    ip.is_unique_local() && !matches!(ip, EC2 | GCE)
                }
            };
            ensure!(
                valid && pins.insert(ip),
                "invalid or duplicate network address"
            );
        }
        ensure!(!pins.is_empty(), "missing network addresses");
        Ok(pins)
    }

    fn certificates(&self) -> Result<Option<Vec<reqwest::Certificate>>> {
        self.ca_pem
            .as_ref()
            .map(|pem| {
                let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())?;
                ensure!(!certs.is_empty(), "empty CA bundle");
                Ok(certs)
            })
            .transpose()
    }

    pub(crate) fn validate(&self, origin: &str) -> Result<()> {
        let url = http_auth::origin(origin)?;
        let pins = self.pins()?;
        if !matches!(url.host(), Some(Host::Domain(_))) {
            Self::check_answers(&pins, &BTreeSet::from([literal(&url)?]))?;
        }
        self.certificates()?;
        Ok(())
    }

    fn check_answers(pins: &BTreeSet<IpAddr>, resolved: &BTreeSet<IpAddr>) -> Result<()> {
        ensure!(
            !resolved.is_empty() && resolved == pins,
            "provider address set changed"
        );
        Ok(())
    }
}

fn literal(url: &Url) -> Result<IpAddr> {
    match url.host() {
        Some(Host::Ipv4(ip)) => Ok(ip.into()),
        Some(Host::Ipv6(ip)) => Ok(ip.into()),
        _ => anyhow::bail!("expected IP literal"),
    }
}

// reqwest falls back to its default resolver for names absent from the
// override map. Never perform a second lookup after checking the pin set.
struct NoFallback;

impl reqwest::dns::Resolve for NoFallback {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async { Err("no pinned address for destination".into()) })
    }
}

impl Connection {
    pub(crate) fn review(&self, handle: &str) -> Result<Review> {
        let n = &self.network;
        let state = n.state.as_ref().context("uninitialized network")?;
        let addresses = n.pins()?;
        let ca_sha256 = n
            .ca_pem
            .as_ref()
            .map(|pem| identity::sha256_hex(pem.as_bytes()));
        let review_id = identity::sha256_hex(&serde_json::to_vec(&(
            handle,
            &self.provider,
            &self.origin,
            n.access,
            &addresses,
            &ca_sha256,
            &state.generation,
        ))?);
        Ok(Review {
            handle: handle.into(),
            provider: self.provider.clone(),
            origin: self.origin.clone(),
            access: n.access,
            addresses,
            ca_sha256,
            approved: n.active(),
            review_id,
        })
    }

    async fn transport(&self) -> Result<reqwest::Client> {
        let url = http_auth::origin(&self.origin)?;
        let port = url.port_or_known_default().context("no HTTPS port")?;
        let pins = self.network.pins()?;
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .dns_resolver(Arc::new(NoFallback))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10));
        if let Some(certs) = self.network.certificates()? {
            builder = builder.tls_certs_only(certs);
        }
        if let Some(Host::Domain(host)) = url.host() {
            let answers = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host, port)),
            )
            .await??
            .map(|addr| addr.ip())
            .collect();
            Network::check_answers(&pins, &answers)?;
            let sockets: Vec<_> = pins.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
            builder = builder.resolve_to_addrs(host, &sockets);
        } else {
            Network::check_answers(&pins, &BTreeSet::from([literal(&url)?]))?;
        }
        Ok(builder.build()?)
    }

    pub(crate) async fn probe(&self) -> Result<()> {
        // No credential, path, cookies or provider response body in a review.
        self.transport().await?.head(&self.origin).send().await?;
        Ok(())
    }

    pub(crate) async fn bind(self) -> Result<BoundTransport> {
        ensure!(self.network.active(), "network approval required");
        let client = self.transport().await?;
        Ok(BoundTransport {
            connection: self,
            client,
            #[cfg(feature = "import")]
            fixture: None,
        })
    }

    #[cfg(feature = "import")]
    pub(crate) fn bind_fixture(
        self,
        client: reqwest::Client,
        origin: crate::providers::LoopbackOrigin,
    ) -> Result<BoundTransport> {
        ensure!(self.network.active(), "network approval required");
        self.network.validate(&self.origin)?;
        Ok(BoundTransport {
            connection: self,
            client,
            fixture: Some(origin),
        })
    }
}

pub(crate) struct BoundTransport {
    connection: Connection,
    client: reqwest::Client,
    #[cfg(feature = "import")]
    fixture: Option<crate::providers::LoopbackOrigin>,
}

impl BoundTransport {
    pub(crate) fn validate(&self, request: &reqwest::Request, network: &Network) -> Result<()> {
        let url = request.url();
        ensure!(
            self.connection.network.same_session(network)
                && network.active()
                && url.scheme() == "https"
                && url.origin().ascii_serialization() == self.connection.origin
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && !request.headers().contains_key(reqwest::header::HOST),
            "connection scope mismatch"
        );
        Ok(())
    }

    pub(crate) async fn send(&self, request: reqwest::Request) -> Result<reqwest::Response> {
        self.validate(&request, &self.connection.network)?;
        #[cfg(feature = "import")]
        let request = match &self.fixture {
            Some(origin) => origin.route(request),
            None => request,
        };
        self.client
            .execute(request)
            .await
            .map_err(|_| anyhow::anyhow!("upstream transport failure"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        providers::EgressClient,
        vault::{Credential, Vault},
    };
    use serde_json::json;

    fn private(address: &str) -> Network {
        serde_json::from_value(json!({"access":"private","allowed_addresses":[address]})).unwrap()
    }

    #[test]
    fn only_exact_hosts_in_the_selected_network_are_eligible() -> Result<()> {
        for addr in ["10.0.0.7/32", "172.16.0.2", "192.168.1.1", "fd12::7/128"] {
            private(addr).validate("https://provider.example")?;
        }
        for addr in [
            "10.0.0.0/8",
            "10.0.0.9/24",
            "127.0.0.1",
            "0.0.0.0",
            "8.8.8.8",
            "169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fe80::1",
            "::1",
            "::ffff:10.0.0.1",
            "::",
        ] {
            assert!(private(addr).pins().is_err(), "{addr}");
        }
        let n = private("10.0.0.7");
        n.validate("https://10.0.0.7:3000")?;
        for invalid in [
            "http://10.0.0.7",
            "https://10.0.0.9",
            "https://10.0.0.7/path",
            "https://user@10.0.0.7",
            "https://10.0.0.7#x",
        ] {
            assert!(n.validate(invalid).is_err());
        }
        let pins = n.pins()?;
        for extra in ["10.0.0.8", "8.8.8.8", "::1", "169.254.169.254"] {
            let mut answers = pins.clone();
            answers.insert(extra.parse()?);
            assert!(Network::check_answers(&pins, &answers).is_err());
            assert!(Network::check_answers(&answers, &pins).is_err());
        }
        assert!(Network::check_answers(&pins, &BTreeSet::new()).is_err());
        Ok(())
    }

    #[test]
    fn a_credential_cannot_approve_itself_or_exempt_infrastructure() -> Result<()> {
        let mut raw = json!({"type":"http_auth","origin":"https://10.0.0.1","provider":"example","auth":{"scheme":"bearer","token":"test"}});
        let mut vault = Vault::default();
        assert!(
            vault
                .insert("example".into(), serde_json::from_value(raw.clone())?)
                .is_err()
        );
        raw["network"] = json!({"access":"private","allowed_addresses":["10.0.0.1"], "state":{"generation":"x","approved":true}});
        assert!(
            vault
                .insert("example".into(), serde_json::from_value(raw.clone())?)
                .is_err()
        );
        raw["network"]["state"] = json!(null);
        raw["provider"] = json!("authzen");
        assert!(
            vault
                .insert("example".into(), serde_json::from_value(raw.clone())?)
                .is_err()
        );
        raw["provider"] = json!("example");
        vault.insert("example".into(), serde_json::from_value(raw)?)?;
        let c: &Credential = &vault.credentials["example"];
        assert!(!c.connection().unwrap().network.active());
        Ok(())
    }

    #[cfg(feature = "import")]
    #[tokio::test]
    async fn private_fixture_requires_approved_matching_connection_and_refuses_redirects()
    -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let fixture = EgressClient::private_pack_fixture(addr.port())?;
        let mut c = Connection {
            provider: "sample".into(),
            origin: "https://tickets.svc.cluster.local".into(),
            network: private("10.0.0.1"),
        };
        assert!(fixture.for_account(None).await.is_err());
        assert!(fixture.for_account(Some(c.clone())).await.is_err());
        c.network.reset(true);
        let ordinary = EgressClient::loopback_for_test(&format!("http://{addr}"))?;
        assert!(ordinary.for_account(Some(c.clone())).await.is_err());
        let mut invalid = c.clone();
        invalid.network = private("169.254.169.254");
        invalid.network.reset(true);
        assert!(fixture.for_account(Some(invalid)).await.is_err());
        let bound = fixture.for_account(Some(c.clone())).await?;
        let request = |url: &str| fixture.client().get(url).build().unwrap();
        let wrong = request("https://other.svc.cluster.local/read");
        assert!(bound.validate_http_auth(&wrong, Some(&c.network)).is_err());
        assert!(
            bound
                .send(wrong)
                .await
                .unwrap_err()
                .to_string()
                .contains("scope mismatch")
        );
        let app = axum::Router::new().route(
            "/read",
            axum::routing::get(|| async { axum::response::Redirect::temporary("/unexpected") }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let url = format!("{}/read", c.origin);
        let response = bound.send(request(&url)).await?;
        server.abort();
        assert_eq!(response.status(), 307);
        c.network.invalidate();
        assert!(
            bound
                .send(request(&url))
                .await
                .unwrap_err()
                .to_string()
                .contains("scope mismatch")
        );
        Ok(())
    }

    #[tokio::test]
    async fn bound_transport_rechecks_origin_credential_and_revocation() -> Result<()> {
        let mut c = Connection {
            provider: "git".into(),
            origin: "https://10.0.0.1:3000".into(),
            network: private("10.0.0.1"),
        };
        let public = EgressClient::hardened()?;
        assert!(c.clone().bind().await.is_err());
        c.network.reset(true);
        let e = public.for_account(Some(c.clone())).await?;
        let request = |url: &str| public.client().get(url).build().unwrap();
        let good = request("https://10.0.0.1:3000/read");
        e.validate_http_auth(&good, Some(&c.network))?;
        assert!(public.validate_http_auth(&good, Some(&c.network)).is_err());
        assert!(e.validate_http_auth(&good, None).is_err());
        let mut other = c.clone();
        other.network.reset(true);
        assert!(e.validate_http_auth(&good, Some(&other.network)).is_err());
        for url in [
            "https://10.0.0.1",
            "https://10.0.0.2:3000",
            "https://public.example",
            "http://10.0.0.1:3000",
        ] {
            assert!(
                e.validate_http_auth(&request(url), Some(&c.network))
                    .is_err()
            );
        }
        let mut spoof = request(&c.origin);
        spoof
            .headers_mut()
            .insert(reqwest::header::HOST, "other.example".parse()?);
        assert!(e.validate_http_auth(&spoof, Some(&c.network)).is_err());
        c.network.invalidate();
        assert!(
            e.send(good)
                .await
                .unwrap_err()
                .to_string()
                .contains("scope mismatch")
        );
        Ok(())
    }
}
