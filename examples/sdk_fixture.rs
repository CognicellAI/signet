//! Local-only, counted HTTP provider for the SDK examples.
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::Path as RoutePath,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde_json::{Value, json};
use signet_core::{
    a2a,
    identity::LocalIdentity,
    owner,
    policy::SqlitePolicyStore,
    providers::EgressClient,
    runtime::{RuntimeConfig, identity_filename, open_with_config},
    vault::Vault,
};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let caller_did = args
        .next()
        .context("expected caller DID")?
        .into_string()
        .ok()
        .context("invalid DID")?;
    let path = args.next().context("expected caller public DID log")?;
    let root = std::path::PathBuf::from(args.next().context("expected private fixture directory")?);
    std::fs::copy(Path::new(&path), root.join(identity_filename(&caller_did)))?;

    let public = TcpListener::bind("127.0.0.1:0").await?;
    let owner = TcpListener::bind("127.0.0.1:0").await?;
    let provider = TcpListener::bind("127.0.0.1:0").await?;
    let address = public.local_addr()?;
    let owner_addr = owner.local_addr()?;
    let base = format!("http://{address}");
    let endpoint = format!("{base}/a2a");

    let pass = age::secrecy::SecretString::from("disposable SDK fixture".to_owned());
    let identity = LocalIdentity::create_with_service(
        "https://sdk-wallet.example",
        false,
        Some(&endpoint),
        None,
    )
    .await?;
    let wallet_did = identity.did.clone();
    let store = SqlitePolicyStore::open(
        &root.join("policy.sqlite"),
        wallet_did.clone(),
        identity.scid()?,
        Some(&base),
    )
    .await?;
    let manifest = include_bytes!("../sdk/python/examples/local-status.json");
    store.install_manifest(manifest).await?;
    store
        .install_manifest(include_bytes!(
            "../tests/fixtures/packs/s3/s3.presign.get.v1.json"
        ))
        .await?;
    store.pool.close().await;
    Vault {
        unprotected: true,
        identity: Some(identity),
        ..Default::default()
    }
    .save(&root.join("wallet.age"), &pass, true)?;
    let service = open_with_config(
        &root,
        pass,
        RuntimeConfig {
            public_base_url: Some(base),
            history_dir: Some(root.to_path_buf()),
            egress: EgressClient::loopback_for_test(&format!("http://{}", provider.local_addr()?))?,
            ..Default::default()
        },
    )
    .await?;
    service
        .connect_account(
            "demo".into(),
            serde_json::from_value(json!({
                "type": "http_auth", "provider": "demo", "origin": "https://provider.example",
                "auth": {"scheme": "bearer", "token": "fixture-provider-secret"}
            }))?,
        )
        .await?;
    service.connect_account("fixture-s3".into(), serde_json::from_value(json!({
        "type": "sigv4", "provider": "s3", "service": "s3", "region": "us-east-1", "endpoint": "https://s3.us-east-1.amazonaws.com",
        "access_key": "DEMOACCESSKEY", "secret_key": "disposable-sdk-test-signing-material"
    }))?).await?;
    let doc: Value = serde_json::from_slice(manifest)?;
    println!(
        "{}",
        json!({
            "wallet_did": wallet_did, "endpoint": endpoint, "owner": format!("http://{owner_addr}/api/v1"),
            "owner_token": service.owner_token, "op_for_owner": doc["operation"]
        })
    );
    let reads = Arc::new(AtomicUsize::new(0));
    let fixture = Router::new().route(
        "/resources/{id}",
        get(move |headers: HeaderMap, RoutePath(id): RoutePath<u64>| {
            let read = (headers.get("authorization").and_then(|h| h.to_str().ok())
                == Some("Bearer fixture-provider-secret")
                && matches!(id, 7 | 8))
                .then(|| reads.fetch_add(1, Ordering::SeqCst) + 1);
            async move {
                read.map(|count| {
                    if id == 8 {
                        Json(json!({"unexpected": true}))
                    } else {
                        Json(json!({"status": "available", "reads": count, "private": "never exposed"}))
                    }
                })
                .ok_or(StatusCode::FORBIDDEN)
            }
        }),
    );
    tokio::try_join!(
        axum::serve(provider, fixture),
        axum::serve(
            public,
            a2a::router(service.clone(), vec![address.to_string()])
                .into_make_service_with_connect_info::<std::net::SocketAddr>()
        ),
        axum::serve(
            owner,
            owner::router(service, owner_addr)
                .into_make_service_with_connect_info::<std::net::SocketAddr>()
        )
    )?;
    Ok(())
}
