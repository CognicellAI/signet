mod config;
mod protocol;
mod sign;
mod wallet;
use anyhow::{Result, ensure};
use clap::Parser;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::{Semaphore, mpsc},
};

#[tokio::main]
async fn main() -> Result<()> {
    let flags = config::Flags::parse();
    let doctor = flags.doctor;
    let cfg = flags.load()?;
    let wallet = wallet::Wallet::new(cfg).await?;
    if doctor {
        wallet.verify_peer().await.map_err(|_| {
            anyhow::anyhow!(
                "Cannot verify wallet. Check listener, configured DID, endpoint and history cache."
            )
        })?;
        let catalog = wallet
            .catalog()
            .await
            .map_err(|e| anyhow::anyhow!("{}", protocol::diagnostic(&e)))?;
        println!(
            "{}",
            json!({"verified":true,"operations":catalog.iter().map(|op|&op.name).collect::<Vec<_>>(),"empty":catalog.is_empty()})
        );
        return Ok(());
    }
    let (out, mut events) = mpsc::channel::<Value>(128);
    let server = Arc::new(protocol::Server::new(wallet, out.clone()));
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(frame) = events.recv().await {
            let mut buf = serde_json::to_vec(&frame)?;
            buf.push(b'\n');
            stdout.write_all(&buf).await?;
            stdout.flush().await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    let mut input = BufReader::new(tokio::io::stdin());
    let permits = Arc::new(Semaphore::new(32));
    let mut work = tokio::task::JoinSet::new();
    loop {
        let mut bytes = Vec::new();
        if (&mut input)
            .take(65537)
            .read_until(b'\n', &mut bytes)
            .await?
            == 0
        {
            break;
        }
        ensure!(bytes.len() <= 65536, "MCP request too large");
        let request: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                out.send(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Invalid JSON"}})).await?;
                continue;
            }
        };
        let Some(id) = request.get("id").cloned() else {
            continue;
        };
        let Some(method) = request["method"]
            .as_str()
            .filter(|_| request["jsonrpc"] == "2.0")
            .map(str::to_owned)
        else {
            out.send(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"Invalid request"}})).await?;
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            out.send(
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"Bridge busy"}}),
            )
            .await?;
            continue;
        };
        let s = server.clone();
        let tx = out.clone();
        while work.try_join_next().is_some() {}
        work.spawn(async move{
            let _permit=permit;
            let frame=match s.handle(&method,request["params"].clone()).await {
                Ok(value)=>json!({"jsonrpc":"2.0","id":id,"result":value}),
                Err(e) if method=="tools/call"=>{let message=if e.to_string().starts_with("Wallet refused request (HTTP"){e.to_string()} else {"Tool unavailable or invalid arguments".into()};json!({"jsonrpc":"2.0","id":id,"result":{"isError":true,"content":[{"type":"text","text":message}]}})},
                Err(_)=>json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Unsupported or invalid MCP request"}}),
            };
            let _=tx.send(frame).await;
        });
    }
    // A client may half-close stdin after its last call. Flush replies already in flight.
    if tokio::time::timeout(std::time::Duration::from_secs(25), async {
        while work.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        work.shutdown().await;
    }
    server.shutdown().await;
    drop(server);
    drop(out);
    writer.await??;
    Ok(())
}
