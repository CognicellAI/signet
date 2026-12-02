use anyhow::Result;
use serde_json::{Value, json};
use signet_core::{
    identity::{self, Intent, LocalIdentity},
    policy::{Grant, PolicyStore},
    providers::{COMMENT, Operation},
};
use tempfile::tempdir;

async fn enroll(store: &PolicyStore, agent: &LocalIdentity) -> Result<()> {
    let nonce = store.challenge(&agent.did).await?;
    let t = identity::now();
    let proof=agent.sign("ags-agent-authentication+jwt",&json!({
        "iss":agent.did,"aud":store.wallet,"purpose":"agent-authentication","nonce":nonce,"iat":t,"exp":t+120
    })).await?;
    store.enroll(&proof, &agent.history).await?;
    assert!(store.enroll(&proof, &agent.history).await.is_err());
    Ok(())
}

async fn intent(
    agent: &LocalIdentity,
    wallet: &str,
    grant: &str,
    args: &Value,
    t: i64,
) -> Result<String> {
    let claims = Intent {
        ver: 1,
        iss: agent.did.clone(),
        aud: wallet.into(),
        sub: grant.into(),
        op: COMMENT.into(),
        args: args.clone(),
        iat: t,
        exp: t + 60,
        jti: identity::nonce(),
    };
    agent
        .sign("signet-intent+jwt", &serde_json::to_value(claims)?)
        .await
}

#[tokio::test]
async fn identity_policy_concurrency_approval_restart() -> Result<()> {
    let dir = tempdir()?;
    let wallet = LocalIdentity::create("https://wallet.example/test", false).await?;
    let agent = LocalIdentity::create("https://agent.example/test", true).await?;
    let sibling = LocalIdentity::create("https://agent.example/sibling", false).await?;
    let db = dir.path().join("wallet.db");
    let store = PolicyStore::open(&db, wallet.did.clone()).await?;
    enroll(&store, &agent).await?;
    enroll(&store, &sibling).await?;
    let target = json!({"owner":"alice","repo":"demo","issue":42});
    let args = json!({"owner":"alice","repo":"demo","issue":42,"body":"approved text"});
    let mut altered = args.clone();
    altered["issue"] = json!(43);
    let mut rule = Grant {
        agent: agent.did.clone(),
        credential: "github".into(),
        op: COMMENT.into(),
        target,
        limit: 3,
        expires: identity::now() + 600,
        step_up: true,
    };
    let grant = store.grant(&rule).await?;
    for (signer, aud, arg, t) in [
        (&agent, &sibling.did, &args, identity::now()),
        (&sibling, &wallet.did, &args, identity::now()),
        (&agent, &wallet.did, &altered, identity::now()),
        (&agent, &wallet.did, &args, identity::now() - 120),
    ] {
        let token = intent(signer, aud, &grant, arg, t).await?;
        assert!(store.authorize(&token, COMMENT, arg).await.is_err());
    }
    let p = intent(&agent, &wallet.did, &grant, &args, identity::now()).await?;
    assert!(store.authorize(&p, COMMENT, &altered).await.is_err());
    let (one, two) = tokio::join!(
        store.authorize(&p, COMMENT, &args),
        store.authorize(&p, COMMENT, &args)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let action = one.or(two)?;
    assert!(action.pending && store.claim(&action.id).await.is_err());
    store.revoke(&grant).await?;
    assert!(store.approve(&action.id).await.is_err());
    assert!(store.claim(&action.id).await.is_err());
    rule.agent = sibling.did.clone();
    rule.limit = 1;
    let grant2 = store.grant(&rule).await?;
    let p2 = intent(&sibling, &wallet.did, &grant2, &args, identity::now()).await?;
    let action = store.authorize(&p2, COMMENT, &args).await?;
    store.approve(&action.id).await?;
    store.claim(&action.id).await?;
    assert!(store.claim(&action.id).await.is_err());
    let fresh = intent(&sibling, &wallet.did, &grant2, &args, identity::now()).await?;
    assert!(store.authorize(&fresh, COMMENT, &args).await.is_err());
    store.pool.close().await;
    let restored = PolicyStore::open(&db, wallet.did.clone()).await?;
    assert!(restored.authorize(&p, COMMENT, &args).await.is_err());
    assert!(restored.authorize(&p2, COMMENT, &args).await.is_err());
    assert!(
        restored
            .grant(&Grant {
                op: "unknown".into(),
                ..rule
            })
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn final_github_request_is_bound_to_exact_issue() -> Result<()> {
    let op = Operation::parse(
        COMMENT,
        json!({"repo":"test","owner":"alice","issue":42,"body":"hello"}),
    )?;
    let Operation::Comment(c) = op else {
        unreachable!()
    };
    let req = c.authorized_request(&signet_core::providers::github_client()?, "fixture-value")?;
    let rule: Value =
        serde_json::from_str(include_str!("../docs/contracts/github-egress-v1.json"))?;
    assert_eq!(req.url().origin().ascii_serialization(), rule["origin"]);
    assert_eq!(req.method().as_str(), rule["method"]);
    assert_eq!(
        req.url().as_str(),
        "https://api.github.com/repos/alice/test/issues/42/comments"
    );
    assert_eq!(req.method(), reqwest::Method::POST);
    assert_eq!(req.headers()["authorization"], "Bearer fixture-value");
    assert_eq!(
        serde_json::from_slice::<Value>(req.body().unwrap().as_bytes().unwrap())?,
        json!({"body":"hello"})
    );
    assert!(
        Operation::parse(
            COMMENT,
            json!({"owner":"alice","repo":"../other","issue":42,"body":"hello"})
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn public_wire_vectors() -> Result<()> {
    let mut cases: Vec<Value> = serde_json::from_str(include_str!("fixtures/intents-v1.json"))?;
    cases.push(serde_json::from_str(include_str!(
        "fixtures/ags-intent-v1.json"
    ))?);
    for case in cases {
        let text = |key: &str| case[key].as_str().unwrap();
        let history = identity::validate_history(text("issuer"), text("history"))?;
        let (header, intent) = identity::inspect::<Intent>(text("token"))?;
        identity::verify(text("token"), &header, "signet-intent+jwt", &history)?;
        let verify = |v: &Value| {
            intent.check(
                v["audience"].as_str().unwrap_or(text("audience")),
                v["op"].as_str().unwrap_or(text("op")),
                v.get("args").unwrap_or(&case["args"]),
                v["time"].as_i64().unwrap_or(case["time"].as_i64().unwrap()),
            )
        };
        verify(&case)?;
        for invalid in case["reject"].as_array().unwrap() {
            assert!(verify(invalid).is_err());
        }
        let mut parts = text("token")
            .split('.')
            .map(String::from)
            .collect::<Vec<_>>();
        let replacement = if parts[2].starts_with('A') { "B" } else { "A" };
        parts[2].replace_range(0..1, replacement);
        assert!(
            identity::verify(&parts.join("."), &header, "signet-intent+jwt", &history).is_err()
        );
    }
    Ok(())
}
