use super::{fixture::*, *};
use crate::providers::{CapabilityAdapter, declarative::DeclarativeAdapter};
use PdpVerdict::{Allow, Deny, StepUp};

#[test]
fn supplier_decision_vectors() -> Result<()> {
    let mut c = Case::commerce()?;
    let small = c.purchase(10000);
    let medium = c.purchase(15000);
    let large = c.purchase(30000);
    assert_eq!(c.run(&small).mandatory_bounds.max_response_bytes, None);
    let d = c.run(&medium);
    assert_eq!(d.verdict, Allow);
    assert_eq!(d.mandatory_bounds.max_response_bytes, Some(65536));
    let d = c.run(&large);
    assert_eq!(d.verdict, StepUp);
    assert_eq!(
        d.evaluated_policy_revisions,
        BTreeSet::from(["pol_over_250@rev3".into()])
    );
    assert_eq!(
        json!(d)["applicable_policy_revisions"],
        json!(["pol_cap_response@rev1", "pol_over_250@rev3"])
    );
    assert_eq!(
        json!(c.run(&medium))["evaluated_policy_revisions"],
        json!(d)["applicable_policy_revisions"]
    );
    assert!(
        !c.run(&c.purchase(70000))
            .evaluated_policy_revisions
            .contains("pol_cap_response@rev1")
    );
    assert_eq!(d.mandatory_bounds.max_response_bytes, None);
    assert_eq!(
        d.step_up_policy_ids,
        BTreeSet::from(["pol_over_250@rev3".into()])
    );
    assert_eq!(c.run(&c.purchase(70000)).verdict, Deny);
    c.approved = d.step_up_policy_ids;
    assert_eq!(c.run(&large).verdict, Allow);
    assert_eq!(
        c.run(&large).mandatory_bounds.max_response_bytes,
        Some(65536)
    );
    assert_eq!(
        c.run(&c.purchase(70000)).reason_code,
        "grant_budget_exceeded"
    );
    let mut eur = small.clone();
    eur.budget_unit = "EUR_CENTS".into();
    assert_eq!(c.run(&eur).reason_code, "grant_unit_mismatch");
    let mut other = small.clone();
    other.normalized_arguments["supplier"] = json!("Supplier Y");
    assert_eq!(c.run(&other).verdict, Deny);
    c.now = END;
    assert_eq!(c.run(&small).reason_code, "grant_expired");
    c.now = END - 1;
    assert_eq!(c.run(&small).valid_until, END);
    c.grants[0].used_calls = 20;
    let exhausted = c.run(&eur);
    assert_eq!(exhausted.reason_code, "grant_calls_exhausted");
    let evidence = exhausted.evidence.unwrap();
    assert_eq!(evidence.unit, "EUR_CENTS");
    assert_eq!(evidence.grant_unit, "USD_CENTS");
    c.grants.push(c.grants[0].clone());
    c.grants[1].id = "other".into();
    c.grants[1].used_calls = 0;
    assert_eq!(c.run(&small).reason_code, "grant_calls_exhausted");
    c.explicit = false;
    assert_eq!(c.run(&small).reason_code, "ambiguous_grant_selection");
    Ok(())
}

#[test]
fn isolated_sets_and_invalid_revisions() -> Result<()> {
    let mut c = Case::commerce()?;
    let op = c.purchase(15000);
    c.policies
        .push(rule("smaller", "1", &CAP.replace("65536", "32768")));
    assert_eq!(c.run(&op).mandatory_bounds.max_response_bytes, Some(32768));
    for source in [
        "permit(principal, action, resource);",
        r#"@unknown("1") forbid(principal,action,resource);"#,
        r#"@max_artifact_ttl("60") permit(principal,action,resource);"#,
        r#"@max_response_bytes("1") permit(principal,action,resource) when { context.cost.amount + 9223372036854775807 > 0 };"#,
        "forbid(principal,action,resource) when { context.cost.amount + 9223372036854775807 > 0 };",
    ] {
        c.policies.push(rule("invalid", "1", source));
        assert_eq!(
            c.run(&op).reason_code,
            "policy_evaluation_error",
            "{source}"
        );
        c.policies.pop();
    }
    c.approved.insert("pol_over_250@rev3".into());
    c.policies
        .push(rule("block", "1", "forbid(principal,action,resource);"));
    assert_eq!(c.run(&c.purchase(30000)).verdict, Deny);
    c.policies.pop();
    c.grants[0].revoked = true;
    assert_eq!(c.run(&op).verdict, Deny);
    c.grants[0].revoked = false;
    c.grants[0].budget_spent = i64::MAX;
    assert_eq!(c.run(&op).reason_code, "policy_evaluation_error");
    c.grants[0].budget_spent = 0;
    let binding = c.grants[0].attachments.pop().unwrap();
    assert_eq!(c.run(&op).reason_code, "policy_evaluation_error");
    c.grants[0].attachments.push(binding);
    c.policies.remove(0);
    assert_eq!(c.run(&op).reason_code, "policy_evaluation_error");
    Ok(())
}

#[test]
fn slack_channel_and_broadcast() -> Result<()> {
    let mut c = Case::new(
        DeclarativeAdapter::parse(include_bytes!("../../packs/slack/slack.chat.post.v1.json"))?,
        json!({"channel":"C1"}),
    )?;
    let rule = rule(
        "broadcast",
        "1",
        r#"@effect("step_up") forbid(principal,action == Action::"slack.chat.post.v1",resource)
        when {context.args.text like "*@channel*" && !context.approved_step_ups.contains("broadcast@1")};"#,
    );
    rules::validate_restriction(
        &schema::action_schema(c.adapter.operation(), &c.adapter.input_schema())?,
        &rule,
    )?;
    c.policies.push(rule);
    for (channel, text, verdict) in [
        ("C1", "hello", Allow),
        ("C1", "hello @channel", StepUp),
        ("C2", "hello @channel", Deny),
    ] {
        let op = c
            .adapter
            .extract_facts(&json!({"channel":channel,"text":text}))?;
        assert_eq!(c.run(&op).verdict, verdict);
    }
    Ok(())
}

#[test]
#[ignore = "manual release footprint measurement"]
fn integrated_latency() -> Result<()> {
    measure_latency(&Case::commerce()?)
}

#[test]
#[ignore = "manual release policy scaling measurement"]
fn policy_count_latency() -> Result<()> {
    let mut c = Case::commerce()?;
    for count in [2, 16, 32, 64, 128] {
        for i in c.policies.len()..count {
            let source = format!(
                "forbid(principal,action,resource) when {{ context.cost.amount > {} }};",
                30000 + i
            );
            c.policies.push(rule(&format!("limit_{i}"), "1", &source));
        }
        print!("policies={count} ");
        measure_latency(&c)?;
    }
    Ok(())
}

fn measure_latency(c: &Case) -> Result<()> {
    let op = c.purchase(15000);
    let mut times = Vec::with_capacity(10000);
    for i in 0..10500 {
        let start = std::time::Instant::now();
        let result = std::hint::black_box(c.run(&op));
        let elapsed = start.elapsed().as_nanos();
        assert_eq!(result.verdict, Allow);
        assert_eq!(result.evaluated_policy_revisions.len(), c.policies.len());
        assert_eq!(result.mandatory_bounds.max_response_bytes, Some(65536));
        if i >= 500 {
            times.push(elapsed);
        }
    }
    times.sort_unstable();
    println!("p50_ns={} p99_ns={}", times[4999], times[9899]);
    Ok(())
}

#[test]
fn collection_facts_are_closed_and_never_rewrite_dispatch_arguments() -> Result<()> {
    let mut doc: Value =
        serde_json::from_str(include_str!("../../packs/slack/slack.chat.post.v1.json"))?;
    doc["operation"] = json!("commerce.cart.v1");
    doc["transport"] = json!("mcp_http");
    doc["param_bindings"] = json!({});
    doc["tool"] = json!("submit");
    doc["protocol_version"] = json!("2025-11-25");
    doc["upstream_output_schema"] = doc["output_schema"].clone();
    doc["input_schema"]["properties"]["items"] = json!({"type":"array","minItems":1,"maxItems":5,"items":{
        "type":"object","additionalProperties":false,"required":["price","supplier"],
        "properties":{"price":{"type":"integer","minimum":0},"supplier":{"type":"string"}}}});
    doc["input_schema"]["required"] = json!(["channel", "text", "items"]);
    let adapter = DeclarativeAdapter::parse(&serde_json::to_vec(&doc)?)?;
    let mut c = Case::new(adapter, json!({"channel":"C1"}))?;
    let p = rule(
        "cart",
        "1",
        r#"forbid(principal,action,resource) when {
        context.args.items_item.price > 100 || context.args.items_item.supplier == "blocked"
    };"#,
    );
    rules::validate_restriction(
        &schema::action_schema(c.adapter.operation(), &c.adapter.input_schema())?,
        &p,
    )?;
    c.policies.push(p);
    let mut args = json!({"channel":"C1","text":"item","items":[{"price":100,"supplier":"A"},{"price":100,"supplier":"A"}]});
    let op = c.adapter.extract_facts(&args)?;
    assert_eq!(c.run(&op).verdict, Allow);
    assert_eq!(op.normalized_arguments, args);
    assert!(op.policy_arguments.is_none());
    args["items"][1]["price"] = json!(101);
    assert_eq!(c.run(&c.adapter.extract_facts(&args)?).verdict, Deny);
    args["items"][1]["price"] = json!(-1);
    assert!(c.adapter.extract_facts(&args).is_err());
    Ok(())
}

#[tokio::test]
async fn simulation_preserves_independent_grant_facts() -> Result<()> {
    use crate::providers::CapabilityRegistry;
    const COMMENT: &str = "github.issue.comment.v1";
    const PRESIGN_GET: &str = "s3.presign.get.v1";
    let mut registry = CapabilityRegistry::default();
    assert!(registry.specs().is_empty());
    for path in [
        "s3/s3.presign.get.v1.json",
        "github/github.issue.comment.v1.json",
    ] {
        registry.register_manifest(DeclarativeAdapter::parse(&std::fs::read(format!(
            "tests/fixtures/packs/{path}"
        ))?)?);
    }
    let settings = PolicySettings::default();
    let sample = |op| {
        sample_input(
            "wallet",
            &settings,
            registry.get(op)?.as_ref(),
            (op == COMMENT)
                .then(|| json!({"owner":"example","repo":"demo","issue":7,"body":"Reviewed"})),
        )
    };
    let input = sample(PRESIGN_GET)?;
    for draft in [json!([]), json!("invalid"), json!(false), json!(1)] {
        let mut malformed = input.clone();
        malformed["draft"] = draft;
        let error = simulate(&registry, &settings, &[], &malformed, Some(String::new()))
            .await
            .expect_err("invalid draft must fail before policy parsing");
        assert_eq!(error.to_string(), "draft must be an object");
    }
    let check = async |v: &Value| simulate(&registry, &settings, &[], v, None).await;
    assert_eq!(check(&input).await?.decision.verdict, Allow);
    for (field, bad) in [
        ("revoked", json!("true")),
        ("version", json!("2")),
        ("usage_version", Value::Null),
        ("op", json!(1)),
    ] {
        let mut malformed = input.clone();
        malformed["grant"][field] = bad;
        assert!(check(&malformed).await.is_err(), "{field}");
    }
    let mut stale = input.clone();
    stale["action"]["manifest_sha256"] = json!("unknown");
    assert!(check(&stale).await.is_err());
    for (key, value, reason) in [
        ("wallet_scid", json!("other"), "no_matching_grant"),
        ("budget_unit", json!("other"), "grant_unit_mismatch"),
        ("revoked", json!(true), "grant_revoked"),
    ] {
        let mut changed = input.clone();
        changed["grant"][key] = value;
        assert_eq!(check(&changed).await?.decision.reason_code, reason);
    }
    let mut mismatch = input.clone();
    mismatch["grant"]["manifest_sha256"] = json!("stale");
    assert_eq!(
        check(&mismatch).await?.decision.reason_code,
        "manifest_drift"
    );
    let mut other = sample(COMMENT)?;
    other["grant"]["op"] = json!(COMMENT);
    other["grant"]["target"] = other["resource"]["grant_target"].clone();
    let mut mixed = input.clone();
    mixed["grant"] = other["grant"].clone();
    assert_eq!(
        check(&mixed).await?.decision.reason_code,
        "operation_mismatch"
    );
    mixed["grant"]["grant_id"] = json!("other");
    mixed["grants"] = json!([mixed["grant"], input["grant"]]);
    mixed.as_object_mut().unwrap().remove("grant");
    assert_eq!(check(&mixed).await?.decision.verdict, Allow);
    // Monetary threshold boundaries run through the installed pack in guided_refund_matrix.
    Ok(())
}

#[tokio::test]
async fn restore_checks_the_evaluation_route_without_a_decision() -> Result<()> {
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::{get, options, post},
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let egress = EgressClient::loopback_for_test(&format!("http://{}", listener.local_addr()?))?;
    let router = Router::new()
        .route(
            "/.well-known/authzen-configuration",
            get(async || {
                Json(json!({
                    "policy_decision_point":"https://pdp.example/",
                    "access_evaluation_endpoint":"https://pdp.example/access/v1/evaluation"
                }))
            }),
        )
        .route(
            "/access/v1/evaluation",
            options(async |headers: HeaderMap, body: String| {
                if headers
                    .get("authorization")
                    .is_some_and(|h| h == "Bearer fixture")
                    && body.is_empty()
                {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        )
        .route(
            "/post/access/v1/evaluation",
            post(async || StatusCode::INTERNAL_SERVER_ERROR),
        )
        .route("/get/access/v1/evaluation", get(async || StatusCode::OK))
        .route(
            "/down/access/v1/evaluation",
            options(async || StatusCode::SERVICE_UNAVAILABLE),
        );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut vault = crate::vault::Vault::default();
    vault.credentials.insert(
        "enterprise".into(),
        serde_json::from_value(json!({
            "type":"http_auth","provider":"authzen","origin":"https://pdp.example",
            "auth":{"scheme":"bearer","token":"fixture"}
        }))?,
    );
    let custody = crate::custody::LocalCustody::new(
        Default::default(),
        age::secrecy::SecretString::from("test"),
        vault,
    );
    let mut remote = AuthZenSettings {
        pdp_url: Url::parse("https://pdp.example/")?,
        access_evaluation_endpoint: Url::parse("https://pdp.example/access/v1/evaluation")?,
        discover: false,
        credential_handle: None,
    };
    assert!(reconnect_authzen(&remote, &egress, &custody).await.is_err());
    remote.credential_handle = Some("enterprise".into());
    reconnect_authzen(&remote, &egress, &custody).await?;
    remote.discover = true;
    reconnect_authzen(&remote, &egress, &custody).await?;
    remote.discover = false;
    for path in ["missing", "get", "down", "post"] {
        remote.pdp_url.set_path(path);
        remote.access_evaluation_endpoint = explicit_endpoint(&remote.pdp_url)?;
        assert_eq!(
            reconnect_authzen(&remote, &egress, &custody).await.is_ok(),
            path == "post",
            "{path}"
        );
    }
    server.abort();
    let _ = server.await;
    assert!(reconnect_authzen(&remote, &egress, &custody).await.is_err());
    Ok(())
}

#[test]
fn time_dependencies_follow_cedar_attributes() -> Result<()> {
    let mut c = Case::commerce()?;
    let op = c.purchase(15000);
    for (condition, seconds, expected) in [
        (r#"context.caller_kid == "unknown""#, 1, 3),
        ("context.hour_utc < 0", 3599, 1),
        ("context.hour_utc < 0", 3598, 2),
        ("context.weekday_utc < 0", 3599, 3),
        ("context.weekday_utc < 0", 86399, 1),
        (r#"context.now < datetime("2025-01-01T00:00:00Z")"#, 1, 1),
    ] {
        c.now = 1_797_206_400 + seconds;
        c.policies.push(rule("clock","1",&format!("// now weekday_utc hour_utc\nforbid(principal,action,resource) when {{ {condition} }};")));
        let d = c.run(&op);
        assert_eq!(d.verdict, Allow);
        assert_eq!(d.valid_until - c.now, expected, "{condition}");
        c.policies.pop();
    }
    Ok(())
}

fn batch_manifest() -> Result<Value> {
    let mut doc: Value =
        serde_json::from_str(include_str!("../../packs/slack/slack.chat.post.v1.json"))?;
    doc["operation"] = json!("sample.batch.v1");
    doc["provider"] = json!("sample");
    doc["origin"] = json!("https://api.example.org");
    doc["path_template"] = json!("/stores/{store}");
    doc["required_scope_fields"] = json!(["store"]);
    doc["target_ref_template"] = json!("sample:{store}");
    doc["param_bindings"] =
        json!({"store":{"in":"path"},"changes":{"in":"json_body","pointer":"/changes"}});
    doc["input_schema"] = json!({"type":"object","additionalProperties":false,"required":["store","changes"],"properties":{
        "store":{"type":"string","asciiClass":"slug"},
        "changes":{"type":"array","minItems":1,"maxItems":4,"items":{"type":"object","additionalProperties":false,
            "required":["path","op"],"properties":{
                "path":{"type":"string","asciiClass":"relativePath"},
                "op":{"type":"string","enum":["write","delete"]}
            }}}
    }});
    Ok(doc)
}

#[tokio::test]
async fn batch_checks_pairs_in_order_and_combines_every_cedar_pass() -> Result<()> {
    use crate::providers::CapabilityRegistry;
    let parse = || DeclarativeAdapter::parse(&serde_json::to_vec(&batch_manifest()?)?);
    let mut c = Case::new(parse()?, json!({"store":"alpha"}))?;
    let hard = r#"@reason("protected") forbid(principal,action == Action::"sample.batch.v1",resource)
       when {context.args.changes_item.path like "protected/*" && context.args.changes_item.op == "delete"};"#;
    let review = r#"@effect("step_up") forbid(principal,action,resource) when {
        context.args.changes_item.path like "review/*" && !context.approved_step_ups.contains("review@1")
    };"#;
    c.policies = vec![
        rule("protect", "1", hard),
        rule("review", "1", review),
        rule(
            "ceiling",
            "1",
            r#"@max_response_bytes("100") permit(principal,action,resource) when {context.args.changes_index == 1 && context.args.changes_count == 2};"#,
        ),
        rule(
            "first",
            "1",
            r#"@max_response_bytes("256") permit(principal,action,resource) when {context.args.changes_index == 0};"#,
        ),
    ];
    let schema = schema::action_schema(c.adapter.operation(), &c.adapter.input_schema())?;
    for policy in &c.policies {
        rules::validate_restriction(&schema, policy)?;
    }
    let mut args = json!({"store":"alpha","changes":[{"path":"protected/a","op":"write"},{"path":"public/b","op":"delete"}]});
    let run = |c: &Case, v: &Value| -> Result<_> { Ok(c.run(&c.adapter.extract_facts(v)?)) };
    let d = run(&c, &args)?;
    assert_eq!(d.verdict, Allow);
    assert_eq!(d.mandatory_bounds.max_response_bytes, Some(100));
    assert!(d.firing_policy_ids.contains("first@1") && d.firing_policy_ids.contains("ceiling@1"));
    c.policies.push(rule("overflow","1", "forbid(principal,action,resource) when {context.args.changes_index + 9223372036854775807 > 0 && false};"));
    assert_eq!(run(&c, &args)?.reason_code, "policy_evaluation_error");
    c.policies.pop();
    // Same sets of paths and operations, different pairings.
    args["changes"][0]["path"] = json!("public/b");
    args["changes"][1]["path"] = json!("protected/a");
    assert_eq!(run(&c, &args)?.reason_code, "protected");
    let mut registry = CapabilityRegistry::default();
    registry.register_manifest(parse()?);
    let settings = PolicySettings::default();
    let sample = sample_input("wallet", &settings, &c.adapter, Some(args.clone()))?;
    let simulated = simulate(&registry, &settings, &[], &sample, Some(hard.into())).await?;
    assert_eq!(simulated.decision.reason_code, "protected");
    args["changes"][0]["path"] = json!("review/x");
    assert_eq!(run(&c, &args)?.verdict, Deny);
    args["changes"][1]["path"] = json!("public/b");
    c.policies.push(rule(
        "second",
        "1",
        &review
            .replace("review/*", "public/*")
            .replace("review@1", "second@1"),
    ));
    let step = run(&c, &args)?;
    assert_eq!(
        step.step_up_policy_ids,
        BTreeSet::from(["review@1".into(), "second@1".into()])
    );
    c.approved.insert("review@1".into());
    assert_eq!(run(&c, &args)?.verdict, StepUp);
    assert_eq!(step.verdict, StepUp);
    c.approved = step.step_up_policy_ids;
    assert_eq!(run(&c, &args)?.verdict, Allow);
    args["changes"][1]["path"] = json!("protected/z");
    assert_eq!(run(&c, &args)?.verdict, Deny);
    args["changes"][1]["path"] = json!("../escape");
    assert!(run(&c, &args).is_err());
    Ok(())
}

#[test]
fn batch_rejects_partial_or_ambiguous_facts() -> Result<()> {
    for (pointer, value) in [
        ("/required", json!(["store"])),
        ("/properties/changes/minItems", json!(0)),
        ("/properties/changes/maxItems", json!(1025)),
        ("/properties/changes/items/required", json!(["path"])),
        (
            "/properties/changes/items/properties/op/type",
            json!("object"),
        ),
    ] {
        let mut doc = batch_manifest()?;
        *doc["input_schema"].pointer_mut(pointer).unwrap() = value;
        assert!(
            DeclarativeAdapter::parse(&serde_json::to_vec(&doc)?).is_err(),
            "{pointer}"
        );
    }
    for name in ["changes_index", "changes_count", "changes_item", "other"] {
        let mut doc = batch_manifest()?;
        let input = &mut doc["input_schema"];
        input["properties"][name] = if name == "other" {
            input["properties"]["changes"].clone()
        } else {
            json!({"type":"integer"})
        };
        input["required"].as_array_mut().unwrap().push(json!(name));
        doc["param_bindings"][name] = json!({"in":"json_body","pointer":format!("/{name}")});
        assert!(
            DeclarativeAdapter::parse(&serde_json::to_vec(&doc)?).is_err(),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn standing_usage_and_boundaries() -> Result<()> {
    let mut c = Case::commerce()?;
    c.policies.clear();
    c.grants[0].attachments.clear();
    let op = c.purchase(60000);
    for calls in [Some(5), None] {
        for expiry in [Some(END), None] {
            for budget in [Some(100000), None] {
                let g = &mut c.grants[0];
                g.limit_calls = calls;
                g.expires_at = expiry;
                g.budget_max = budget;
                g.used_calls = 4;
                g.compile_permit(&c.adapter)?;
                c.now = END - 1;
                assert_eq!(c.run(&op).verdict, Allow);
                assert_eq!(
                    c.run(&c.purchase(60001)).verdict,
                    if budget.is_some() { Deny } else { Allow }
                );
                c.now = END;
                assert_eq!(
                    c.run(&op).verdict,
                    if expiry.is_some() { Deny } else { Allow }
                );
                c.now = END - 1;
                c.grants[0].used_calls = 5;
                assert_eq!(
                    c.run(&op).verdict,
                    if calls.is_some() { Deny } else { Allow }
                );
            }
        }
    }
    c.grants[0].used_calls = i64::MAX;
    assert_eq!(c.run(&op).verdict, Deny);
    c.grants[0].used_calls = 5;
    c.grants[0].budget_spent = i64::MAX;
    assert_eq!(c.run(&op).verdict, Deny);
    Ok(())
}

#[test]
fn policy_text_cannot_claim_wallet_budget_cause() -> Result<()> {
    let mut c = Case::commerce()?;
    let over = c.run(&c.purchase(70000));
    assert_eq!(over.cause, Some(DecisionCause::Budget));
    c.policies.push(rule(
        "duplicate",
        "1",
        r#"@reason("grant_budget_exceeded") forbid(principal,action,resource);"#,
    ));
    let veto = c.run(&c.purchase(10000));
    assert_eq!(over.reason_code, veto.reason_code);
    assert_eq!(veto.cause, Some(DecisionCause::Policy));
    assert!(json!(veto).get("cause").is_none());
    Ok(())
}
