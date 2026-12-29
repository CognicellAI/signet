use signet_core::{identity::sha256_hex, packs::Bundle, transfer::private_write};
use std::{fs, process::Command};

#[tokio::test]
async fn development_import_is_pinned_isolated_and_grants_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let pass = tmp.path().join("pass");
    private_write(&pass, b"development-import-test", true).unwrap();
    let file = tmp.path().join("bundle.json");
    let bundle = Bundle::from_dir(std::path::Path::new("tests/fixtures/packs/stripe")).unwrap();
    let bytes = serde_json_canonicalizer::to_vec(&bundle).unwrap();
    let pin = sha256_hex(&bytes);
    fs::write(&file, &bytes).unwrap();
    let run = |wallet: &str, args: &[&str], expected: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_signet"))
            .arg("--dir")
            .arg(tmp.path().join(wallet))
            .arg("--passphrase-file")
            .arg(&pass)
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), expected.is_empty(), "{err}");
        assert!(err.contains(expected), "{err}");
        out.stdout
    };
    let init = [
        "wallet",
        "create",
        "--unprotected",
        "--address",
        "https://wallet.example.org",
        "--development",
    ];
    run("normal", &init[..5], "");
    run("dev", &init, "");
    let add = |wallet: &str, name: &str, version: &str, digest: &str, error: &str| {
        run(
            wallet,
            &[
                "pack",
                "add-development",
                name,
                "--version",
                version,
                "--bundle",
                file.to_str().unwrap(),
                "--confirm-sha256",
                digest,
            ],
            error,
        )
    };
    let name = "example/stripe";
    let public = tmp.path().join("owner.json");
    let private = tmp.path().join("private.jwk");
    run(
        "protected",
        &[
            "wallet",
            "generate-owner-key",
            "--private-out",
            private.to_str().unwrap(),
            "--public-out",
            public.to_str().unwrap(),
        ],
        "",
    );
    run(
        "protected",
        &[
            "wallet",
            "create",
            "--owner-key",
            public.to_str().unwrap(),
            "--address",
            "https://owner.example.org",
            "--development",
        ],
        "",
    );
    add("protected", name, "3", &pin, "--owner-sign-key");
    let installed: serde_json::Value = serde_json::from_slice(&run(
        "protected",
        &[
            "--owner-sign-key",
            private.to_str().unwrap(),
            "pack",
            "add-development",
            name,
            "--version",
            "3",
            "--bundle",
            file.to_str().unwrap(),
            "--confirm-sha256",
            &pin,
        ],
        "",
    ))
    .unwrap();
    assert!(installed["receipt"]["receipt"].is_string());
    add("normal", name, "3", &pin, "requires a development wallet");
    assert!(!tmp.path().join("normal/policy.sqlite").exists());
    add("dev", "other/stripe", "3", &pin, "name or version mismatch");
    add("dev", name, "4", &pin, "name or version mismatch");
    add("dev", name, "3", "bad", "SHA-256 mismatch");
    let mut changed = serde_json::to_value(bundle).unwrap();
    changed["index"]["operations"][0]["discovery_safe"] = false.into();
    let bad = serde_json::to_vec(&changed).unwrap();
    fs::write(&file, &bad).unwrap();
    add("dev", name, "3", &sha256_hex(&bad), "manifest mismatch");
    assert!(!tmp.path().join("dev/policy.sqlite").exists());
    fs::write(&file, &bytes).unwrap();
    let result: serde_json::Value =
        serde_json::from_slice(&add("dev", name, "3", &pin, "")).unwrap();
    assert_eq!(result["trust"], "development");
    assert_eq!(result["publisher_verified"], false);
    let db = sqlx::SqlitePool::connect(tmp.path().join("dev/policy.sqlite").to_str().unwrap())
        .await
        .unwrap();
    for (table, expected) in [
        ("SELECT COUNT(*) FROM manifest_packs", 1),
        ("SELECT COUNT(*) FROM grants", 0),
        ("SELECT COUNT(*) FROM operation_listings", 0),
    ] {
        let count: i64 = sqlx::query_scalar(table).fetch_one(&db).await.unwrap();
        assert_eq!(count, expected, "{table}");
    }
}

#[tokio::test]
async fn pack_admission_preserves_enum_and_upgrades_existing_pin() -> anyhow::Result<()> {
    use signet_core::policy::SqlitePolicyStore;
    let tmp = tempfile::tempdir()?;
    let store = SqlitePolicyStore::open(
        &tmp.path().join("policy.sqlite"),
        "wallet".into(),
        "test".into(),
        None,
    )
    .await?;
    let op = "stripe.refund.create.v1";
    let path = std::path::Path::new("tests/fixtures/packs/stripe");
    let raw = fs::read(path.join(format!("{op}.json")))?;
    store.install_manifest(&raw).await?;
    let original = store.capability_registry().await?;
    assert!(!original.get(op)?.discovery_eligible());
    let pack = Bundle::from_dir(path)?.verify(None, true, None).await?;
    let (_, updated) = store.install_pack(pack, Some(original)).await?;
    for registry in [updated, store.capability_registry().await?] {
        let adapter = registry.get(op)?;
        assert!(adapter.discovery_eligible());
        assert_eq!(
            adapter.input_schema()["properties"]["reason"]["enum"],
            serde_json::json!(["duplicate", "fraudulent", "requested_by_customer"])
        );
    }
    Ok(())
}

#[tokio::test]
async fn matching_pin_cannot_admit_credential_literals() -> anyhow::Result<()> {
    let mut pack = Bundle::from_dir(std::path::Path::new("tests/fixtures/packs/stripe"))?;
    let m = pack.manifests.values_mut().next().unwrap();
    m["input_schema"]["properties"]["reason"]["enum"][0] = "sk_test_synthetic".into();
    pack.index["operations"][0]["manifest_sha256"] =
        sha256_hex(&serde_json_canonicalizer::to_vec(m)?).into();
    let error = pack
        .verify(None, true, None)
        .await
        .err()
        .expect("credential admitted");
    assert!(error.to_string().contains("disclosure review"));
    Ok(())
}
