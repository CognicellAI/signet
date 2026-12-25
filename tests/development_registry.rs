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
        "init",
        "--address",
        "https://wallet.example.org",
        "--development",
    ];
    run("normal", &init[..3], "");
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
    add("normal", name, "1", &pin, "requires a development wallet");
    assert!(!tmp.path().join("normal/policy.sqlite").exists());
    add("dev", "other/stripe", "1", &pin, "name or version mismatch");
    add("dev", name, "2", &pin, "name or version mismatch");
    add("dev", name, "1", "bad", "SHA-256 mismatch");
    let mut changed = serde_json::to_value(bundle).unwrap();
    changed["index"]["operations"][0]["discovery_safe"] = true.into();
    let bad = serde_json::to_vec(&changed).unwrap();
    fs::write(&file, &bad).unwrap();
    add("dev", name, "1", &sha256_hex(&bad), "manifest mismatch");
    assert!(!tmp.path().join("dev/policy.sqlite").exists());
    fs::write(&file, &bytes).unwrap();
    let result: serde_json::Value =
        serde_json::from_slice(&add("dev", name, "1", &pin, "")).unwrap();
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
