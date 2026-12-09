//! Pack authoring automation: build `pack.json` from a manifest directory,
//! generate conformance fixture skeletons from the manifests themselves, and
//! scaffold new packs from an OpenAPI spec with optional apis.io provider
//! metadata. Automation drafts; a human curates bounds and projections; the
//! digest pins the result.

use super::compile;
use anyhow::{Result, bail};
use clap::Args;
use serde_json::{Value, json};
use signet_core::{packs, verify as packgen};
use std::path::PathBuf;

/// Write or refresh `pack.json` for a directory of manifests: canonical
/// digests and `discovery_safe` are always computed from the files.
#[derive(Args)]
pub struct BuildArgs {
    #[arg(long)]
    pub dir: PathBuf,
    #[arg(long)]
    pub pack_id: String,
    #[arg(long, default_value_t = 1)]
    pub version: u32,
}

pub fn build(args: &BuildArgs) -> Result<()> {
    let index = packgen::build_index(&args.dir, &args.pack_id, args.version)?;
    for entry in &index.operations {
        println!("{} {}", entry.op, entry.manifest_sha256);
    }
    Ok(())
}

/// Generate a skeleton fixture document for a pack: one synthesized happy-path
/// case per operation (response inverted from the output projection, with a
/// decoy field to prove stripping), plus an out-of-bounds denial case.
/// The author then replaces placeholders with provider-realistic values.
#[derive(Args)]
pub struct FixturesArgs {
    #[arg(long)]
    pub pack: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
}

pub fn fixtures(args: &FixturesArgs) -> Result<()> {
    let (document, notes) = packgen::fixtures_document(&args.pack)?;
    std::fs::write(&args.out, serde_json::to_string_pretty(&document)? + "\n")?;
    for note in &notes {
        eprintln!("note: {note}");
    }
    println!(
        "wrote {} ({} operations); replace placeholder values, then run verify-pack",
        args.out.display(),
        document.operations.len()
    );
    Ok(())
}

/// Scaffold a new pack directory from an OpenAPI spec: hardened drafts,
/// computed pack.json, and a skeleton fixture document. Optional provider-profile
/// metadata from a local file seeds descriptions and cross-checks the base
/// URL — authoring-time convenience only, fetched by the author.
#[derive(Args)]
pub struct ScaffoldArgs {
    #[arg(long)]
    pub provider: String,
    #[arg(long)]
    pub spec: PathBuf,
    /// Comma-separated OpenAPI operationIds to draft.
    #[arg(long, value_delimiter = ',')]
    pub ops: Vec<String>,
    #[arg(long)]
    pub out: PathBuf,
    /// Explicit server base URL for specs without a servers block.
    #[arg(long)]
    pub server: Option<String>,
    /// Optional local JSON metadata file (e.g. a provider profile saved from
    /// any catalog, e.g. an apis.io provider profile) used to seed descriptions and cross-check the base URL.
    /// The tool never fetches; sources stay human-chosen and offline.
    #[arg(long)]
    pub profile_file: Option<PathBuf>,
    #[arg(long, default_value_t = 1)]
    pub version: u32,
}

pub async fn scaffold(args: &ScaffoldArgs) -> Result<()> {
    let profile = load_profile(args)?;
    std::fs::create_dir_all(&args.out)?;
    let spec_bytes = std::fs::read(&args.spec)?;
    let spec: Value = if args.spec.extension().is_some_and(|s| s == "json") {
        serde_json::from_slice(&spec_bytes)?
    } else {
        serde_yaml_ng::from_slice(&spec_bytes)?
    };
    let mut skipped = Vec::new();
    for op_id in &args.ops {
        let draft = match compile_draft(&spec, op_id, args.server.as_deref()) {
            Ok(d) => d,
            Err(e) => {
                skipped.push(format!("{op_id}: {e:#}"));
                continue;
            }
        };
        let name = mechanical_name(&args.provider, op_id);
        let mut manifest = draft;
        manifest["operation"] = json!(name);
        if (manifest["description"].is_null() || manifest["description"] == json!("TODO"))
            && let Some(seed) = profile_description(&profile, op_id)
        {
            manifest["description"] = json!(seed);
        }
        cross_check_origin(&profile, &manifest, op_id)?;
        std::fs::write(
            args.out.join(format!("{name}.json")),
            serde_json::to_vec_pretty(&manifest)?,
        )?;
        println!("drafted {name}");
    }
    for note in &skipped {
        eprintln!("skipped {note}");
    }
    // Scaffolded drafts still carry TODOs: pack.json and fixtures become
    // generatable only after curation, so the pipeline is
    // scaffold -> curate -> pack-build -> pack-fixtures -> verify-pack.
    println!(
        "scaffolded {} draft(s) in {} — next: curate the TODOs (operation names, grant bounds, output projections), then run pack-build --pack-id {} --dir {}",
        args.ops.len() - skipped.len(),
        args.out.display(),
        args.provider,
        args.out.display()
    );
    Ok(())
}

fn compile_draft(spec: &Value, op_id: &str, server: Option<&str>) -> Result<Value> {
    // The importer's compile path, with draft hardening applied inside.
    compile(spec, op_id, server)
}

fn mechanical_name(provider: &str, op_id: &str) -> String {
    let mut dotted = String::new();
    for ch in op_id.chars() {
        if ch.is_uppercase() {
            dotted.push('.');
        }
        dotted.extend(ch.to_lowercase());
    }
    let slug: String = dotted
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '.' })
        .collect();
    let cleaned: Vec<&str> = slug.split('.').filter(|s| !s.is_empty()).collect();
    format!("{provider}.{}.v1", cleaned.join("."))
}

/// Profile metadata is read from a local file only — the tool performs no
/// network fetches and no catalog is built in. Documented sources (such as
/// apis.io provider profiles) are fetched by the author out-of-band.
fn load_profile(args: &ScaffoldArgs) -> Result<Option<Value>> {
    match &args.profile_file {
        Some(file) => Ok(Some(serde_json::from_slice(&std::fs::read(file)?)?)),
        None => Ok(None),
    }
}

fn profile_description(profile: &Option<Value>, op_id: &str) -> Option<String> {
    let profile = profile.as_ref()?;
    let camel = op_id
        .split(['_', '/'])
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<String>();
    let api = profile["apis"].as_array()?.iter().find(|a| {
        a["phrasing_ops"].as_array().is_some_and(|ops| {
            ops.iter()
                .any(|o| o.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&camel)))
        })
    });
    let description = api?["description"].as_str()?;
    let mut cleaned: String = description.chars().filter(|c| !c.is_control()).collect();
    if cleaned.len() > 200 {
        cleaned = cleaned.chars().take(200).collect();
    }
    Some(cleaned)
}

fn cross_check_origin(profile: &Option<Value>, manifest: &Value, op_id: &str) -> Result<()> {
    let Some(profile) = profile else {
        return Ok(());
    };
    let origin = manifest["origin"].as_str().unwrap_or_default();
    let declared: Vec<&str> = profile["apis"]
        .as_array()
        .map(|apis| apis.iter().filter_map(|a| a["baseURL"].as_str()).collect())
        .unwrap_or_default();
    if !declared.is_empty() && !declared.iter().any(|b| origin.starts_with(*b)) {
        bail!(
            "spec origin {origin} for {op_id} does not match any profile-declared base URL {declared:?} — verify against the provider's official docs before shipping"
        );
    }
    Ok(())
}

/// Print, for a built pack, the digest-bound inspection cards a reviewer reads.
#[derive(Args)]
pub struct InspectAllArgs {
    #[arg(long)]
    pub pack: PathBuf,
}

pub fn inspect_all(args: &InspectAllArgs) -> Result<()> {
    let index: packs::Index = serde_json::from_slice(&std::fs::read(args.pack.join("pack.json"))?)?;
    for entry in &index.operations {
        let adapter = signet_core::providers::declarative::DeclarativeAdapter::parse(
            &std::fs::read(args.pack.join(&entry.file))?,
        )?;
        println!("{}", serde_json::to_string_pretty(&adapter.inspection())?);
    }
    Ok(())
}
