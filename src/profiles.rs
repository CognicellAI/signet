use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub directory: PathBuf,
    pub expected_did: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default = "registry")]
    pub registry: String,
    #[serde(default)]
    pub history_dir: Option<PathBuf>,
}
fn registry() -> String {
    "https://registry.signetlock.dev".to_owned()
}
#[derive(Subcommand)]
pub enum Action {
    ListProfiles,
    /// Persist a trusted local DID history mirror for wallet start.
    History {
        directory: PathBuf,
    },
    ClearHistory,
    Get,
    Set {
        directory: PathBuf,
        #[arg(long)]
        expected_did: Option<String>,
        /// Display preference for terminal reads. Pipes retain JSON unless explicitly overridden.
        #[arg(long,value_parser=["table","json"])]
        display: Option<String>,
    },
}
fn root() -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("HOME").context("HOME unavailable")?)
            .join(".signet/profiles"),
    )
}
fn path(name: &str) -> Result<PathBuf> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        "invalid profile name"
    );
    Ok(root()?.join(format!("{name}.json")))
}
pub fn has_default() -> Result<bool> {
    Ok(std::env::var_os("HOME").is_some() && path("default")?.try_exists()?)
}
pub fn read(name: &str) -> Result<Profile> {
    let profile: Profile = serde_json::from_slice(
        &std::fs::read(path(name)?).context("unknown profile, use signet configure")?,
    )?;
    ensure!(
        profile.directory.is_absolute()
            && profile.history_dir.as_ref().is_none_or(|p| p.is_absolute())
            && profile.registry == registry()
            && matches!(profile.output.as_deref(), None | Some("json" | "table"))
            && profile
                .expected_did
                .as_ref()
                .is_none_or(|did| !did.is_empty()),
        "invalid profile"
    );
    Ok(profile)
}
pub fn save(
    name: &str,
    directory: &Path,
    did: Option<String>,
    output: Option<String>,
    history_dir: Option<PathBuf>,
    replace: bool,
) -> Result<()> {
    ensure!(directory.is_absolute(), "use an absolute wallet directory");
    let dest = path(name)?;
    std::fs::create_dir_all(root()?)?;
    signet_core::transfer::private_write(
        &dest,
        &serde_json::to_vec_pretty(&Profile {
            directory: directory.to_owned(),
            expected_did: did,
            output,
            registry: registry(),
            history_dir,
        })?,
        replace,
    )
}
pub fn configure(name: &str, action: &Option<Action>, dir: Option<&Path>) -> Result<()> {
    match action {
        Some(Action::ListProfiles) => {
            let mut names = Vec::new();
            if root()?.exists() {
                for f in std::fs::read_dir(root()?)? {
                    let p = f?.path();
                    if p.extension().is_some_and(|e| e == "json") {
                        names.push(p.file_stem().unwrap().to_string_lossy().into_owned())
                    }
                }
            }
            names.sort();
            println!("{}", serde_json::to_string(&names)?);
            return Ok(());
        }
        Some(Action::Get) => {}
        Some(Action::History { .. } | Action::ClearHistory) => {
            let p = read(name)?;
            let history = if let Some(Action::History { directory }) = action {
                ensure!(
                    directory.is_absolute() && directory.is_dir(),
                    "use an existing absolute history directory"
                );
                Some(directory.canonicalize()?)
            } else {
                None
            };
            save(name, &p.directory, p.expected_did, p.output, history, true)?;
        }
        Some(Action::Set {
            directory,
            expected_did,
            display,
        }) => {
            ensure!(
                expected_did.as_ref().is_none_or(|did| !did.is_empty()),
                "empty DID"
            );
            save(
                name,
                directory,
                expected_did.clone(),
                display.clone(),
                None,
                true,
            )?
        }
        None => {
            let default = root()?.parent().unwrap().join(name);
            save(name, dir.unwrap_or(&default), None, None, None, false)?
        }
    }
    println!("{}", serde_json::to_string_pretty(&read(name)?)?);
    Ok(())
}
