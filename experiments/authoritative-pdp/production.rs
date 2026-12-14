//! Compare both evaluators in separate processes of the same executable.
//! Reuse the Phase 0 driver and its timing loop without linking Regorus.
extern crate self as signet_pdp_prototype;
#[path = "src/lib.rs"]
mod phase_zero;
pub use phase_zero::{benchmark, purchase};
#[path = "src/bin/cedar.rs"]
mod prototype;

fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("startup") => {}
        Some("prototype") => prototype::main(),
        Some("production") => {
            let evaluate = signet_core::pdp::purchase_benchmark()?;
            benchmark(|_| evaluate());
        }
        _ => anyhow::bail!("expected startup, prototype or production"),
    }
    Ok(())
}
