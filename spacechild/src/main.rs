//! `mcpfs-spacechild-policy`: use with `mcpfs-fusefs mount --policy-command` or
//! `mcpfs-virtiofs --policy-command`. Reads one call on stdin. Exit 0 allows it; exit 1
//! denies it and prints the reason on stdout. Anything unexpected denies.

use std::io::Read;
use std::process::ExitCode;

use mcpfs_spacechild::{Config, SpaceChildPolicy};
use mcpfs_vfs::Decision;

fn main() -> ExitCode {
    let decision = (|| -> anyhow::Result<Decision> {
        let mut input = Vec::new();
        std::io::stdin().take(1024 * 1024).read_to_end(&mut input)?;
        let document = serde_json::from_slice(&input)?;
        let policy = SpaceChildPolicy::new(Config::from_env()?)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(runtime.block_on(policy.decide_document(&document)))
    })()
    .unwrap_or_else(|error| Decision::Deny(format!("{error:#}")));
    match decision {
        Decision::Allow => ExitCode::SUCCESS,
        Decision::Deny(reason) => {
            println!("{reason}");
            ExitCode::FAILURE
        }
    }
}
