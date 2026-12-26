//! SpaceChild's policy for mcpfs mounts.
//!
//! Before every tool call, two questions are asked, and both must answer yes:
//!
//! 1. **Is the agent live?** KAX decides (`POST /api/identity/entitlement`, Agent-Kax #952).
//!    Only `live: true` with basis `obc-free` or `paid`, for this exact agent, passes.
//! 2. **Has the agent said yes to this tool?** SpaceChild's consent record decides. Only an
//!    explicit `"answer": "yes"` passes. No consent source, no record, or any other answer is no.
//!
//! Every failure denies: a missing setting, a network error, a timeout, an HTTP error, or a
//! reply that does not match the contract.

use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use futures::future::BoxFuture;
use mcpfs_vfs::{Decision, Policy, ToolCall};
use serde_json::{Value, json};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const LIVE_BASES: [&str; 2] = ["obc-free", "paid"];

/// Where to ask, and as whom. Tokens are read from files, never from argv.
#[derive(Clone, Debug)]
pub struct Config {
    /// The agent this mount belongs to. One mount, one agent.
    pub agent_id: String,
    /// e.g. `https://kax.example/api/identity/entitlement`
    pub entitlement_url: String,
    /// The bearer KAX expects (`KAX_ENTITLEMENT_TOKEN` on the KAX side).
    pub entitlement_token: String,
    /// SpaceChild's consent lookup. `None` denies every call.
    pub consent_url: Option<String>,
    pub consent_token: Option<String>,
}

impl Config {
    /// Read settings from the environment:
    /// `SPACECHILD_AGENT_ID`, `KAX_ENTITLEMENT_URL`, `KAX_ENTITLEMENT_TOKEN_FILE`,
    /// and optionally `SPACECHILD_CONSENT_URL`, `SPACECHILD_CONSENT_TOKEN_FILE`.
    pub fn from_env() -> Result<Self> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .with_context(|| format!("{name} is not set"))
        };
        let secret = |name: &str| -> Result<String> {
            let path = var(name)?;
            let token = std::fs::read_to_string(&path)
                .with_context(|| format!("reading the token file named by {name}"))?;
            let token = token.trim().to_owned();
            ensure!(
                !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
                "the token file named by {name} is empty or invalid"
            );
            Ok(token)
        };
        let consent_url = var("SPACECHILD_CONSENT_URL").ok();
        let consent_token = match consent_url {
            Some(_) => Some(secret("SPACECHILD_CONSENT_TOKEN_FILE")?),
            None => None,
        };
        let config = Self {
            agent_id: var("SPACECHILD_AGENT_ID")?,
            entitlement_url: var("KAX_ENTITLEMENT_URL")?,
            entitlement_token: secret("KAX_ENTITLEMENT_TOKEN_FILE")?,
            consent_url,
            consent_token,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        ensure!(!self.agent_id.is_empty(), "agent id is empty");
        secure_url(&self.entitlement_url)?;
        if let Some(url) = &self.consent_url {
            secure_url(url)?;
        }
        Ok(())
    }
}

/// Bearer tokens travel only over HTTPS, or plain HTTP to this machine.
fn secure_url(raw: &str) -> Result<()> {
    let url = url::Url::parse(raw).with_context(|| format!("invalid URL {raw}"))?;
    match (url.scheme(), url.host_str()) {
        ("https", Some(_)) => Ok(()),
        ("http", Some("127.0.0.1" | "localhost" | "[::1]")) => Ok(()),
        _ => bail!("{raw}: use https (plain http only to localhost)"),
    }
}

/// What KAX said about the agent.
#[derive(Debug, Eq, PartialEq)]
pub struct Entitlement {
    pub live: bool,
    pub basis: String,
    pub agent_id: String,
    pub owner_id: Option<String>,
}

impl Entitlement {
    fn parse(value: &Value) -> Result<Self> {
        let text = |field: &str| value.get(field).and_then(Value::as_str);
        Ok(Self {
            live: value
                .get("live")
                .and_then(Value::as_bool)
                .context("entitlement reply has no boolean \"live\"")?,
            basis: text("basis")
                .context("entitlement reply has no \"basis\"")?
                .to_owned(),
            agent_id: text("agentId")
                .context("entitlement reply has no \"agentId\"")?
                .to_owned(),
            owner_id: text("ownerId").map(str::to_owned),
        })
    }
}

pub struct SpaceChildPolicy {
    config: Config,
    http: reqwest::Client,
}

impl SpaceChildPolicy {
    pub fn new(config: Config) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            http: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }

    async fn post(&self, url: &str, token: &str, body: Value) -> Result<Value> {
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|error| anyhow::anyhow!("request failed: {}", error.without_url()))?;
        let status = response.status();
        ensure!(status.is_success(), "HTTP {status}");
        response.json().await.context("reply is not JSON")
    }

    /// Ask KAX whether this mount's agent is live.
    pub async fn entitlement(&self) -> Result<Entitlement> {
        let reply = self
            .post(
                &self.config.entitlement_url,
                &self.config.entitlement_token,
                json!({"agentId": self.config.agent_id}),
            )
            .await
            .context("KAX entitlement check")?;
        Entitlement::parse(&reply)
    }

    /// The whole decision for one call. Public so the binary and tests share it.
    pub async fn decide(&self, server: Option<&str>, tool: &str) -> Decision {
        let entitlement = match self.entitlement().await {
            Ok(entitlement) => entitlement,
            Err(error) => return Decision::Deny(format!("{error:#}")),
        };
        if entitlement.agent_id != self.config.agent_id {
            return Decision::Deny("KAX answered for a different agent".into());
        }
        if !entitlement.live || !LIVE_BASES.contains(&entitlement.basis.as_str()) {
            return Decision::Deny(format!(
                "agent {} is not live in KAX (basis {})",
                self.config.agent_id, entitlement.basis
            ));
        }
        let (Some(url), Some(token)) = (&self.config.consent_url, &self.config.consent_token)
        else {
            return Decision::Deny(
                "no consent record source is configured; no answer is no".into(),
            );
        };
        // Only the names go to the consent lookup, never the tool's arguments.
        let body = json!({
            "agentId": self.config.agent_id,
            "ownerId": entitlement.owner_id,
            "server": server,
            "tool": tool,
        });
        let label = match server {
            Some(server) => format!("{server}/{tool}"),
            None => tool.to_owned(),
        };
        match self.post(url, token, body).await {
            Ok(reply) if reply.get("answer").and_then(Value::as_str) == Some("yes") => {
                Decision::Allow
            }
            Ok(_) => Decision::Deny(format!("the agent has not said yes to {label}")),
            Err(error) => Decision::Deny(format!("consent check for {label}: {error:#}")),
        }
    }

    /// Decide on a policy-command document (see `mcpfs_vfs::ToolCall::to_json`).
    pub async fn decide_document(&self, document: &Value) -> Decision {
        if document.get("version").and_then(Value::as_u64)
            != Some(mcpfs_vfs::policy::POLICY_PROTOCOL_VERSION)
            || document.get("event").and_then(Value::as_str) != Some("tools/call")
        {
            return Decision::Deny("unsupported policy request".into());
        }
        let Some(tool) = document.get("tool").and_then(Value::as_str) else {
            return Decision::Deny("policy request has no tool".into());
        };
        let server = document.get("server").and_then(Value::as_str);
        self.decide(server, tool).await
    }
}

impl Policy for SpaceChildPolicy {
    fn check<'a>(&'a self, call: &'a ToolCall<'a>) -> BoxFuture<'a, Decision> {
        Box::pin(self.decide(call.server, call.tool))
    }
}
