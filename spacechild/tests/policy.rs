//! The KAX entitlement endpoint and SpaceChild's consent lookup are mocked by a local
//! HTTP server. Every case except "live agent, consent yes" must deny.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use mcpfs_spacechild::{Config, SpaceChildPolicy};
use mcpfs_vfs::Decision;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    authorization: Option<String>,
    body: Value,
}

/// Serves `routes[path] = (status, body)` and records every request.
async fn mock(routes: Vec<(&'static str, u16, Value)>) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let routes: Arc<HashMap<_, _>> = Arc::new(
        routes
            .into_iter()
            .map(|(path, status, body)| (path.to_owned(), (status, body)))
            .collect(),
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let routes = routes.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
                let (mut length, mut authorization) = (0, None);
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => length = value.trim().parse().unwrap(),
                        "authorization" => authorization = Some(value.trim().to_owned()),
                        _ => {}
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).await.unwrap();
                log.lock().unwrap().push(Seen {
                    path: path.clone(),
                    authorization,
                    body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                });
                let (status, reply) = routes
                    .get(&path)
                    .cloned()
                    .unwrap_or((404, json!({"error": "not found"})));
                let reply = reply.to_string();
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                reader
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
            });
        }
    });
    (base, seen)
}

fn config(base: &str, consent: bool) -> Config {
    Config {
        agent_id: "agent-7".into(),
        entitlement_url: format!("{base}/api/identity/entitlement"),
        entitlement_token: "kax-entitlement-test".into(),
        consent_url: consent.then(|| format!("{base}/consent")),
        consent_token: consent.then(|| "consent-test".into()),
    }
}

fn live(basis: &str) -> Value {
    json!({"live": true, "basis": basis, "agentId": "agent-7", "ownerId": "owner-1",
           "checkedAt": "2026-12-05T00:00:00Z", "maxAgeSec": 60})
}

async fn decide(routes: Vec<(&'static str, u16, Value)>, consent: bool) -> Decision {
    let (base, _) = mock(routes).await;
    SpaceChildPolicy::new(config(&base, consent))
        .unwrap()
        .decide(Some("kax"), "list_places")
        .await
}

const ENTITLEMENT: &str = "/api/identity/entitlement";
const CONSENT: &str = "/consent";

#[tokio::test]
async fn live_agent_with_a_recorded_yes_is_allowed() {
    for basis in ["obc-free", "paid"] {
        let (base, seen) = mock(vec![
            (ENTITLEMENT, 200, live(basis)),
            (CONSENT, 200, json!({"answer": "yes"})),
        ])
        .await;
        let policy = SpaceChildPolicy::new(config(&base, true)).unwrap();
        assert_eq!(
            policy.decide(Some("kax"), "list_places").await,
            Decision::Allow
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].path, ENTITLEMENT);
        assert_eq!(
            seen[0].authorization.as_deref(),
            Some("Bearer kax-entitlement-test")
        );
        assert_eq!(seen[0].body, json!({"agentId": "agent-7"}));
        assert_eq!(seen[1].path, CONSENT);
        assert_eq!(
            seen[1].authorization.as_deref(),
            Some("Bearer consent-test")
        );
        // Names only: the consent lookup never sees tool arguments.
        assert_eq!(
            seen[1].body,
            json!({"agentId": "agent-7", "ownerId": "owner-1", "server": "kax", "tool": "list_places"})
        );
    }
}

#[tokio::test]
async fn not_live_is_denied_without_asking_for_consent() {
    let cases = [
        json!({"live": false, "basis": "none", "agentId": "agent-7", "ownerId": null}),
        // Inconsistent replies are still refused.
        json!({"live": true, "basis": "none", "agentId": "agent-7"}),
        json!({"live": false, "basis": "paid", "agentId": "agent-7"}),
        json!({"live": true, "basis": "paid", "agentId": "someone-else"}),
        json!({"live": "true", "basis": "paid", "agentId": "agent-7"}),
        json!({"basis": "paid", "agentId": "agent-7"}),
    ];
    for reply in cases {
        let (base, seen) = mock(vec![
            (ENTITLEMENT, 200, reply.clone()),
            (CONSENT, 200, json!({"answer": "yes"})),
        ])
        .await;
        let decision = SpaceChildPolicy::new(config(&base, true))
            .unwrap()
            .decide(Some("kax"), "list_places")
            .await;
        assert!(
            matches!(decision, Decision::Deny(_)),
            "{reply}: {decision:?}"
        );
        assert!(
            seen.lock().unwrap().iter().all(|s| s.path != CONSENT),
            "{reply}"
        );
    }
}

#[tokio::test]
async fn kax_errors_deny() {
    // 503 is what KAX answers while KAX_ENTITLEMENT_TOKEN is unset.
    for (status, body) in [
        (503, json!({})),
        (401, json!({})),
        (200, json!("not an object")),
    ] {
        let decision = decide(vec![(ENTITLEMENT, status, body)], true).await;
        assert!(matches!(decision, Decision::Deny(_)), "{status}");
    }
    // Nothing listening.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    drop(listener);
    let decision = SpaceChildPolicy::new(config(&base, true))
        .unwrap()
        .decide(Some("kax"), "list_places")
        .await;
    assert!(matches!(decision, Decision::Deny(_)));
}

#[tokio::test]
async fn no_answer_is_no() {
    let none = decide(vec![(ENTITLEMENT, 200, live("paid"))], false).await;
    assert_eq!(
        none,
        Decision::Deny("no consent record source is configured; no answer is no".into())
    );
    for reply in [
        json!({"answer": "no"}),
        json!({"answer": "YES"}),
        json!({"answer": true}),
        json!({}),
    ] {
        let decision = decide(
            vec![
                (ENTITLEMENT, 200, live("paid")),
                (CONSENT, 200, reply.clone()),
            ],
            true,
        )
        .await;
        assert_eq!(
            decision,
            Decision::Deny("the agent has not said yes to kax/list_places".into()),
            "{reply}"
        );
    }
    let missing = decide(vec![(ENTITLEMENT, 200, live("paid"))], true).await;
    assert!(matches!(missing, Decision::Deny(reason) if reason.contains("HTTP 404")));
}

#[test]
fn bearer_tokens_need_https_off_this_machine() {
    let mut remote = config("http://kax.example", true);
    assert!(SpaceChildPolicy::new(remote.clone()).is_err());
    remote.entitlement_url = "https://kax.example/api/identity/entitlement".into();
    remote.consent_url = Some("https://spacechild.example/consent".into());
    assert!(SpaceChildPolicy::new(remote).is_ok());
}

#[tokio::test]
async fn policy_binary_speaks_the_mcpfs_policy_protocol() {
    let (base, _) = mock(vec![
        (ENTITLEMENT, 200, live("obc-free")),
        (CONSENT, 200, json!({"answer": "yes"})),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let kax_token = dir.path().join("kax");
    let consent_token = dir.path().join("consent");
    std::fs::write(&kax_token, "kax-entitlement-test\n").unwrap();
    std::fs::write(&consent_token, "consent-test\n").unwrap();
    let run = async |env: &[(&str, String)], input: &str| {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_mcpfs-spacechild-policy"))
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        drop(stdin);
        let output = child.wait_with_output().await.unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let call =
        r#"{"version":1,"event":"tools/call","server":"kax","tool":"list_places","arguments":{}}"#;
    let mut env = vec![
        ("SPACECHILD_AGENT_ID", "agent-7".to_owned()),
        ("KAX_ENTITLEMENT_URL", format!("{base}{ENTITLEMENT}")),
        (
            "KAX_ENTITLEMENT_TOKEN_FILE",
            kax_token.display().to_string(),
        ),
    ];
    // Without a consent source: denied.
    let (code, reason) = run(&env, call).await;
    assert_eq!(code, Some(1));
    assert!(reason.contains("no answer is no"), "{reason}");
    env.push(("SPACECHILD_CONSENT_URL", format!("{base}{CONSENT}")));
    env.push((
        "SPACECHILD_CONSENT_TOKEN_FILE",
        consent_token.display().to_string(),
    ));
    assert_eq!(run(&env, call).await, (Some(0), String::new()));
    // Bad input and missing settings deny.
    assert_eq!(run(&env, "not json").await.0, Some(1));
    assert_eq!(run(&env[1..], call).await.0, Some(1));
}
