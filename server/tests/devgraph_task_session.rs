use ed25519_dalek::SigningKey;
use secs_grant_contract::{self as shared, scoped_grants as grants};
use serde_json::{json, Value};
use server::credential_presentation::{canonical, sha256, Caller};
use server::devgraph_authority::{actor_id_for_public_key, idempotency_key_digest_sha256};
use server::devgraph_task_session::{self as task, Admission, Envelope, TaskRequest};
use server::devgraph_work_authority::{WorkPolicy, WorkRule};
use server::devgraph_work_request::WorkRequest;
use server::devgraph_work_v2::CredentialConfig;
use server::identity::{
    load_node_verifier_identity, NodeVerifierIdentity, PublicVerifierKeyRegistry,
    VerifierIdentityConfig,
};
use server::ledger::Ledger;
use server::runtime_mode::RuntimeMode;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
const NOW: u64 = 2_000_000_000;
const KEY: &str = "disposable-idempotency-0123456789";
#[test]
fn unified_json_features_preserve_shared_grant_canonical_bytes() {
    // The server's all-features CI enables preserve_order/arbitrary_precision
    // transitively on the shared contract. This must not panic or alter hashes.
    let value: Value = serde_json::from_str(r#"{"z":2,"a":{"time":1795900933}}"#).unwrap();
    assert_eq!(
        shared::canonical(&value).unwrap(),
        br#"{"a":{"time":1795900933},"z":2}"#,
    );
}
fn identity() -> NodeVerifierIdentity {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("synthetic-key");
    std::fs::write(&path, "2b".repeat(32)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    load_node_verifier_identity(&VerifierIdentityConfig {
        runtime_mode: RuntimeMode::ProductionVerified,
        verifier_key_path: Some(path),
        verifier_key_id: Some("task-test-secs".into()),
    })
    .unwrap()
}
fn setup() -> (
    Admission,
    NodeVerifierIdentity,
    PublicVerifierKeyRegistry,
    WorkPolicy,
    CredentialConfig,
) {
    let raw = include_bytes!("../../fixtures/task-work-session-request-v1.json");
    let request: TaskRequest = serde_json::from_slice(raw).unwrap();
    assert_eq!(
        canonical(&request).unwrap(),
        raw.strip_suffix(b"\n").unwrap()
    );
    let a = Admission {
        schema: "devgraph.task-work-session-admission.v1".into(),
        request,
        not_before: NOW - 1,
        not_after: NOW + 3599,
    };
    assert!(Admission::parse(&canonical(&a).unwrap()).is_ok());
    let issuer = identity();
    let registry = PublicVerifierKeyRegistry::from_keys([issuer.public_verifier_key()]);
    let actor = actor_id_for_public_key(
        &server::credential_presentation::unhex::<32>(&a.request.saved_signer_public_key).unwrap(),
    );
    let mut rules = vec![];
    for (operation, resources) in a.request.scope.rules().unwrap() {
        for resource in resources {
            rules.push(WorkRule {
                actor_id: actor.clone(),
                effect: "allow".into(),
                validity: server::grant_validity::GrantValidity::dated(NOW - 1, NOW + 3599)
                    .unwrap(),
                operation: operation.clone(),
                resource,
                resource_match: "exact".into(),
                status: "active".into(),
            });
        }
    }
    let policy = WorkPolicy {
        audience: "devgraph://receiver-local".into(),
        policy_id: "task-fixture".into(),
        policy_version: 9,
        schema: "secs-devgraph-work-policy.v2".into(),
        schema_version: 2,
        rules,
    };
    let cfg = CredentialConfig {
        schema: "secs-devgraph-credential-config.v2".into(),
        schema_version: 2,
        issuer: "secs://devgraph-work".into(),
        callers: vec![Caller {
            kind: "terminal".into(),
            id: "task-fixture".into(),
        }],
    };
    (a, issuer, registry, policy, cfg)
}
fn request(description: &str) -> WorkRequest {
    WorkRequest::parse(&canonical(&json!({"schema":"devgraph.work-request.v2","operation":"patch","kind":"Issue","id":"sample-issue","expected_version":7,"payload":{"description":description}})).unwrap()).unwrap()
}
async fn ledger() -> Ledger {
    Ledger::new(
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().in_memory(true))
            .await
            .unwrap(),
    )
}
fn envelope(
    a: &Admission,
    issuer: &NodeVerifierIdentity,
    registry: &PublicVerifierKeyRegistry,
    p: &WorkPolicy,
    c: &CredentialConfig,
    request: &WorkRequest,
    key: &str,
) -> Envelope {
    let root = task::issue_grant(a, issuer, registry, p, c, NOW).unwrap();
    let pin = a.pin(issuer, c, p);
    let holder = SigningKey::from_bytes(&[37; 32]);
    let credential = grants::derive_credential(
        &pin,
        root.clone(),
        root.claims.permissions.clone(),
        Some(a.request.installation_id.clone()),
        "ab".repeat(16),
        NOW,
        NOW + 60,
        &holder,
    )
    .unwrap();
    let call = json!({"operation":request.operation,"resource":p.audience,"parameters":{"request":request.value,"idempotency_sha256":idempotency_key_digest_sha256(key).unwrap()}});
    let proof = grants::present(&pin, &credential, &call, "cd".repeat(16), NOW, &holder).unwrap();
    Envelope {
        credential,
        call,
        proof,
    }
}

#[tokio::test]
async fn task_key_executes_with_saved_principal_and_replay_stays_exact() {
    let (a, i, r, p, c) = setup();
    let request = request("Reviewed");
    let e = envelope(&a, &i, &r, &p, &c, &request, KEY);
    let l = ledger().await;
    let first = task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW,
        },
    )
    .await
    .unwrap();
    let second = task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW + 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(canonical(&first).unwrap(), canonical(&second).unwrap());
    assert_eq!(
        first.actor_id,
        actor_id_for_public_key(
            &server::credential_presentation::unhex::<32>(&a.request.saved_signer_public_key)
                .unwrap()
        )
    );
    assert_eq!(first.session_id, a.request.request_id);
    assert_eq!(first.resources, vec!["Issue/sample-issue"]);
    assert_eq!(
        first.credential_request_digest_sha256,
        sha256(&server::devgraph_work_v2::request_bytes(&request, KEY).unwrap())
    );
    assert!(first.expires_at <= NOW + 60);
    assert!(task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW + 61
        }
    )
    .await
    .is_err());
}

#[tokio::test]
async fn valid_crypto_cannot_change_reviewed_content_key_or_parent_intention() {
    let (a, i, r, p, c) = setup();
    let l = ledger().await;
    for (req, key) in [
        (request("Changed"), KEY),
        (request("Reviewed"), "different-idempotency-0123456789"),
    ] {
        let e = envelope(&a, &i, &r, &p, &c, &req, key);
        assert!(task::authorize(
            &l,
            &i,
            &r,
            &p,
            &c,
            task::TaskAuthorityInput {
                admission: &a,
                envelope: &e,
                idempotency_key: key,
                now: NOW
            }
        )
        .await
        .is_err());
    }
    let mut raw = request("Reviewed").value;
    raw["operation"] = json!("parent.set");
    raw["id"] = json!("new-issue");
    raw["expected_version"] = json!(1);
    raw["payload"] = json!({"previous_parent":null,"parent":{"kind":"Project","id":"project-a","expected_version":21}});
    let req = WorkRequest::parse(&canonical(&raw).unwrap()).unwrap();
    let e = envelope(&a, &i, &r, &p, &c, &req, KEY);
    let projection = task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        projection.resources,
        vec!["Issue/new-issue", "Project/project-a"]
    );
    raw["payload"]["parent"]["id"] = json!("wrong-parent");
    let req = WorkRequest::parse(&canonical(&raw).unwrap()).unwrap();
    let e = envelope(&a, &i, &r, &p, &c, &req, KEY);
    assert!(task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW
        }
    )
    .await
    .is_err());
}

#[tokio::test]
async fn current_denies_expiry_and_scope_changes_override_existing_credential() {
    let (a, i, r, mut p, c) = setup();
    let e = envelope(&a, &i, &r, &p, &c, &request("Reviewed"), KEY);
    let l = ledger().await;
    let root = task::issue_grant(&a, &i, &r, &p, &c, NOW).unwrap();
    assert_eq!(
        canonical(&root).unwrap(),
        canonical(&task::issue_grant(&a, &i, &r, &p, &c, NOW + 10).unwrap()).unwrap()
    );
    assert!(task::issue_grant(&a, &i, &r, &p, &c, a.not_after).is_err());
    let mut deny = p.rules[0].clone();
    deny.effect = "deny".into();
    p.rules.push(deny);
    p.policy_version += 1;
    assert!(task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW
        }
    )
    .await
    .is_err());
    p.rules.pop();
    p.policy_version += 1;
    let mut changed = a.clone();
    changed.request.scope.exact_requests[0].request_sha256 = "ff".repeat(32);
    assert!(task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &changed,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW
        }
    )
    .await
    .is_err());
}

#[tokio::test]
async fn child_attenuation_cannot_borrow_an_operation_from_its_parent() {
    let (a, i, r, p, c) = setup();
    let req = request("Reviewed");
    let mut e = envelope(&a, &i, &r, &p, &c, &req, KEY);
    let root = e.credential.grant.clone();
    let holder = SigningKey::from_bytes(&[37; 32]);
    let pin = a.pin(&i, &c, &p);
    let permissions = root
        .claims
        .permissions
        .iter()
        .filter(|permission| permission.operation == "devgraph.work.parent.set.v2")
        .cloned()
        .collect();
    e.credential = grants::derive_credential(
        &pin,
        root,
        permissions,
        Some(a.request.installation_id.clone()),
        "ef".repeat(16),
        NOW,
        NOW + 60,
        &holder,
    )
    .unwrap();
    e.proof = grants::present(&pin, &e.credential, &e.call, "67".repeat(16), NOW, &holder).unwrap();
    let l = ledger().await;
    assert!(task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW
        }
    )
    .await
    .is_err());
}

#[tokio::test]
async fn receiver_vector_uses_standard_work_v2_without_a_new_receiver_mode() {
    let (mut a, i, r, mut p, c) = setup();
    let req=WorkRequest::parse(&canonical(&json!({"schema":"devgraph.work-request.v2","operation":"create","kind":"Issue","id":"task-session-fixture","expected_version":null,
        "payload":{"id":"task-session-fixture","title":"Task session fixture"}})).unwrap()).unwrap();
    a.request.scope.exact_requests = vec![task::ExactRequest {
        operation: "create".into(),
        kind: "Issue".into(),
        id: "task-session-fixture".into(),
        expected_version: None,
        request_sha256: sha256(&req.canonical),
        idempotency_sha256: idempotency_key_digest_sha256(KEY).unwrap(),
    }];
    a.request.scope.parent_assignments.clear();
    p.rules = vec![WorkRule {
        actor_id: actor_id_for_public_key(
            &server::credential_presentation::unhex::<32>(&a.request.saved_signer_public_key)
                .unwrap(),
        ),
        effect: "allow".into(),
        validity: server::grant_validity::GrantValidity::dated(NOW - 1, NOW + 3599).unwrap(),
        operation: req.operation.clone(),
        resource: "Issue/task-session-fixture".into(),
        resource_match: "exact".into(),
        status: "active".into(),
    }];
    let e = envelope(&a, &i, &r, &p, &c, &req, KEY);
    let l = ledger().await;
    let projection = task::authorize(
        &l,
        &i,
        &r,
        &p,
        &c,
        task::TaskAuthorityInput {
            admission: &a,
            envelope: &e,
            idempotency_key: KEY,
            now: NOW,
        },
    )
    .await
    .unwrap();
    let vector = json!({"schema":"devgraph.task-work-receiver-fixture.v1","request":req.value,"idempotency_key":KEY,"projection":projection,
        "issuer_public_key":server::credential_presentation::hex(i.public_key().as_bytes()),"policy":p,"now":NOW});
    let raw = canonical(&vector).unwrap();
    if let Ok(output) = std::env::var("TASK_RECEIVER_FIXTURE_OUTPUT") {
        std::fs::write(output, &raw).unwrap();
    }
    let expected = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/task-work-receiver-v1.json");
    assert_eq!(raw, std::fs::read(expected).unwrap());
}

#[test]
fn no_admission_no_credential_and_closed_scope_roundtrip() {
    let (a, i, r, mut p, c) = setup();
    p.rules.clear();
    assert!(task::issue_grant(&a, &i, &r, &p, &c, NOW).is_err());
    let raw = serde_json::to_value(&a).unwrap();
    for key in ["approval", "credential", "key_file", "target_url"] {
        let mut changed = raw.clone();
        changed["request"][key] = json!(true);
        assert!(Admission::parse(&canonical(&changed).unwrap()).is_err());
    }
    let mut omitted: Value = raw.clone();
    omitted["request"]["scope"]
        .as_object_mut()
        .unwrap()
        .remove("parent_assignments");
    assert!(Admission::parse(&canonical(&omitted).unwrap()).is_err());
    let mut invalid = raw;
    invalid["request"]["lifetime_seconds"] = json!(7201);
    assert!(Admission::parse(&canonical(&invalid).unwrap()).is_err());
    let _ = std::mem::size_of::<shared::Proof>();
}

#[tokio::test]
#[ignore = "requires an explicitly pinned native custody helper; uses new disposable issuer only"]
async fn actual_native_custody_installs_root_and_signs_only_finite_task_calls() {
    use std::io::{BufRead, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let binary =
        std::env::var("TASK_SESSION_TEST_CUSTODY_BINARY").expect("explicit native helper required");
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let (mut a, i, r, mut p, c) = setup();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    a.not_before = now - 1;
    a.request.lifetime_seconds = 7200;
    a.not_after = now + 7199;
    for rule in &mut p.rules {
        rule.validity = server::grant_validity::GrantValidity::dated(now - 1, now + 7199).unwrap();
    }
    let pin = a.pin(&i, &c, &p);
    let profile = dir.join("profile.json");
    std::fs::write(&profile,canonical(&json!({"schema":"castalia.session-agent-profile.v1","provider":pin,
        "receiver":{"issuer":pin.issuer,"key_id":pin.key_id,"public_key":pin.public_key,"receiver":"https://fixture.invalid","audience":"devgraph"},
        "maximum_session_seconds":7800})).unwrap()).unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut child = Command::new(binary)
        .args(["--profile-file", profile.to_str().unwrap()])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    {
        let mut seq = 0;
        let mut command = |body: Value| {
            seq += 1;
            let raw=canonical(&json!({"schema":"castalia.session-agent-command.v1","request_id":format!("{seq:032x}"),"body":body})).unwrap();
            input.write_all(&raw).unwrap();
            input.write_all(b"\n").unwrap();
            input.flush().unwrap();
            let mut line = String::new();
            output.read_line(&mut line).unwrap();
            serde_json::from_str::<Value>(&line).unwrap()
        };
        let created = command(json!({"operation":"create_session","expires_at":now+7800}));
        assert_eq!(created["ok"], true);
        let public = &created["value"];
        a.request.signer_public_key = public["holder_public_key"].as_str().unwrap().into();
        a.request.installation_id = public["installation_id"].as_str().unwrap().into();
        let handle = &public["session_handle"];
        let grant = task::issue_grant(&a, &i, &r, &p, &c, now).unwrap();
        let installed = command(
            json!({"operation":"install_grant","session_handle":handle,"grant":grant,
        "reviewed_expiry":a.not_after,"reviewed_permissions":grant.claims.permissions}),
        );
        assert_eq!(
            installed["ok"], true,
            "the selected helper must support the exact scoped-root format"
        );
        let req = request("Reviewed");
        let call = json!({"operation":req.operation,"resource":p.audience,
        "parameters":{"request":req.value,"idempotency_sha256":idempotency_key_digest_sha256(KEY).unwrap()}});
        let presented =
            command(json!({"operation":"present_call","session_handle":handle,"call":call}));
        assert_eq!(presented["ok"], true);
        let e: Envelope = serde_json::from_value(presented["value"].clone()).unwrap();
        let l = ledger().await;
        let proof = task::authorize(
            &l,
            &i,
            &r,
            &p,
            &c,
            task::TaskAuthorityInput {
                admission: &a,
                envelope: &e,
                idempotency_key: KEY,
                now,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            proof.actor_id,
            actor_id_for_public_key(
                &server::credential_presentation::unhex::<32>(&a.request.saved_signer_public_key)
                    .unwrap()
            )
        );
        let denied = command(
            json!({"operation":"present_call","session_handle":handle,"call":{"operation":"devgraph.work.archive.v2","resource":p.audience,"parameters":{}}}),
        );
        assert_eq!(denied["ok"], false);
        let denied = command(json!({"operation":"export_key","session_handle":handle}));
        assert_eq!(denied["ok"], false);
        let closed = command(json!({"operation":"close_session","session_handle":handle}));
        assert_eq!(closed["ok"], true);
        let denied =
            command(json!({"operation":"present_call","session_handle":handle,"call":call}));
        assert_eq!(denied["ok"], false);
    }
    drop(input);
    child.wait().unwrap();
}
