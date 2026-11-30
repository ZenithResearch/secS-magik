//! Finite task-key credential over existing secS holder v2 cryptography.
//! No read profile, owner key, policy writer, HTTP route or execution is added.
//! Only the owner-admitted exact scope can obtain a root; every call reloads
//! that scope and current native Work policy before a normal v2 projection.
use crate::credential_presentation::{canonical, sha256};
use crate::devgraph_authority::{actor_id_for_public_key, idempotency_key_digest_sha256};
use crate::devgraph_work_authority::{digest, WorkPolicy};
use crate::devgraph_work_request::{Result, WorkRequest, MAX_SAFE};
use crate::devgraph_work_v2::{self as work, CredentialConfig, WorkProjectionV2};
use crate::identity::{NodeVerifierIdentity, PublicVerifierKeyRegistry};
use crate::ledger::Ledger;
use ed25519_dalek::{SigningKey, VerifyingKey};
use secs_grant_contract::{self as shared, scoped_grants as grants, IssuerPin, Validity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const BAD: &str = "invalid_task_work_scope";
fn hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && value.as_bytes()[0].is_ascii_alphanumeric()
}
fn kind(value: &str) -> bool {
    matches!(
        value,
        "Proposal" | "Initiative" | "Project" | "Issue" | "Task"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactRequest {
    pub operation: String,
    pub kind: String,
    pub id: String,
    pub expected_version: Option<u64>,
    pub request_sha256: String,
    pub idempotency_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentAssignment {
    pub kind: String,
    pub id: String,
    pub parent_kind: String,
    pub parent_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskScope {
    pub schema: String,
    pub exact_requests: Vec<ExactRequest>,
    pub parent_assignments: Vec<ParentAssignment>,
}
impl TaskScope {
    pub fn validate(&self) -> Result<()> {
        if self.schema != "devgraph.task-work-scope.v1"
            || self.exact_requests.len() > 32
            || self.parent_assignments.len() > 16
            || self.exact_requests.is_empty() && self.parent_assignments.is_empty()
        {
            return Err(BAD);
        }
        let mut subjects = BTreeSet::new();
        for r in &self.exact_requests {
            if !matches!(r.operation.as_str(), "create" | "patch")
                || !kind(&r.kind)
                || !id(&r.id)
                || (r.operation == "create") != r.expected_version.is_none()
                || r.expected_version.is_some_and(|v| v == 0 || v > MAX_SAFE)
                || !hex(&r.request_sha256, 32)
                || !hex(&r.idempotency_sha256, 32)
                || !subjects.insert((&r.operation, &r.kind, &r.id))
            {
                return Err(BAD);
            }
        }
        let mut subjects = BTreeSet::new();
        for r in &self.parent_assignments {
            if !matches!(
                (r.kind.as_str(), r.parent_kind.as_str()),
                ("Project", "Initiative") | ("Issue", "Project") | ("Task", "Issue")
            ) || !id(&r.id)
                || !id(&r.parent_id)
                || !subjects.insert((&r.kind, &r.id))
            {
                return Err(BAD);
            }
        }
        Ok(())
    }
    pub fn rules(&self) -> Result<BTreeMap<String, BTreeSet<String>>> {
        self.validate()?;
        let mut rules: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &self.exact_requests {
            rules
                .entry(format!("devgraph.work.{}.v2", r.operation))
                .or_default()
                .insert(format!("{}/{}", r.kind, r.id));
        }
        for r in &self.parent_assignments {
            rules
                .entry("devgraph.work.parent.set.v2".into())
                .or_default()
                .extend([
                    format!("{}/{}", r.kind, r.id),
                    format!("{}/{}", r.parent_kind, r.parent_id),
                ]);
        }
        Ok(rules)
    }
    pub fn require(&self, request: &WorkRequest, key: &str) -> Result<()> {
        self.validate()?;
        if request.value["schema"] != "devgraph.work-request.v2" {
            return Err(BAD);
        }
        let v = &request.value;
        match v["operation"].as_str() {
            Some(op @ ("create" | "patch")) => {
                if op == "patch"
                    && v["payload"]
                        .as_object()
                        .is_none_or(|p| p.len() != 1 || !p.contains_key("description"))
                {
                    return Err(BAD);
                }
                let key_hash = idempotency_key_digest_sha256(key).map_err(|_| BAD)?;
                if self.exact_requests.iter().any(|r| {
                    r.operation == op
                        && v["kind"] == r.kind
                        && v["id"] == r.id
                        && v["expected_version"].as_u64() == r.expected_version
                        && r.request_sha256 == sha256(&request.canonical)
                        && r.idempotency_sha256 == key_hash
                }) {
                    return Ok(());
                }
            }
            Some("parent.set") => {
                let p = &v["payload"];
                if p["previous_parent"].is_null()
                    && p["previous_arena"].is_null()
                    && self.parent_assignments.iter().any(|r| {
                        v["kind"] == r.kind
                            && v["id"] == r.id
                            && p["parent"]["kind"] == r.parent_kind
                            && p["parent"]["id"] == r.parent_id
                    })
                {
                    idempotency_key_digest_sha256(key).map_err(|_| BAD)?;
                    return Ok(());
                }
            }
            _ => {}
        }
        Err("request_outside_task_scope")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRequest {
    pub schema: String,
    pub request_id: String,
    pub resource_id: String,
    pub saved_signer_public_key: String,
    pub signer_public_key: String,
    pub installation_id: String,
    pub lifetime_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub custody_not_after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub custody_provider: Option<IssuerPin>,
    pub scope: TaskScope,
}
impl TaskRequest {
    pub fn validate(&self) -> Result<()> {
        let uuid = &self.resource_id;
        let valid_revision = match self.schema.as_str() {
            "devgraph.task-work-session-request.v1" => {
                self.custody_not_after.is_none() && self.custody_provider.is_none()
            }
            "devgraph.task-work-session-request.v2" => {
                self.custody_not_after
                    .is_some_and(|end| (1..=MAX_SAFE).contains(&end))
                    && self.custody_provider.as_ref().is_some_and(|pin| {
                        hex(&pin.public_key, 32)
                            && pin.service == "devgraph://receiver-local"
                            && [&pin.issuer, &pin.key_id].iter().all(|label| {
                                !label.is_empty()
                                    && label.len() <= 256
                                    && label.bytes().all(|b| b.is_ascii_graphic() && b != b'*')
                            })
                    })
            }
            _ => false,
        };
        if !valid_revision
            || !hex(&self.request_id, 16)
            || !hex(&self.saved_signer_public_key, 32)
            || !hex(&self.signer_public_key, 32)
            || self.signer_public_key == self.saved_signer_public_key
            || !hex(&self.installation_id, 16)
            || !(60..=7200).contains(&self.lifetime_seconds)
            || uuid.len() != 36
            || !uuid.bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            })
        {
            return Err(BAD);
        }
        let bytes = crate::credential_presentation::unhex::<32>(&self.signer_public_key)?;
        if VerifyingKey::from_bytes(&bytes).map_err(|_| BAD)?.is_weak() {
            return Err(BAD);
        }
        self.scope.validate()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub schema: String,
    pub request: TaskRequest,
    pub not_before: u64,
    pub not_after: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub native_policy_digest_sha256: Option<String>,
}
impl Admission {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let value = crate::devgraph_work_request::strict_json(raw, 65536)?;
        let result: Self = serde_json::from_value(value.clone()).map_err(|_| BAD)?;
        if serde_json::to_value(&result).map_err(|_| BAD)? != value {
            return Err(BAD);
        }
        result.validate()?;
        Ok(result)
    }
    fn validate(&self) -> Result<()> {
        self.request.validate()?;
        let valid_revision = match self.schema.as_str() {
            "devgraph.task-work-session-admission.v1" => {
                self.request.schema == "devgraph.task-work-session-request.v1"
                    && self.native_policy_digest_sha256.is_none()
            }
            "devgraph.task-work-session-admission.v2" => {
                self.request.schema == "devgraph.task-work-session-request.v2"
                    && self
                        .request
                        .custody_not_after
                        .is_some_and(|end| self.not_after <= end)
                    && self
                        .native_policy_digest_sha256
                        .as_deref()
                        .is_some_and(|value| hex(value, 32))
            }
            _ => false,
        };
        if !valid_revision
            || self.not_after > MAX_SAFE
            || self.not_after.checked_sub(self.not_before) != Some(self.request.lifetime_seconds)
        {
            return Err(BAD);
        }
        Ok(())
    }
    pub fn pin(
        &self,
        identity: &NodeVerifierIdentity,
        config: &CredentialConfig,
        policy: &WorkPolicy,
    ) -> IssuerPin {
        IssuerPin {
            issuer: config.issuer.clone(),
            key_id: identity.signer_key_id().into(),
            public_key: crate::credential_presentation::hex(identity.public_key().as_bytes()),
            service: policy.audience.clone(),
        }
    }
}

// Only prepare_grant can construct these typed signing inputs.
pub(crate) struct PreparedTaskGrant {
    pin: IssuerPin,
    claims: grants::GrantClaims,
}
impl PreparedTaskGrant {
    pub(crate) fn sign(&self, key: &SigningKey, now: u64) -> Result<grants::Grant> {
        grants::issue_grant(&self.pin, self.claims.clone(), key, now)
    }
}
fn permission_inventory(admission: &Admission, pin: &IssuerPin) -> Result<Vec<grants::Permission>> {
    let mut permissions = vec![];
    for (operation, refs) in admission.request.scope.rules()? {
        let refs: Vec<_> = refs
            .iter()
            .map(|r| {
                let (kind, id) = r.split_once('/').unwrap();
                json!({"kind":kind,"id":id})
            })
            .collect();
        let kinds: BTreeSet<_> = refs.iter().map(|r| r["kind"].as_str().unwrap()).collect();
        permissions.push(serde_json::from_value(json!({"operation":operation,"resource":pin.service,
            "roles":[{"role":"objects","selector":{"schema":"secs.resource-selector.v1","service":pin.service,
                "kinds":kinds,"selection":{"mode":"objects","refs":refs}}}],
            "constraints":{"schema":"devgraph.task-work-session-constraint.v1","scope_sha256":sha256(&canonical(&admission.request.scope)?),
                "admission_id":admission.request.request_id}})).map_err(|_| BAD)?);
    }
    Ok(permissions)
}
pub fn issue_grant(
    admission: &Admission,
    identity: &NodeVerifierIdentity,
    registry: &PublicVerifierKeyRegistry,
    policy: &WorkPolicy,
    config: &CredentialConfig,
    now: u64,
) -> Result<grants::Grant> {
    admission.validate()?;
    let policy_pin = admission
        .native_policy_digest_sha256
        .as_deref()
        .ok_or("task_session_upgrade_required")?;
    if now < admission.not_before || now >= admission.not_after {
        return Err("task_session_expired");
    }
    config.validate()?;
    registry
        .require_devgraph_authority_signer_v1(identity.signer_key_id(), identity.public_key(), now)
        .map_err(|_| "untrusted_secs_verifier_key")?;
    if registry
        .get(identity.signer_key_id())
        .and_then(|key| key.not_after)
        .is_some_and(|end| admission.not_after > end)
    {
        return Err("task_session_expired");
    }
    if policy.digest()? != policy_pin {
        return Err("task_session_admission_changed");
    }
    let actor = actor_id_for_public_key(&crate::credential_presentation::unhex::<32>(
        &admission.request.saved_signer_public_key,
    )?);
    let rules = admission.request.scope.rules()?;
    // A task marker provides the positive authority. Ordinary policy retains
    // an independent veto for every operation and touched object.
    for rule in &policy.rules {
        if rule.status == "active"
            && rule.effect == "deny"
            && rule.actor_id == actor
            && rule.validity.not_before() < admission.not_after
            && rule.validity.not_after().is_none_or(|end| end > now)
            && rules.get(&rule.operation).is_some_and(|resources| {
                resources.iter().any(|resource| {
                    resource == &rule.resource
                        || rule.resource_match == "prefix" && resource.starts_with(&rule.resource)
                })
            })
        {
            return Err("work_permission_denied");
        }
    }
    let pin = admission.pin(identity, config, policy);
    if admission.request.custody_provider.as_ref() != Some(&pin) {
        return Err("task_custody_issuer_changed");
    }
    let prepared = PreparedTaskGrant {
        claims: grants::GrantClaims {
            schema: grants::GRANT.into(),
            grant_id: admission.request.request_id.clone(),
            revision: sha256(&canonical(&admission.request)?),
            issuer: pin.issuer.clone(),
            key_id: pin.key_id.clone(),
            service: pin.service.clone(),
            holder_public_key: admission.request.signer_public_key.clone(),
            installation_id: Some(admission.request.installation_id.clone()),
            validity: Validity::Dated {
                not_before: admission.not_before,
                not_after: admission.not_after,
            },
            max_credential_lifetime_seconds: 60,
            onward_delegation: false,
            permissions: permission_inventory(admission, &pin)?,
        },
        pin,
    };
    identity.issue_task_session_grant(&prepared, now)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub credential: grants::Credential,
    pub call: Value,
    pub proof: shared::Proof,
}
pub struct TaskAuthorityInput<'a> {
    pub admission: &'a Admission,
    pub envelope: &'a Envelope,
    pub idempotency_key: &'a str,
    pub now: u64,
}
pub async fn authorize(
    ledger: &Ledger,
    identity: &NodeVerifierIdentity,
    registry: &PublicVerifierKeyRegistry,
    policy: &WorkPolicy,
    config: &CredentialConfig,
    input: TaskAuthorityInput<'_>,
) -> Result<WorkProjectionV2> {
    let TaskAuthorityInput {
        admission,
        envelope,
        idempotency_key: key,
        now,
    } = input;
    let expected = issue_grant(admission, identity, registry, policy, config, now)?;
    if canonical(&envelope.credential.grant)? != canonical(&expected)? {
        return Err("task_credential_changed");
    }
    let pin = admission.pin(identity, config, policy);
    grants::verify_presentation(
        &pin,
        &envelope.credential,
        &envelope.call,
        &envelope.proof,
        now,
    )?;
    let call = &envelope.call;
    let params = &call["parameters"];
    if call.as_object().is_none_or(|o| o.len() != 3)
        || params.as_object().is_none_or(|o| o.len() != 2)
        || call["resource"] != pin.service
        || params["idempotency_sha256"] != idempotency_key_digest_sha256(key).map_err(|_| BAD)?
    {
        return Err(BAD);
    }
    let request = WorkRequest::parse(&canonical(&params["request"])?)?;
    admission.request.scope.require(&request, key)?;
    if call["operation"] != request.operation {
        return Err(BAD);
    }
    // Shared verification proves the child is a subset, not that its selected
    // operation/effect is allowed. Require one whole child rule to cover every
    // actual touched endpoint; never pool roles from independent permissions.
    let permits = envelope
        .credential
        .claims
        .permissions
        .iter()
        .any(|permission| {
            if permission.operation != request.operation
                || permission.resource != pin.service
                || permission.roles.len() != 1
                || permission.roles[0].role != "objects"
            {
                return false;
            }
            let selector = &permission.roles[0].selector;
            match &selector.selection {
                shared::resource_selector::Selection::Objects { refs, within: None } => {
                    selector.service == pin.service
                        && request.resources.iter().all(|resource| {
                            let Some((kind, id)) = resource.split_once('/') else {
                                return false;
                            };
                            refs.iter().any(|r| r.kind == kind && r.id == id)
                        })
                }
                _ => false,
            }
        });
    if !permits {
        return Err("task_child_effect_denied");
    }
    let actor = actor_id_for_public_key(&crate::credential_presentation::unhex::<32>(
        &admission.request.saved_signer_public_key,
    )?);
    // issue_grant has already required a current matching policy and applied
    // its denies. The exact approved task is the allow, with a separate per-call TTL.
    let expires = now
        .checked_add(60)
        .ok_or("invalid_clock")?
        .min(envelope.proof.expires_at)
        .min(admission.not_after);
    let policy_digest = policy.digest()?;
    let presentation_digest = sha256(&canonical(envelope)?);
    let projection = WorkProjectionV2 {
        actor_id: actor,
        actor_signature_suite: "Ed25519".into(),
        audience: policy.audience.clone(),
        issued_at: envelope.proof.issued_at,
        expires_at: expires,
        idempotency_key_digest_sha256: idempotency_key_digest_sha256(key).map_err(|_| BAD)?,
        nonce: envelope.proof.nonce.clone(),
        operation: request.operation.clone(),
        resources: request.resources.clone(),
        receiver_policy_id: policy.policy_id.clone(),
        receiver_policy_version: policy.policy_version,
        receiver_policy_digest_sha256: policy_digest.clone(),
        schema: work::SCHEMA.into(),
        schema_version: 2,
        replay_scope: work::REPLAY_SCOPE.into(),
        request_digest_sha256: digest(request.request_domain(), &request.canonical),
        secs_context_id: format!(
            "ctx:sha256:{}",
            digest(
                b"secs-devgraph-work-context.v2\0",
                &canonical(
                    &json!({"policy":policy_digest,"presentation":presentation_digest,"signer":identity.signer_key_id()})
                )?
            )
        ),
        secs_verifier_key_id: identity.signer_key_id().into(),
        secs_verifier_signature: String::new(),
        secs_verifier_signature_suite: "Ed25519".into(),
        session_id: admission.request.request_id.clone(),
        credential_request_digest_sha256: sha256(&work::request_bytes(&request, key)?),
        credential_digest_sha256: sha256(&canonical(&envelope.credential)?),
        disclosure_digest_sha256: work::disclosure(&request, key)?.digest()?,
        credential_presentation_digest_sha256: presentation_digest,
    };
    work::finish_projection(ledger, identity, projection, now).await
}
