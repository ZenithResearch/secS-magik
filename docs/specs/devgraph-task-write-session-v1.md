# Devgraph finite task write session candidate

Status: additive local native candidate, not production/deployment evidence.
This uses existing `secs.holder-grant.v2` cryptography, not a changed Packet,
read-session or Work v2 projection format. It does not authorize a service by
being installed. The owner still approves the whole task in native Transfer.

Devgraph owns the closed task scope and owner admission protocol. Current
review `devgraph.task-work-session-request.v2` binds task and resource IDs,
the saved signer, the temporary public key and installation, 60–7,200 seconds,
exact request and idempotency hashes, direct parent intentions and the native
custody deadline. Marker `devgraph.task-work-session-admission.v2` records
`not_before`, `not_after` and the unchanged native policy digest. It supplies
the temporary key's positive authority independently of ordinary signer rules.
Legacy v1 request and marker readers remain available for original evidence.
Legacy markers cannot issue a current task credential.

`secs-devgraph-work-v2 issue-task-session` reads only the fixed private
admission under its existing authority directory. It verifies current native
policy, active denies, custody cap and signer registry, then issues a fixed-end
scoped root to the temporary key. A change to the policy digest, expiry or a
revocation tombstone for the session ends issuance and authorization.
Reissuance is deterministic within the original fixed window. The task
marker pins the custody helper's exact issuer key as well as the policy.
A per-task tombstone stops native issuance and authorization. An already
issued mutation projection remains bounded by current receiver policy and
its expiry of at most 60 seconds. Child
credentials live at most 60 seconds and cannot delegate.

`authorize-task-session` verifies issuer-root identity, temporary-key proof,
complete task binding, current denies/policy and each child's actual operation
and affected objects. Create/description patch bytes, expected version and key
must match their review hashes. Parent assignments permit fresh versions only
for the named direct child/parent, with no previous parent or Arena removal.
One whole child rule must cover the effect; unrelated permissions cannot be
pooled. The normal signed Work v2 projection retains the original saved actor,
allowing explicit original-principal status recovery if task custody is lost.
Output and replay storage keep their existing private-file boundaries.
Task authorization returns the mutation projection and a separate
`secs-devgraph-task-receipt-authority.v1` transcript for the same operation,
request digest, idempotency digest and saved actor. The latter has its own
signature domain and a fixed 24-hour limit. Devgraph accepts it only on status
endpoints under the current receiver pins.

The protected owner RPC uses action schema v16 for
`admit_task_work_session` and `task_work_session_status`. Status retains the
exact original action and revision. The v15 status reader and v14 single-request
contract stay available. The signed challenge domain remains unchanged.
Only a human-approved committed admission can publish the marker. A marker is
not a bearer credential and does not mutate Devgraph.

No read grant, Wallet key, owner key, trust pin, graph schema or live service is
changed by adding these commands. All authority remains finite and revocable
through current owner policy. Local custody closure is not server revocation.
The actual-memory-helper qualification uses a new disposable issuer and key;
`fixtures/task-work-receiver-v1.json` crosses the unchanged Python HTTP receiver.
Report live admission, installed binaries and real graph readback separately.

Shared grant canonicalization retains its existing safe-integer bytes even
when a consumer unifies `serde_json`'s `preserve_order` or `arbitrary_precision`
features. Numeric boundaries and existing field ordering remain unchanged; the
all-features server gate and deterministic receiver vector check that contract.
