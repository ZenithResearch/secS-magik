# Devgraph finite task write session candidate

Status: additive local native candidate, not production/deployment evidence.
This uses existing `secs.holder-grant.v2` cryptography, not a changed Packet,
read-session or Work v2 projection format. It does not authorize a service by
being installed. The owner still approves the whole task in native Transfer.

Devgraph owns the closed task scope and owner admission protocol. Public review
`devgraph.task-work-session-request.v1` binds task/resource IDs, the existing
saved signer, a different temporary public key/installation ID, 60–7,200 seconds,
exact request/key hashes and exact parent intentions. Native
`devgraph.task-work-session-admission.v1` additionally fixes `not_before` and
`not_after`. Strict fixture `fixtures/task-work-session-request-v1.json` is
shared with Devgraph and Transfer. No URL, executable, private key or approval
flag is accepted in these contracts.

`secs-devgraph-work-v2 issue-task-session` reads only the fixed private
admission under its existing authority directory. It verifies current native
policy and signer registry, then issues a fixed-end scoped root to the temporary
key. Reissuance is deterministic and cannot renew the reviewed hour. Child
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

The protected owner RPC admits additive action schema v15
`admit_task_work_session` / `task_work_session_status`. Existing signed
challenge domain, expiry, result binding and v14 compatibility remain intact.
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
