# secS-magik current state

## Devgraph task writer candidate (2026-11-28)

The [finite task writer](specs/devgraph-task-write-session-v1.md) adds scoped
temporary-key issuance and standard Work v2 projections behind one native owner
review. This is an opt-in local candidate; source tests do not establish a live
grant. Existing read formats, keys, policy and service state remain unchanged.

## Finite holder session source candidate (2026-10-28)

The [additive holder-session contract](specs/holder-sessions-v1.md) binds a
temporary proof key to explicit holder consent and an issuer-signed fixed end.
It reuses v2 permission narrowing, keeps parent grants Wallet-owned, and requires
current parent/revocation checks at every receiver. This is a shared library and
native verifier candidate; no application, issuer policy or service is enabled.
Existing v1/v2 and owner-bootstrap session formats are unchanged.

## Scoped holder integration candidate (2026-10-27)

The [v2 holder contract](specs/scoped-holder-grants-v2.md) now signs complete
resource-role selections with distinct signature domains and preserved v1 readers.
Wallet Core has dual encrypted custody readers; DevGraph's candidate adapter
intersects selectors with original read constraints and adds paired receiver
checks to the existing signed write path. Source qualification is in progress;
installed apps and production authority are unchanged. Generic service onboarding,
role-specific administration and holder-derived write issuance remain separate gates.

## Shared resource selector primitive (2026-10-27)

Status: **implemented additive library; no signed-grant/provider rollout**.
The [versioned resource selector](specs/resource-selector-v1.md) supplies exact
objects, explicit descendant guards, type-bounded All and conservative structural
narrowing in the standalone grant-contract crate. Wallet Core uses the same source.
Existing v1 grants/credentials/backups, prefix meaning and Packet bytes remain
unchanged. The primitive does not authorize operations by itself; coordinated
signed integration, compound effects and provider/editor adapters remain planned.


## Reusable service onboarding proposal (2026-10-26)

The [service authorization profile specification](specs/reusable-service-authorization-profile-v1.md)
defines a shared descriptor, receiver adapter and generated editor direction on
top of the existing holder-grant contract. DevGraph and album-service examples
are document/schema fixtures only. The provider SDK extraction, generic client
editor and second-service runtime qualification are **planned**, not implemented.
No signed contract, installed application, service or authority changes.

## Browser provider-intake producer candidate (2026-10-22)

The canonical `service.intake-envelope.v1` WASM export now has a tracked browser
package wrapper and reproducible build/test scripts under
`browser/intake-sealer` and `scripts/`. The wrapper uses Web Crypto randomness,
validates the provider profile, and implements Service Management's sealer port.
This is source-qualified packaging only: no package is released, no provider is
deployed, and original reference asset bytes still require a separately
versioned encrypted object contract.

## Standing Work validity source candidate (2026-10-20)

[Standing Work policy v2](devgraph-standing-work-policy-v2.md) is an opt-in
source review candidate. Explicit dated/until-revoked rules preserve exact
operation/resource admission and finite credentials/projections. Verifier-key
expiry is independent and mandatory for v2 administration. Legacy v1 wire and
replay behavior remain unchanged. Source tests are not installed qualification;
no service, key, trust, grant or receiver registry is activated by this change.


Native read authority source candidate: [shared read authority v1](read-authority-v1.md).
Matched source tests are separate from installed iPhone/receiver qualification.

Last verified: 2026-09-01 against `main` after merged DG-E1 PR #285 at `212b6e537bcdf4c1c6847ec1d24820d9ca27cdea`; this branch adds only the fixed DG-E2 one-shot Wallet adapter

This is the short orientation page for the repository. The detailed and authoritative status ledger remains [implementation-status.md](implementation-status.md). If this page and the ledger disagree, use the ledger and correct this page in the same change.

## Credential presentation review candidate (2026-10-05)

The additive [Devgraph credential-presentation v2](devgraph-credential-presentation-v2.md)
source candidate moves semantic approval into an issuer-attested generic Wallet
request. It remains opt-in, with explicit caller configuration and separate v2
replay/projection contracts. V1 and installed services remain unchanged. Source
validation does not establish browser or installed-runtime qualification.

The candidate also admits canonical Todo v2 and workflow requests with exact,
explicit operation/resource grants. Historical signing vectors remain unchanged.
The disposable macOS VM release gate is **blocked pending a VM**; source checks
are not installed qualification. Legacy adapters remain until replacement clients
pass that gate, followed by qualification of the final removal artifacts.

## At a glance

| Area | Current state | Boundary |
|---|---|---|
| Repository | Active Rust prototype with `core`, `client`, `server`, `permissions`, and `panel` workspace members. | Not deployment or production-readiness evidence. |
| Packet contract | `ZenithPacket` v0 and `opcode: u8` are preserved; bounded ingress and versioned payload envelopes exist. | A packet is a transport envelope, not authority by itself. |
| Verification | Receiver-held caller identity, descriptor, audience, freshness, replay, permission, evidence, and signed-context checks exist across tested paths. | Several external/federated/proof rails remain bounded, fixture-backed, design-gated, or future. |
| Devgraph exact-operation authority | P4-O-DG-R1, DG-P, and DG-E1 are merged. The current DG-E2 branch adds one fixed-origin, owner-private three-file Wallet ceremony around exactly the existing Ed25519 producer. | Local projection production only: no ingress/manifest route, generic browser RPC, Devgraph mutation/receipt, Wallet custody, deployment, or hybrid/PQ v1 authority. |
| Execution | Receiver-local manifests bind verified operations to bounded handlers. | secS is not a generic shell, centralized orchestrator, or product-policy engine. |
| Responses | P3 provides a separate receiver-signed, exact-request-correlated, bounded `ExecutionResponse`. | `DecisionResponse` is still not arbitrary handler output. |
| Audit | Signed receipts/events persist to local SQLite; redacted bundle/chain verification and a bounded Gist publication witness exist. | This is not blockchain immutability, deployment proof, or unrestricted payload retention. |
| Chat/generation | `OPCODE_GENERATE = 0x01` and `OPCODE_CHAT = 0x02` exist as legacy/core examples and manifest descriptors. | No generic inference backend, managed conversation store, or weave runtime is implemented on `main`. |
| Documentation delivery | The root README is the canonical front door; the Pages workflow renders it with tracked docs, generated host/wasm32 Rust API docs, and the existing no-network permission panel. | Documentation hosting does not establish gateway deployment, public auditability, or remote policy administration. |

## Current request path

The canonical prototype path is:

```text
client or local service
  -> ZenithPacket v0
  -> bounded TCP ingress and payload handling
  -> receiver-local descriptor lookup
  -> caller/evidence/context verification or typed rejection
  -> replay, session, expiry, and permission enforcement
  -> receiver-local bounded handler routing
  -> signed execution response
  -> signed receipt/event persistence and redacted inspection
```

Important distinctions:

- Client surfaces construct outgoing calls; they do not decide receiver authority.
- The secS verifier/RPC substrate verifies and produces signed handoff/audit objects.
- Receiver manifests own opcode-to-operation and handler bindings after verification.
- Raw payload, handler output, credentials, and private evidence do not enter ordinary receipt/operator/public-audit projections.
- DG-P is a separate non-routed producer library seam. DG-E1 invokes it only through fixed owner-private files. DG-E2 obtains its exact Wallet presentation through a fixed one-shot loopback page, closes the listener, and then invokes the same typed producer/output seam. Neither enters the canonical Packet/manifest handler path or makes Devgraph Work success a secS outcome.

## What is solid enough to build on

The implementation ledger records the exact evidence and caveats. At orientation level, current `main` includes DG-P and DG-E1; the DG-E2 adapter is explicitly limited to the current branch:

- the stable Packet v0 shape and legacy opcode constants;
- bounded ingress, explicit runtime payload modes, and tunnel context binding;
- receiver-held caller-key and verifier-key lifecycle checks;
- signed `VerifiedCallContext` and receipt helpers;
- receiver-local manifests, permissions, replay/session/expiry enforcement, and bounded handler dispatch;
- multiple bounded evidence-policy seams, including local fixtures, wallet presentation verification over the temporary secS challenge contract, static trusted issuer/root policy, and bounded Dregg-shaped authority work;
- local SQLite receipt/event persistence with redacted operator inspection;
- receiver-signed bounded execution-output transport with exact-request correlation;
- on `main`, one fixed `devgraph.issue.create.v1` portable authority producer with byte-exact consumer vectors, receiver policy, production Ed25519 signer verification, durable exact replay, and bounded DG-E1 file adapter; on this branch, its fixed DG-E2 Wallet ceremony;
- versioned redacted public-audit bundle/chain verification and bounded publication-witness tooling.

These are components of a production-shaped verifier path. They do not collectively prove a deployed production service, live federation finality, every future proof tier, or public-chain settlement.

## What is not currently implemented

- A generic model-inference or agent-harness service behind `legacy.generate` or `legacy.chat`.
- Conversation continuity, branching histories, a loom UI, or a durable weave store.
- A caller-selectable model, provider, prompt template, toolset, workspace, route, or receiver-local credential.
- General orchestration or arbitrary shell authority.
- Production deployment evidence for an operator-run gateway.
- Every reserved stronger verification tier, including the full future I16-I19 chain.
- A trusted CLI response mapping for arbitrary non-legacy `hub` opcodes; the current shipped client refuses them before TCP dispatch.
- Any in-repository evidence that a Devgraph consumer performed Work mutation/outbox/`EventReceipt`, that the DG-E2 ceremony was exercised in a loaded Wallet browser, or that the cross-repository end-to-end path succeeded. DG-E2 writes only the secS projection file.

## Active architecture decisions

### Exact operations versus conversation

[Issue #270](https://github.com/ZenithResearch/secS-magik/issues/270) and merged [PR #271](https://github.com/ZenithResearch/secS-magik/pull/271) superseded the retained peer-chat direction: Matrix owns conversation and secS admits only exact authority-bearing machine operations. Merged [PR #280](https://github.com/ZenithResearch/secS-magik/pull/280) then ratified the first exact contract, `devgraph.issue.create.v1`.

[P4-O-DG-R1 / Issue #282](https://github.com/ZenithResearch/secS-magik/issues/282) merged through PR #283 and binds every RFC 8785-canonicalized integer to the interoperable IEEE-754 safe range with committed boundary, escaping, Unicode no-normalization, and array-order vectors. DG-P then merged through PR #284, and DG-E1 through PR #285 as [the fixed local adapter](reference/devgraph-issue-create-v1-cli.md). DG-E2 adds only [the fixed Wallet adapter](reference/devgraph-issue-create-v1-wallet-cli.md); cross-repository Devgraph mutation and receipt correlation remain separate evidence.

### Optional inference weaving

[Issue #274](https://github.com/ZenithResearch/secS-magik/issues/274) records a design-gated idea for optional record/managed weave middleware around receiver-local inference handlers. The proposal is documented in [ideas/optional-inference-weave-middleware.md](ideas/optional-inference-weave-middleware.md).

This is an idea, not accepted architecture. Runtime work is blocked until compatibility with #270, ownership, privacy, storage, and context semantics are resolved.

### Stronger authority and deployment rails

The implementation ledger remains the source for current I16-I19, wallet-core parity, Dregg, Midnight, Cardano, production-deployment, and auditability status. Do not infer a stronger outcome from a configured label, fixture, local smoke, or redacted publication witness.

## Where to look next

| Question | Source |
|---|---|
| What is implemented in detail? | [implementation-status.md](implementation-status.md) |
| What is the repository boundary? | [repository-schema.md](repository-schema.md) |
| What is the target architecture? | [specs/2026-06-01-secs-magik-objectives-spec.md](specs/2026-06-01-secs-magik-objectives-spec.md) |
| What is the first ratified Devgraph operation and its current sequence? | [specs/devgraph-issue-create-v1.md](specs/devgraph-issue-create-v1.md) and [plans/2026-08-31-devgraph-issue-create-v1-dag.md](plans/2026-08-31-devgraph-issue-create-v1-dag.md) |
| What remains on the readiness path? | [plans/2026-06-02-ready-for-prod-checklist.md](plans/2026-06-02-ready-for-prod-checklist.md) |
| Which documents are exploratory? | [ideas/README.md](ideas/README.md) |
| How do the binaries and environment variables behave? | [reference/runtime.md](reference/runtime.md) |
| What is published as WASM/API/Pages documentation? | [reference/wasm-and-pages.md](reference/wasm-and-pages.md) |

## Maintenance rule

Update this page when a change alters the top-level request path, production/status posture, active architecture decisions, or the location of authoritative documentation. Always update [implementation-status.md](implementation-status.md) first or in the same change.

The [compound resource checker](specs/compound-resource-rules.md) now keeps all required effect roles together in one rule and reuses selector narrowing. It is an in-process resource-only helper, not a signed permit or transactional provider deployment.

## Session provenance Work v2 source candidate (2026-10-27)

The DevGraph provider parser and authority policy recognize
`devgraph.work.session.attach.v2`. Its exact Work subject and derived SessionRef
and optional SessionLink endpoints participate in the existing signature,
resource-policy, expiry and replay gates. V1 requests and base Todo reject this
operation. This is an additive source change; installed adapters, authority and
signed grants are unchanged. No native source identity supplies authentication.

## DevGraph session disposition source candidate

The parser and operation allowlist now include the separately granted
`devgraph.work.session.state.v2` provenance operation. See
[session state](devgraph-session-state-v2.md). No installed policy or runtime is
changed by this source change; existing operations and signed domains are preserved.
