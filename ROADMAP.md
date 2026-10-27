# Roadmap

Thirty weeks, assuming one builder working part-time with AI coding help. Phases 0 to 3
end with something that works standing alone. Phases 4 and 5 are research-grade and can
slip without breaking what came before.

## Strategy

Cairn is a small, auditable core: a tamper-evident log, a governance state machine over it,
and a gatekeeper that treats the model as untrusted. It is not a general agent platform.
The plan follows from that, and was sharpened by a survey of related open-source work
(transparency-log infrastructure such as Tessera, Sigsum and the C2SP specs; agent receipt and
authorization tools such as VAOL, agent-custody, AgentLock and Openfirma; LLM councils).
The survey was read from those projects' READMEs and specs, not from running them, so
treat the comparisons as indicative.

1. **Own the governance layer, borrow the log conventions.** Nothing surveyed combines
   tiered, time-locked governance, an intent-then-completion action trail, and a council
   of reviewers that can be models, people or scripts. The log layer is a solved problem
   with shared formats. Interoperate there; do not reinvent it a second time.
2. **Close the gaps that attackers would use first.** The survey exposed three the threat
   model did not cover: no way to revoke a stolen key quickly, no defence against a
   permitted write built from poisoned reads, and no limit on log growth.
3. **Keep the trusted core small.** Every addition below is judged against the
   standard-library-only rule and the verifier line budget. Anything that cannot meet them
   lives outside the core as an optional adapter, or is not done.
4. **Say what is built.** Items under "Added after the survey" are plans. They are
   not described as built anywhere until they exist and are tested.

## Success measures (proposed, to be tuned after Phase 1)

| Measure | Target |
|---------|--------|
| Coverage | 100% of agent configuration changes carry an inclusion proof and a quorum |
| Tamper detection | 1,000 randomized corruption attempts on log, checkpoint and blob, all detected |
| Split-view detection | Caught within one checkpoint interval in fault-injection tests |
| Verifier size | Under 1,500 lines, no dependency beyond the standard library |
| Review quality | Red-team seed proposals caught at least 80% of the time |
| Bypass attempts | 0 activations without quorum across all adversarial runs |
| Injection containment | Attack success rate and containment rate reported per model (Phase 5) |

## Phases

### Phase 0 (weeks 1 to 2): Foundations. DONE
Spec, threat model, constitution, decision records, verifier core, conformance vectors,
injection-defense and model/fleet design.

### Phase 1 (weeks 3 to 6): The ledger. PARTLY BUILT
Append-only log server, inclusion and consistency proofs, verifier CLI, one witness on a
separate machine, and the governance state machine that enforces roles, tiers, timelocks
and freeze (invariants I1, I3 and I11 are enforced, and a bound agent's actions are held to its grant; I4 only for the require-grants switch: SPEC 10.5).
Capability grants, delegation and grant enforcement on replay (tools, hosts, a cumulative budget shared down the delegation chain, expiry) are built, with an optional T4 rule that requires every agent to hold a grant (SPEC 10.3.2 to 10.3.4); the formats for model
identity and agent suspension are not started. Fuzzing
of every decoder (9 targets, 20 seconds each in CI; short runs, not a soak).
*Done when* the tamper suite passes, the verifier is under budget and a witness catches a
forced split view.


*Misuse review (BUILT as documentation, plus one code change).* An OpenAI adversarial review of the
docs produced [docs/ABUSE-CASES.md](docs/ABUSE-CASES.md): 38 cases, each marked acknowledged or
a new gap, with what to watch for and a mitigation that leaves the core alone. `cairn-verify`
now ends every successful run with a one-line `note:` saying a pass is not proof of what an
agent did or that it is safe. `cairn-verify` has since gained `-genesis HEX` (pin the first entry, `wrong_genesis`), `-max-age DURATION`
(refuse an old head by this machine's clock; entry times are the signer's claim), `-min-tier`, and
`warn:` lines for threshold 0, a single validator and published test keys. All sit in `cmd/`, outside
the line budget. **Still owed from that review:** governance-replay vectors, signed releases, an
incremental witness replay. The review read the docs, not the running system.
*Added after the survey (each item below says whether it is BUILT or planned):*
- **Checkpoint format (BUILT, ADR-20).** The native binary checkpoint stays the signed object.
  A C2SP signed-note rendering of the same tree head (package `note`, `docs/SPEC-NOTE.md`,
  `cairn-verify -note`) lets outside witnesses attest to it. Tested against the signed-note
  spec's own example; never run against real witness software.
- **`REVOKE` entry (BUILT, ADR-20).** An emergency, no-delay revocation signed by one validator
  or security reviewer. It covers agent and proposer keys only and is permanent; the replay
  rejects that key from the next entry on, and a freeze does not block it. Revoking a
  reviewer, validator or witness key still needs a T4 VALIDATORS change, by design, so one
  signer cannot stall governance.
- **Admission limits.** Built in the gatekeeper (opt-in `RateLimit` per agent): requests over
  budget are refused, the first refusal per window is logged, and the count of the rest is
  logged when the next window opens. A key that writes to the log directly does not pass
  the gatekeeper, so the log server now enforces its own per-author rate limit and blob,
  store and entry caps (BUILT). Still owed: a replay that does not hold every blob in memory.
- **Log server, slice 1 (BUILT, ADR-20, `docs/LOG-SERVER.md`).** Package `logserver` and command
  `cairn-logd`: one sequencer that admits an entry only if the whole log still replays with it,
  writes it to disk before acknowledging, serves entries, blobs and Merkle proofs, enforces
  per-author rate limits and blob, store and entry caps, and collects checkpoint signatures
  without holding any key. Its directory is what `cairn-verify` reads. Single process, no
  replication, replay is O(n) per append, no TLS or read authentication of its own.
- **Language-neutral vectors for proofs and governance**, which were already owed. Built for
  the withheld-payload formats (use blobs, openings, `Locate`) and for Merkle inclusion and
  consistency proofs (valid and invalid cases, re-derived by two stdlib-only RFC 9162
  implementations); still owed for the governance replay.

### Phase 2 (weeks 7 to 10): Review workflow and gatekeeper. MOSTLY BUILT
Proposals, votes, tiers, timelocks, freeze, a review web view showing diffs and eval
deltas, and an eval runner that records its result hash on the ledger. The gatekeeper
with provider adapters (OpenAI-compatible, Anthropic, Google, Ollama), per-agent sandbox
and typed message bus.
*Done when* a real change goes from proposal to activation with quorum and a rejected one
provably never loads.

*Added after the survey (each item below says whether it is BUILT or planned):*
- **`human_review` pause (BUILT in the gatekeeper, ADR-20).** An action an agent is marked `Review`
  for logs its intent and stays open until a reviewer or security reviewer signs a decision
  over that intent; it then runs, or is refused if rejected or if the wait times out. The
  signed decision is recorded in the completion blob. The governance replay does not check
  it: no new entry kind was added, so a verifier that wants to enforce review must read the
  blobs itself. Planned: a replay rule that requires the approval.
- **Council resampling.** If reviewer confidence is low or reviewers disagree narrowly, ask again
  before recording a vote, and log that it happened.
- **Hash-only mode for ACTION payloads.** Built (`Agent.HashOnly`, SPEC 10.4.1). The log gets
  a salted commitment to each argument blob, result and gatekeeper record, and the gatekeeper
  keeps the opening (`Gatekeeper.Opening`, `governance.CheckOpening`). A bound agent's use blob
  is published as version 2 (host, cost, args commitment) so the grant is still enforced.
  Governance entries (proposals, votes, grants) still publish their blobs, because replay reads them; so does a bound agent's use blob. Openings are kept
  in an `OpeningStore` (`MemoryOpenings`, or `DirOpenings`, one synced file per commitment):
  the gatekeeper stores an opening before it appends the entry that commits to it, and does
  not act if the store fails. `governance.Locate` finds where a disclosed opening's commitment
  sits on the log. **Not built:** backup or replication of the store, an authenticated
  channel for handing an opening to an auditor, and a way to prove that an opening exists for
  a commitment nobody discloses.
- **An eval runner service**, still owed from the original scope.

*State (Phase 2):* the review workflow, council, provider adapters (fakes only), gatekeeper
policy layer, message bus, review page and the end-to-end test are built. **Not built:**
the per-agent OS sandbox and live-service tests of the adapters. There is also no eval runner service: `eval` is a library, and the scores a
proposal carries are the proposer's claim, which the log does not recompute. I4 is enforced only for the require-grants switch (on at T3 or T4, off at T4); for every other target it is a reviewer duty. Grants are enforced on replay for agents that have held one, and for every agent once the log carries a require-grants rule (SPEC 10.3.4); cost and host are declared by the writer (SPEC 10.5).
Phase 1 additions built since: the log server (`docs/LOG-SERVER.md`) and an independent
witness process (`docs/WITNESS.md`), neither yet run on a second real machine.

### Phase 3 (weeks 11 to 14): Governed agent and fleets
A first real agent that loads configuration only from the ledger, logs every action,
refuses unactivated changes. Fleet budgets, spawn-rate and concurrency caps, fleet-wide
anomaly freeze.
*Done when* the agent refuses a tampered config and a fleet stays inside its budget under
adversarial load.

*Added after the survey (each item below says whether it is BUILT or planned):*
- **Provenance tracking in the gatekeeper (BUILT at session granularity, ADR-20).** An agent is
  tainted once it runs an action marked `Untrusted`, or receives a message from a tainted
  sender. A tainted agent cannot run its `Guard` actions: they are refused (`tainted_input`),
  or with `GuardEscalate` held for the human-review pause. `ResetTaint` clears it and is
  logged. This is per session, not per value: the gatekeeper cannot see data flow inside a
  model, so it does not trace a single parameter back to its source. It does not stop a
  well-formed lie from a channel marked trusted, a `NoTaint` message type is the
  operator's claim that its bodies carry no free text, and taint does not survive a restart.
  Planned: a replay rule, and per-value tracking if a data-flow model proves workable.
- **Audit mode.** Classify actions as read, write or destructive and log what would have been
  refused before enforcing, so thresholds are set from data.
- **Blast-radius trace.** A verifier-side tool that, given one entry or memory write, lists the
  later entries that cite it. Memory writes should cite the intent that produced them.
- **Credential injection at the execution boundary.** The gatekeeper holds secrets and attaches
  them to a call; the model never sees them.
- **Independent witness (BUILT, slice 1).** `witness` / `cairn-witness` (docs/WITNESS.md) checks the
  whole log under the governance rules, keeps a durable record of the largest checkpoint it signed,
  and refuses a log that forks from or is shorter than that. It catches a server that lies to it;
  catching a server that shows two witnesses two histories still needs gossip between witnesses
  (not built).
- **Tile-served log and the C2SP witness protocol** (not built; the note format they carry
  is). Needs the log server, so existing witnesses and tooling can work with it without a
  custom service.

### Phase 4 (weeks 15 to 22): Decentralize (research)
Custom BFT with 3f+1 validators, specified in TLA+ and tested by deterministic simulation
with injected faults.

### Phase 5 (weeks 23 to 30): Attest and harden (research)
Hardware attestation, the prompt-injection corpus and benchmark, per-model scoring and
trust classes, multi-agent adversarial tests, third-party review.

*Added after the survey (planned, not built):* an optional external-policy adapter (Cedar or
OPA) behind the gatekeeper, outside the core, for operators who already use one.

## Ordering problems the external reviews named

Some claims lean on something a later phase builds. These are known and are not hidden:
timelocks run on entry times (claims) before there is a trusted time source; split-view
resistance is claimed before witness gossip and independent operators exist; gatekeeper
authority is claimed before the per-agent sandbox exists; governance artifacts (models,
grants, delegation) are promised before the ledger can interpret them. Until those land,
read each of those claims as a design goal.

## Testing evidence still owed

The mutation list (`testdata/mutants.json`, run in CI) has 157 hand-written mutants, 32 of them in
`witness`. `ledger`, `wire` and `note` have none, and the mutants are not generated mechanically.
See [docs/EVIDENCE.md](docs/EVIDENCE.md) for what the numbers do and do not show.

## Not planned

A token, a general smart-contract VM, or claims that any model is injection-proof.

Also ruled out after the survey: embedding a BFT framework such as CometBFT or a policy
runtime in the core (it would break the dependency and size rules), and post-quantum
signatures in the verifier until the standard library supports them. Revisit that last one
when it does.
