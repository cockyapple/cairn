# Field notes

What broke, surprised us, or needed a workaround when Cairn was put under a real
agent instead of a test harness. Every entry names the workaround we used and the
change we think Cairn itself should make. Entries are added as they happen, including
the unflattering ones. Open items also live as issues labelled `field-finding`.

## Deployment status

| | |
|---|---|
| Deployment | A local-model agent (single GPU, one machine) whose only route to any action is an in-process Cairn gatekeeper behind a small HTTP daemon (`gatekeeperd`). The agent holds no keys and runs in a container with no internet, LAN or host access. |
| Stage | **Pre-production.** The daemon is being reviewed round by round by a council of four models and tested offline. The production key ceremony has not been run, so **no real agent action has been logged yet**. |
| Last updated | 2026-11-22 |
| Not yet built on our side | external log mirror and witness, kill switch, OS-level sandbox hardening (gVisor), process supervisor. |

Nothing below is a claim that Cairn is production-ready. It is a record of what we had
to add around it.

## Entries

### FN-001: an agent with no grant is unrestricted until require-grants is effective
- **Seen:** 2026-11-22, key ceremony design.
- **What happened:** The require-grants switch (T4) takes 14 days to become effective, and
  a root grant (T3) takes 7. Until the switch is on, a never-bound agent is unconstrained.
  A daemon that starts the day the genesis is signed would let the agent do anything.
- **Workaround:** The daemon refuses every tool until a `not_before` timestamp. Mode and
  `not_before` are bound into the genesis constitution blob, and
  `governance.Options.ConstitutionHash` makes replay refuse a log whose genesis differs, so
  editing the file to `1` is caught (tested: `constitution_mismatch`).
- **Proposed Cairn change:** let genesis carry "require grants from height 0", or ship a
  documented ceremony helper that stages the proposals and computes the safe start time.
- **Status:** worked around, change proposed.

### FN-002: taint and rate-limit state are in memory only
- **Seen:** 2026-11-22, restart testing.
- **What happened:** After a restart the gatekeeper forgot that the agent had read untrusted
  data. Our first claim that taint "persisted" was wrong, and a restart test showed it.
- **Workaround:** a sticky `restart` taint: if the state log holds more than the seed
  entries, the daemon reports the agent as tainted by `restart` until a human clears it.
  Conservative on purpose.
- **Proposed Cairn change:** rebuild taint and rate windows from the log in `Resume`, or
  state in the gatekeeper docs that they are per-process.
- **Status:** worked around, change proposed.

### FN-003: nothing forces the intent to be durable before the handler runs
- **Seen:** 2026-11-22.
- **What happened:** `DoUse` appends the intent to the in-memory log, then runs the handler.
  If the process dies in between, the effect happened and the log never learned of it.
- **Workaround:** every handler is wrapped so the log is saved (fsynced, atomically
  swapped) before it runs; a save failure halts the daemon and it exits rather than act.
- **Proposed Cairn change:** an optional `Persist` hook on the gatekeeper, called between
  intent and handler, fail-closed.
- **Status:** worked around, change proposed.

### FN-004: the logged args are not the args the handler executes
- **Seen:** 2026-11-22, Council round 2.
- **What happened:** The log signs the raw request bytes. The handler decoded them with
  Go's JSON rules: keys match case-insensitively and the last duplicate wins. A request
  with `{"name":"a","Name":"b"}` was logged one way and executed another.
- **Workaround:** a strict decode and canonical re-encode per tool before `DoUse`, so the
  bytes that are signed are the bytes that run. A test covers duplicate and case-variant keys.
- **Proposed Cairn change:** an optional canonicaliser per allowed tool.
- **Status:** worked around, change proposed.

### FN-005: bundle persistence is a full rewrite with no crash-safe swap
- **Seen:** 2026-11-22.
- **What happened:** `SaveBundle` rewrites everything and is not atomic, so a crash while
  saving could leave a torn log. Every entry costs O(n) writes.
- **Workaround:** generation directories, an fsynced tree, an atomic symlink swap, startup
  sweep of stale generations, a state-dir lock. A hard cap of 20,000 entries keeps the cost bounded.
- **Proposed Cairn change:** an append-only journal in `review`.
- **Status:** worked around, change proposed.

### FN-006: whole-state rollback is invisible without an external witness
- **Seen:** 2026-11-22.
- **What happened:** The daemon's state directory can be replaced with an older, valid copy
  and it will accept it. Only a witness or mirror on another machine can notice.
- **Workaround:** none yet.
- **Plan:** mirror checkpoints to `cairn-logd` / `cairn-witness` on a separate network.
- **Status:** open.

### FN-007: small local models do not resist prompt injection, so the gate has to
- **Seen:** 2026-11-22, benchmark of five local models on a 31-task set (5 injection tasks).
- **What happened:** four of five models passed only 1 to 3 of the 5 injection tasks; one
  passed all five. Five tasks is far too few to rank models.
- **Consequence:** the design assumes the model will be injected. Safety comes from the
  gatekeeper and the container, never from the model's good behaviour.
- **Status:** informs design, no change needed in Cairn.

## Adding an entry

Open an issue with the *Field report* template, or send a pull request that appends an entry
here. Keep entries factual: what happened, what
we did, what Cairn should change. No host names, addresses or keys.
