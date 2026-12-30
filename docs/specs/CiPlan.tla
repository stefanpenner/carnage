---------------------------- MODULE CiPlan ----------------------------
(*
 * Formal TLA+ model of `carnage ci` (`crates/carnage/src/ci.rs`).
 *
 * Models the 4-phase CI pipeline: Authenticate -> Plan -> Execute -> Verdict
 * across 3 workspace crates:
 *   - Crate 0 (`core`): library crate with optional feature `extra` and a doctest
 *   - Crate 1 (`app`):  depends on `core` (normal/dev/build reverse dependency)
 *   - Crate 2 (`other`): unrelated crate unless `featureUnified = TRUE` (enables `core/extra`
 *     or `core` has root default features disabled by `app`)
 *
 * Models event types (`PR`, `PushMain`), docs-only edits (with optional `include_str!`
 * doc reference), dirty/stale-base hazards, seed env keys (`{0, 1}`), bootstrap digest
 * authentication, and test/clippy/ratchet exit propagation.
 *
 * Mirrored 1:1 by exhaustive BFS + 8 adversarial mutant baits in
 * `crates/carnage/src/nemesis_tests.rs` (`model_check_ci_plan_invariants_and_baits`).
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Crates,      \* {0, 1, 2} = {core, app, other}
    EnvKeys      \* {0, 1}

VARIABLES
    phase,            \* "Init" | "Authed" | "Planned" | "Executed" | "Verdict"
    event,            \* "PR" | "PushMain"
    bootstrapDigestOk,\* BOOLEAN -- SHA-256 verification of bootstrapped carnage binary
    baseAvailable,    \* BOOLEAN -- PR base commit fetched and clean tree matching HEAD
    docsOnlyPaths,    \* BOOLEAN -- all changed paths match eligible docs paths
    docIncludedByRs,  \* BOOLEAN -- some crate references a changed doc via include_str!/include!/build.rs
    featureUnified,   \* BOOLEAN -- skipped crate or workspace root enables extra/default feature on shared `core`
    editedCrate,      \* 0..2 (only meaningful when ~docsOnlyPaths)
    brokenCrate,      \* 0..2 or 3 (none) -- crate containing a real test/doctest/compile failure
    brokenIsDoctest,  \* BOOLEAN -- failure lives in a doctest of brokenCrate
    envKey,           \* EnvKeys -- active (rustc, profile, RUSTFLAGS)
    seedEnvKey,       \* EnvKeys -- env key of cached seed
    planMode,         \* "None" | "DocsOnly" | "Scoped" | "Full"
    plannedCrates,    \* SUBSET Crates
    runDoctests,      \* BOOLEAN
    seedRestored,     \* BOOLEAN -- TRUE iff a cached seed was actually materialized into target/
    execFailed,       \* BOOLEAN
    verdict,          \* "Pending" | "Green" | "Failed"
    authedExec        \* BOOLEAN -- whether execution occurred after valid auth

vars == <<
    phase, event, bootstrapDigestOk, baseAvailable, docsOnlyPaths, docIncludedByRs,
    featureUnified, editedCrate, brokenCrate, brokenIsDoctest, envKey, seedEnvKey,
    planMode, plannedCrates, runDoctests, seedRestored, execFailed, verdict, authedExec
>>

\* Exact sound reverse-dependency + shared-dependency feature-unification closure.
\* Both crate 0 (`core`) and crate 1 (`app`) depend on `core`; when `featureUnified` holds,
\* skipping `other` or `core`'s root default features would drift from `--workspace`, so both
\* require the full workspace `{0, 1, 2}`.
SoundClosure(c, featUni) ==
    IF c = 0 THEN (IF featUni THEN {0, 1, 2} ELSE {0, 1})
    ELSE IF c = 1 THEN (IF featUni THEN {0, 1, 2} ELSE {1})
    ELSE {2}

\* Ground truth: can a failure in `brokenCrate` be introduced by this diff?
\* Includes both pure docs-only AND mixed Rust+doc diffs when a changed doc is included by Rust.
ReachableFailure ==
    /\ brokenCrate \in Crates
    /\ (docIncludedByRs \/ (~docsOnlyPaths /\ brokenCrate \in SoundClosure(editedCrate, featureUnified)))

Init ==
    /\ phase = "Init"
    /\ event \in {"PR", "PushMain"}
    /\ bootstrapDigestOk \in BOOLEAN
    /\ baseAvailable \in BOOLEAN
    /\ docsOnlyPaths \in BOOLEAN
    /\ docIncludedByRs \in BOOLEAN
    /\ featureUnified \in BOOLEAN
    /\ editedCrate \in Crates
    /\ brokenCrate \in (Crates \cup {3})
    /\ brokenIsDoctest \in BOOLEAN
    /\ envKey \in EnvKeys
    /\ seedEnvKey \in EnvKeys
    /\ planMode = "None"
    /\ plannedCrates = {}
    /\ runDoctests = FALSE
    /\ seedRestored = FALSE
    /\ execFailed = FALSE
    /\ verdict = "Pending"
    /\ authedExec = FALSE

\* Phase 1: Authenticate bootstrap binary digest (fail closed on mismatch).
Authenticate ==
    /\ phase = "Init"
    /\ IF bootstrapDigestOk
       THEN /\ phase' = "Authed"
            /\ authedExec' = TRUE
            /\ verdict' = "Pending"
       ELSE /\ phase' = "Verdict"
            /\ authedExec' = FALSE
            /\ verdict' = "Failed"
    /\ UNCHANGED <<event, bootstrapDigestOk, baseAvailable, docsOnlyPaths, docIncludedByRs,
                   featureUnified, editedCrate, brokenCrate, brokenIsDoctest, envKey,
                   seedEnvKey, planMode, plannedCrates, runDoctests, seedRestored, execFailed>>

\* Phase 2: Plan CI scope and safe seed restoration (strictly fail-closed).
Plan ==
    /\ phase = "Authed"
    /\ phase' = "Planned"
    /\ IF event = "PushMain" \/ ~baseAvailable
       THEN /\ planMode' = "Full"
            /\ plannedCrates' = Crates
       ELSE IF docsOnlyPaths /\ ~docIncludedByRs
       THEN /\ planMode' = "DocsOnly"
            /\ plannedCrates' = {}
       ELSE IF docIncludedByRs
       THEN /\ planMode' = "Full"
            /\ plannedCrates' = Crates
       ELSE IF editedCrate \in {0, 1} /\ featureUnified
       THEN /\ planMode' = "Full"
            /\ plannedCrates' = Crates
       ELSE /\ planMode' = "Scoped"
            /\ plannedCrates' = SoundClosure(editedCrate, featureUnified)
    /\ runDoctests' = (planMode' # "DocsOnly")
    \* Safe restore only materializes a cached seed when seedEnvKey = envKey (else clean miss).
    /\ seedRestored' = (planMode' # "DocsOnly" /\ seedEnvKey = envKey)
    /\ UNCHANGED <<event, bootstrapDigestOk, baseAvailable, docsOnlyPaths, docIncludedByRs,
                   featureUnified, editedCrate, brokenCrate, brokenIsDoctest, envKey,
                   seedEnvKey, execFailed, verdict, authedExec>>

\* Phase 3: Execute planned obligations.
Execute ==
    /\ phase = "Planned"
    /\ phase' = "Executed"
    /\ LET caught ==
           /\ brokenCrate \in plannedCrates
           /\ (~brokenIsDoctest \/ runDoctests)
       IN execFailed' = caught
    /\ UNCHANGED <<event, bootstrapDigestOk, baseAvailable, docsOnlyPaths, docIncludedByRs,
                   featureUnified, editedCrate, brokenCrate, brokenIsDoctest, envKey,
                   seedEnvKey, planMode, plannedCrates, runDoctests, seedRestored,
                   verdict, authedExec>>

\* Phase 4: Emit final verdict (never ignore non-zero exit).
EmitVerdict ==
    /\ phase = "Executed"
    /\ phase' = "Verdict"
    /\ verdict' = IF execFailed THEN "Failed" ELSE "Green"
    /\ UNCHANGED <<event, bootstrapDigestOk, baseAvailable, docsOnlyPaths, docIncludedByRs,
                   featureUnified, editedCrate, brokenCrate, brokenIsDoctest, envKey,
                   seedEnvKey, planMode, plannedCrates, runDoctests, seedRestored,
                   execFailed, authedExec>>

Stutter ==
    /\ phase = "Verdict"
    /\ UNCHANGED vars

Next == Authenticate \/ Plan \/ Execute \/ EmitVerdict \/ Stutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---
NoUnverifiedBootstrap == (phase \in {"Planned", "Executed"}) => bootstrapDigestOk
MainAlwaysFull        == (phase \in {"Planned", "Executed", "Verdict"} /\ authedExec /\ event = "PushMain")
                          => (planMode = "Full" /\ plannedCrates = Crates)
NoFalseGreenDocsOnly  == (planMode = "DocsOnly") => (event = "PR" /\ baseAvailable /\ docsOnlyPaths /\ ~docIncludedByRs)
NoIgnoredExit         == (phase = "Verdict" /\ execFailed) => (verdict = "Failed")
NoFalseGreenVerdict   == (verdict = "Green") => ~ReachableFailure
NoWrongSeedKey        == seedRestored => (seedEnvKey = envKey)

Safety ==
    /\ NoUnverifiedBootstrap
    /\ MainAlwaysFull
    /\ NoFalseGreenDocsOnly
    /\ NoIgnoredExit
    /\ NoFalseGreenVerdict
    /\ NoWrongSeedKey
========================================================================
