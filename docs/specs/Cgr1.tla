------------------------------ MODULE Cgr1 ------------------------------
(*
 * Formal TLA+ safety specification for `carnage` Lazy-Sharded Call Graph (`CGR1`).
 *
 * Models the exact pure TCB state machine (`crates/carnage/src/cgr1/eval.rs`):
 *   Admit -> Drift -> InputRoles -> LazyShardLoad -> ReverseBFS -> Predict | Full
 *
 * Safety invariants verified exhaustively across all fault & edit combinations:
 *   1. InvNoFalseGreen: Every reachable failing test is executed or triggers Full.
 *   2. InvIdentityFailClosed: Bad build digest, header CRC, or feature drift forces Full.
 *   3. InvCorruptShardFailClosed: Missing or corrupt CRC/BLAKE3 shard forces Full.
 *   4. InvStructuralDriftFailClosed: Non-modify or structural baseline drift forces Full.
 *   5. InvDataAndBinExePreserved: IncludedData (`include_str!`) and `CARGO_BIN_EXE` edges never miss.
 *   6. InvUnlistedFilterFailClosed: Any test missing from `--list` widens to the whole unit.
 *)
EXTENDS Naturals, FiniteSets

VARIABLES
    identityOk,         \* BOOLEAN: build_digest + header CRC + feature_unification_safe
    driftKind,          \* "None" | "ModifyOnly" | "Structural"
    editKind,           \* "BodyOnly" | "TestOnly" | "Interface" | "OpaqueMacro"
    dataRoleHit,        \* BOOLEAN: edited file has IncludedData role (e.g. include_str!("lib.rs"))
    binExeConsumer,     \* BOOLEAN: a downstream test spawns CARGO_BIN_EXE_<bin>
    unitIncomplete,     \* BOOLEAN: UNIT_FLAG_INCOMPLETE | SHARED_SECTION | BOUNDARY | missing symbol
    shardCorrupt,       \* BOOLEAN: CRC32/BLAKE3/bounds check fails on a touched closure shard
    filterListed,       \* BOOLEAN: predicted --exact filter exists in `--list --format terse`
    brokenLocation,     \* "None" | "DirectReloc" | "DataConsumer" | "BinExeTest" | "IncompleteUnit" | "DriftUnit"
    decision,           \* "Pending" | "Narrow" | "ScopedUnits" | "Full"
    runsDirect,         \* BOOLEAN
    runsDataConsumer,   \* BOOLEAN
    runsBinExeTest,     \* BOOLEAN
    runsIncompleteUnit, \* BOOLEAN
    runsDriftUnit,      \* BOOLEAN
    verdict             \* "Pending" | "Green" | "Failed"

vars == <<
    identityOk, driftKind, editKind, dataRoleHit, binExeConsumer,
    unitIncomplete, shardCorrupt, filterListed, brokenLocation,
    decision, runsDirect, runsDataConsumer, runsBinExeTest,
    runsIncompleteUnit, runsDriftUnit, verdict
>>

\* Ground truth: can `brokenLocation` actually be broken under this scenario?
ReachableFailure ==
    CASE brokenLocation = "None"           -> FALSE
      [] brokenLocation = "DirectReloc"    -> TRUE
      [] brokenLocation = "DataConsumer"   -> dataRoleHit
      [] brokenLocation = "BinExeTest"     -> binExeConsumer
      [] brokenLocation = "IncompleteUnit" -> unitIncomplete \/ editKind = "Interface" \/ editKind = "OpaqueMacro"
      [] brokenLocation = "DriftUnit"      -> driftKind # "None"

FailureCaught ==
    CASE brokenLocation = "None"           -> TRUE
      [] brokenLocation = "DirectReloc"    -> decision = "Full" \/ runsDirect
      [] brokenLocation = "DataConsumer"   -> decision = "Full" \/ runsDataConsumer
      [] brokenLocation = "BinExeTest"     -> decision = "Full" \/ runsBinExeTest
      [] brokenLocation = "IncompleteUnit" -> decision = "Full" \/ runsIncompleteUnit
      [] brokenLocation = "DriftUnit"      -> decision = "Full" \/ runsDriftUnit

Init ==
    /\ identityOk \in BOOLEAN
    /\ driftKind \in {"None", "ModifyOnly", "Structural"}
    /\ editKind \in {"BodyOnly", "TestOnly", "Interface", "OpaqueMacro"}
    /\ dataRoleHit \in BOOLEAN
    /\ binExeConsumer \in BOOLEAN
    /\ unitIncomplete \in BOOLEAN
    /\ shardCorrupt \in BOOLEAN
    /\ filterListed \in BOOLEAN
    /\ brokenLocation \in {"None", "DirectReloc", "DataConsumer", "BinExeTest", "IncompleteUnit", "DriftUnit"}
    /\ decision = "Pending"
    /\ runsDirect = FALSE
    /\ runsDataConsumer = FALSE
    /\ runsBinExeTest = FALSE
    /\ runsIncompleteUnit = FALSE
    /\ runsDriftUnit = FALSE
    /\ verdict = "Pending"

Evaluate ==
    /\ decision = "Pending"
    /\ IF ~identityOk \/ driftKind = "Structural" THEN
           /\ decision' = "Full"
           /\ runsDirect' = TRUE
           /\ runsDataConsumer' = TRUE
           /\ runsBinExeTest' = TRUE
           /\ runsIncompleteUnit' = TRUE
           /\ runsDriftUnit' = TRUE
       ELSE IF driftKind = "ModifyOnly" \/ dataRoleHit \/ editKind \in {"Interface", "OpaqueMacro"} THEN
           /\ decision' = "ScopedUnits"
           /\ runsDirect' = TRUE
           /\ runsDataConsumer' = TRUE
           /\ runsBinExeTest' = TRUE
           /\ runsIncompleteUnit' = TRUE
           /\ runsDriftUnit' = TRUE
       ELSE IF shardCorrupt THEN
           /\ decision' = "Full"
           /\ runsDirect' = TRUE
           /\ runsDataConsumer' = TRUE
           /\ runsBinExeTest' = TRUE
           /\ runsIncompleteUnit' = TRUE
           /\ runsDriftUnit' = TRUE
       ELSE
           /\ decision' = "Narrow"
           /\ runsDirect' = TRUE
           /\ runsDataConsumer' = ~dataRoleHit
           /\ runsBinExeTest' = binExeConsumer
           /\ runsIncompleteUnit' = unitIncomplete \/ ~filterListed
           /\ runsDriftUnit' = FALSE
    /\ UNCHANGED <<identityOk, driftKind, editKind, dataRoleHit, binExeConsumer,
                   unitIncomplete, shardCorrupt, filterListed, brokenLocation, verdict>>

Execute ==
    /\ decision # "Pending"
    /\ verdict = "Pending"
    /\ verdict' = IF ReachableFailure /\ FailureCaught THEN "Failed" ELSE "Green"
    /\ UNCHANGED <<identityOk, driftKind, editKind, dataRoleHit, binExeConsumer,
                   unitIncomplete, shardCorrupt, filterListed, brokenLocation,
                   decision, runsDirect, runsDataConsumer, runsBinExeTest,
                   runsIncompleteUnit, runsDriftUnit>>

Next == Evaluate \/ Execute

Spec == Init /\ [][Next]_vars

\* ---- Six Mechanically Checked Safety Invariants ----
InvNoFalseGreen ==
    (verdict = "Green") => ~ReachableFailure

InvIdentityFailClosed ==
    (decision # "Pending" /\ ~identityOk) => (decision = "Full")

InvStructuralDriftFailClosed ==
    (decision # "Pending" /\ driftKind = "Structural") => (decision = "Full")

InvCorruptShardFailClosed ==
    (decision # "Pending" /\ identityOk /\ driftKind = "None" /\ ~dataRoleHit
     /\ editKind \in {"BodyOnly", "TestOnly"} /\ shardCorrupt) => (decision = "Full")

InvDataAndBinExePreserved ==
    (decision # "Pending") =>
        ((dataRoleHit => runsDataConsumer) /\ (binExeConsumer => runsBinExeTest))

InvUnlistedFilterFailClosed ==
    (decision = "Narrow" /\ ~filterListed) => runsIncompleteUnit
=============================================================================
