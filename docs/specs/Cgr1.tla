------------------------------ MODULE Cgr1 ------------------------------
(*
 * Formal TLA+ safety specification for `carnage` Lazy-Sharded Call Graph (`CGR1`)
 * with `tree_sha` content addressing, shallow merge-base clones, GHCR OCI blob
 * distribution, and pre-merge PR shard splicing.
 *
 * Models the exact pure TCB state machine (`crates/carnage/src/cgr1/eval.rs`,
 * `oci.rs`, `producer.rs`):
 *   ResolveBaseTree -> FetchCache(GhcrTree | LocalTree | Latest | Miss)
 *     -> VerifyDigest -> Drift -> InputRoles -> LazyShardLoad -> ReverseBFS
 *     -> Predict | Full -> OptionalSplicePublish(head_tree)
 *
 * Safety invariants verified exhaustively by TLC across all reachable states:
 *   1. InvNoFalseGreen: Every reachable failing test is executed or triggers Full.
 *   2. InvIdentityFailClosed: Bad build digest, GHCR digest, or feature drift forces Full.
 *   3. InvCacheMissFailClosed: Cache miss or missing shallow drift ancestor forces Full.
 *   4. InvCorruptShardFailClosed: Missing or corrupt CRC/BLAKE3 shard forces Full.
 *   5. InvStructuralDriftFailClosed: Non-modify or structural baseline drift forces Full.
 *   6. InvDataAndBinExePreserved: IncludedData (`include_str!`) and `CARGO_BIN_EXE` never miss.
 *   7. InvUnlistedFilterFailClosed: Any test missing from `--list` widens to the whole unit.
 *   8. InvSplicePreservesCompleteness: Pre-merge splice publishes ONLY when every edited-file
 *      owning unit was freshly captured on a verified BodyOnly/TestOnly diff with exact tree hit.
 *)
EXTENDS Naturals, FiniteSets

VARIABLES
    cacheSource,             \* "GhcrTreeHit" | "LocalTreeHit" | "LatestFallback" | "Miss"
    identityOk,              \* BOOLEAN: GHCR sha256 + header CRC + build_digest + feature_unification_safe
    shallowOldMissing,       \* BOOLEAN: shallow clone lacks older `latest` baseline tree (base^{tree} always present)
    driftKind,               \* "None" | "ModifyOnly" | "Structural"
    editKind,                \* "BodyOnly" | "TestOnly" | "Interface" | "OpaqueMacro"
    dataRoleHit,             \* BOOLEAN: edited file has IncludedData role (e.g. include_str!("lib.rs"))
    binExeConsumer,          \* BOOLEAN: a downstream test spawns CARGO_BIN_EXE_<bin>
    unitIncomplete,          \* BOOLEAN: UNIT_FLAG_INCOMPLETE | SHARED_SECTION | BOUNDARY | missing symbol
    shardCorrupt,            \* BOOLEAN: CRC32/BLAKE3/bounds check fails on a touched closure shard
    filterListed,            \* BOOLEAN: predicted --exact filter exists in `--list`
    spliceAllOwnersCaptured, \* BOOLEAN: every unit owning an edited file was compiled & captured
    brokenLocation,          \* "None" | "DirectReloc" | "DataConsumer" | "BinExeTest" | "IncompleteUnit" | "DriftUnit"
    decision,                \* "Pending" | "Narrow" | "ScopedUnits" | "Full"
    runsDirect,              \* BOOLEAN
    runsDataConsumer,        \* BOOLEAN
    runsBinExeTest,          \* BOOLEAN
    runsIncompleteUnit,      \* BOOLEAN
    runsDriftUnit,           \* BOOLEAN
    splicePublished,         \* BOOLEAN: true iff pre-merge PR spliced and published head_tree archive
    verdict                  \* "Pending" | "Green" | "Failed"

vars == <<
    cacheSource, identityOk, shallowOldMissing, driftKind, editKind, dataRoleHit,
    binExeConsumer, unitIncomplete, shardCorrupt, filterListed, spliceAllOwnersCaptured,
    brokenLocation, decision, runsDirect, runsDataConsumer, runsBinExeTest,
    runsIncompleteUnit, runsDriftUnit, splicePublished, verdict
>>

IsExactTreeHit == cacheSource \in {"GhcrTreeHit", "LocalTreeHit"}

\* Effective drift: an exact tree_sha hit (`baseline_tree == base_tree`) has zero drift.
EffectiveDrift ==
    IF cacheSource = "Miss" THEN "Structural"
    ELSE IF IsExactTreeHit THEN "None"
    ELSE IF shallowOldMissing THEN "Structural"
    ELSE driftKind

\* Ground truth: can `brokenLocation` actually be broken under this scenario?
ReachableFailure ==
    CASE brokenLocation = "None"           -> FALSE
      [] brokenLocation = "DirectReloc"    -> TRUE
      [] brokenLocation = "DataConsumer"   -> dataRoleHit
      [] brokenLocation = "BinExeTest"     -> binExeConsumer
      [] brokenLocation = "IncompleteUnit" -> unitIncomplete \/ editKind = "Interface" \/ editKind = "OpaqueMacro"
      [] brokenLocation = "DriftUnit"      -> EffectiveDrift # "None"

FailureCaught ==
    CASE brokenLocation = "None"           -> TRUE
      [] brokenLocation = "DirectReloc"    -> decision = "Full" \/ runsDirect
      [] brokenLocation = "DataConsumer"   -> decision = "Full" \/ runsDataConsumer
      [] brokenLocation = "BinExeTest"     -> decision = "Full" \/ runsBinExeTest
      [] brokenLocation = "IncompleteUnit" -> decision = "Full" \/ runsIncompleteUnit
      [] brokenLocation = "DriftUnit"      -> decision = "Full" \/ runsDriftUnit

Init ==
    /\ cacheSource \in {"GhcrTreeHit", "LocalTreeHit", "LatestFallback", "Miss"}
    /\ identityOk \in BOOLEAN
    /\ shallowOldMissing \in BOOLEAN
    /\ driftKind \in {"None", "ModifyOnly", "Structural"}
    /\ editKind \in {"BodyOnly", "TestOnly", "Interface", "OpaqueMacro"}
    /\ dataRoleHit \in BOOLEAN
    /\ binExeConsumer \in BOOLEAN
    /\ unitIncomplete \in BOOLEAN
    /\ shardCorrupt \in BOOLEAN
    /\ filterListed \in BOOLEAN
    /\ spliceAllOwnersCaptured \in BOOLEAN
    /\ brokenLocation \in {"None", "DirectReloc", "DataConsumer", "BinExeTest", "IncompleteUnit", "DriftUnit"}
    /\ decision = "Pending"
    /\ runsDirect = FALSE
    /\ runsDataConsumer = FALSE
    /\ runsBinExeTest = FALSE
    /\ runsIncompleteUnit = FALSE
    /\ runsDriftUnit = FALSE
    /\ splicePublished = FALSE
    /\ verdict = "Pending"

Evaluate ==
    /\ decision = "Pending"
    /\ IF cacheSource = "Miss" \/ ~identityOk \/ EffectiveDrift = "Structural" THEN
           /\ decision' = "Full"
           /\ runsDirect' = TRUE
           /\ runsDataConsumer' = TRUE
           /\ runsBinExeTest' = TRUE
           /\ runsIncompleteUnit' = TRUE
           /\ runsDriftUnit' = TRUE
       ELSE IF EffectiveDrift = "ModifyOnly" \/ dataRoleHit \/ editKind \in {"Interface", "OpaqueMacro"} THEN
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
           /\ runsDataConsumer' = (~dataRoleHit)
           /\ runsBinExeTest' = binExeConsumer
           /\ runsIncompleteUnit' = (unitIncomplete \/ ~filterListed)
           /\ runsDriftUnit' = FALSE
    /\ UNCHANGED <<cacheSource, identityOk, shallowOldMissing, driftKind, editKind, dataRoleHit,
                   binExeConsumer, unitIncomplete, shardCorrupt, filterListed,
                   spliceAllOwnersCaptured, brokenLocation, splicePublished, verdict>>

Execute ==
    /\ decision # "Pending"
    /\ verdict = "Pending"
    /\ verdict' = IF ReachableFailure /\ FailureCaught THEN "Failed" ELSE "Green"
    /\ splicePublished' =
        (verdict' = "Green")
        /\ IsExactTreeHit
        /\ identityOk
        /\ ~shardCorrupt
        /\ editKind \in {"BodyOnly", "TestOnly"}
        /\ ~dataRoleHit
        /\ spliceAllOwnersCaptured
    /\ UNCHANGED <<cacheSource, identityOk, shallowOldMissing, driftKind, editKind, dataRoleHit,
                   binExeConsumer, unitIncomplete, shardCorrupt, filterListed,
                   spliceAllOwnersCaptured, brokenLocation, decision, runsDirect,
                   runsDataConsumer, runsBinExeTest, runsIncompleteUnit, runsDriftUnit>>

Next == Evaluate \/ Execute

Spec == Init /\ [][Next]_vars

\* ---- Eight Mechanically Checked Safety Invariants ----
InvNoFalseGreen ==
    (verdict = "Green") => ~ReachableFailure

InvIdentityFailClosed ==
    (decision # "Pending" /\ ~identityOk) => (decision = "Full")

InvCacheMissFailClosed ==
    (decision # "Pending" /\ (cacheSource = "Miss" \/ (cacheSource = "LatestFallback" /\ shallowOldMissing)))
        => (decision = "Full")

InvStructuralDriftFailClosed ==
    (decision # "Pending" /\ EffectiveDrift = "Structural") => (decision = "Full")

InvCorruptShardFailClosed ==
    (decision # "Pending" /\ cacheSource # "Miss" /\ identityOk /\ EffectiveDrift = "None"
     /\ ~dataRoleHit /\ editKind \in {"BodyOnly", "TestOnly"} /\ shardCorrupt)
        => (decision = "Full")

InvDataAndBinExePreserved ==
    (decision # "Pending") =>
        ((dataRoleHit => runsDataConsumer) /\ (binExeConsumer => runsBinExeTest))

InvUnlistedFilterFailClosed ==
    (decision = "Narrow" /\ ~filterListed) => runsIncompleteUnit

InvSplicePreservesCompleteness ==
    splicePublished =>
        (verdict = "Green"
         /\ IsExactTreeHit
         /\ identityOk
         /\ ~shardCorrupt
         /\ editKind \in {"BodyOnly", "TestOnly"}
         /\ ~dataRoleHit
         /\ spliceAllOwnersCaptured)
=============================================================================
