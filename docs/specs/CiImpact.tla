---------------------------- MODULE CiImpact ----------------------------
(*
 * Formal TLA+ model of `carnage impact` (`crates/carnage/src/impact/`).
 *
 * Models the unified 4-boundary sound impact engine across:
 *   - File events: AddedTest, RemovedTest, DocsOnly, NoChange, TestOnly, BodyOnly, Interface
 *   - 4 closed-world Rust language boundaries:
 *       B1: HiddenSyntax (unknown macro / custom derive / #[path] / include!)
 *       B2: ImplicitDispatch (transitive impl Trait: Drop/Deref/Add/Display/dyn)
 *       B3: ImplicitEntry (static/const init, FFI/ctor, main() binary entrypoint)
 *       B4: NonTestTarget (harness=false, doctest, line!()/column!() shift)
 *   - Call-graph reachability from edited fn `f` to broken test `t` (direct, alias, or via boundary)
 *   - Feature unification across skipped crates
 *   - PushMain vs PR event
 *
 * Proves the core theorem:
 *   NoFalseGreenImpact: every reachable test/compile/clippy failure is selected
 *   (either directly in Scoped targets, or via fail-closed CrateClosure / Full).
 *
 * Mirrored 1:1 by exhaustive BFS + 10 adversarial mutant baits in
 * `crates/carnage/src/nemesis_tests.rs` (`model_check_ci_impact_invariants_and_baits`).
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    \* Edit kinds: "DocsOnly", "AddTest", "DelTest", "NoChange", "TestOnly", "BodyOnly", "Interface"
    EditKinds

VARIABLES
    event,            \* "PR" | "PushMain"
    editKind,         \* \in EditKinds
    refByOtherFile,   \* BOOLEAN -- doc included or test file referenced by #[path]/include!/Cargo.toml
    featureUnified,   \* BOOLEAN -- skipped crate unifies features on closure
    lineShiftedRefl,  \* BOOLEAN -- line count changed in file using line!()/column!()
    testCalledByOther,\* BOOLEAN -- edited #[test] is called as a helper by another #[test]
    directReach,      \* BOOLEAN -- broken test t reaches edited fn via visible token/alias chain
    boundaryHit,      \* "None" | "B1_Macro" | "B2_Trait" | "B3_Entry" | "B4_Harness" | "B4_Doctest"
    brokenKind,       \* "None" | "RdepClippy" | "EditedClippy" | "DirectTest" | "BoundaryTest" | "Doctest" | "HarnessTest" | "RefFile"
    mode,             \* "Pending" | "DocsOnly" | "NoChange" | "TestOnly" | "BodyOnly" | "ScopedCrates" | "Full"
    runEditedClippy,  \* BOOLEAN
    runRdepClippy,    \* BOOLEAN
    runDirectTest,    \* BOOLEAN
    runAllClosure,    \* BOOLEAN
    runDoctest,       \* BOOLEAN
    runHarnessTest,   \* BOOLEAN
    verdict           \* "Pending" | "Green" | "Failed"

vars == <<
    event, editKind, refByOtherFile, featureUnified, lineShiftedRefl, testCalledByOther,
    directReach, boundaryHit, brokenKind, mode, runEditedClippy, runRdepClippy,
    runDirectTest, runAllClosure, runDoctest, runHarnessTest, verdict
>>

\* Ground truth: can `brokenKind` actually be broken by this diff?
ReachableFailure ==
    CASE brokenKind = "None"         -> FALSE
      [] brokenKind = "RefFile"      -> refByOtherFile
      [] brokenKind = "RdepClippy"   -> editKind = "Interface"
      [] brokenKind = "EditedClippy" -> editKind # "DocsOnly" /\ editKind # "DelTest"
      [] brokenKind = "DirectTest"   ->
            (editKind = "AddTest")
            \/ (editKind = "TestOnly")
            \/ (editKind = "BodyOnly" /\ directReach)
            \/ (editKind = "Interface")
      [] brokenKind = "BoundaryTest" ->
            (editKind = "NoChange" /\ lineShiftedRefl)
            \/ (editKind = "TestOnly" /\ testCalledByOther)
            \/ (editKind = "BodyOnly" /\ (boundaryHit \in {"B1_Macro", "B2_Trait", "B3_Entry"} \/ lineShiftedRefl))
            \/ (editKind = "Interface")
      [] brokenKind = "Doctest"      ->
            editKind \in {"BodyOnly", "Interface"} /\ boundaryHit = "B4_Doctest"
      [] brokenKind = "HarnessTest"  ->
            editKind \in {"BodyOnly", "Interface"} /\ boundaryHit = "B4_Harness"

Init ==
    /\ event \in {"PR", "PushMain"}
    /\ editKind \in EditKinds
    /\ refByOtherFile \in BOOLEAN
    /\ featureUnified \in BOOLEAN
    /\ lineShiftedRefl \in BOOLEAN
    /\ testCalledByOther \in BOOLEAN
    /\ directReach \in BOOLEAN
    /\ boundaryHit \in {"None", "B1_Macro", "B2_Trait", "B3_Entry", "B4_Harness", "B4_Doctest"}
    /\ brokenKind \in {"None", "RdepClippy", "EditedClippy", "DirectTest", "BoundaryTest", "Doctest", "HarnessTest", "RefFile"}
    /\ mode = "Pending"
    /\ runEditedClippy = FALSE
    /\ runRdepClippy = FALSE
    /\ runDirectTest = FALSE
    /\ runAllClosure = FALSE
    /\ runDoctest = FALSE
    /\ runHarnessTest = FALSE
    /\ verdict = "Pending"

PlanAndExec ==
    /\ mode = "Pending"
    /\ IF event = "PushMain" \/ refByOtherFile \/ featureUnified
       THEN /\ mode' = "Full"
            /\ runEditedClippy' = TRUE
            /\ runRdepClippy' = TRUE
            /\ runDirectTest' = TRUE
            /\ runAllClosure' = TRUE
            /\ runDoctest' = TRUE
            /\ runHarnessTest' = TRUE
       ELSE IF editKind = "DocsOnly"
       THEN /\ mode' = "DocsOnly"
            /\ runEditedClippy' = FALSE
            /\ runRdepClippy' = FALSE
            /\ runDirectTest' = FALSE
            /\ runAllClosure' = FALSE
            /\ runDoctest' = FALSE
            /\ runHarnessTest' = FALSE
       ELSE IF editKind = "DelTest"
       THEN /\ mode' = "NoChange"
            /\ runEditedClippy' = FALSE
            /\ runRdepClippy' = FALSE
            /\ runDirectTest' = FALSE
            /\ runAllClosure' = FALSE
            /\ runDoctest' = FALSE
            /\ runHarnessTest' = FALSE
       ELSE IF editKind = "AddTest"
       THEN /\ mode' = "TestOnly"
            /\ runEditedClippy' = TRUE
            /\ runRdepClippy' = FALSE
            /\ runDirectTest' = TRUE
            /\ runAllClosure' = FALSE
            /\ runDoctest' = FALSE
            /\ runHarnessTest' = FALSE
       ELSE IF editKind = "NoChange" /\ ~lineShiftedRefl
       THEN /\ mode' = "NoChange"
            /\ runEditedClippy' = TRUE
            /\ runRdepClippy' = FALSE
            /\ runDirectTest' = FALSE
            /\ runAllClosure' = FALSE
            /\ runDoctest' = FALSE
            /\ runHarnessTest' = FALSE
       ELSE IF editKind = "TestOnly" /\ ~lineShiftedRefl /\ boundaryHit \notin {"B1_Macro", "B2_Trait", "B3_Entry"}
       THEN /\ mode' = "TestOnly"
            /\ runEditedClippy' = TRUE
            /\ runRdepClippy' = FALSE
            /\ runDirectTest' = TRUE
            /\ runAllClosure' = testCalledByOther
            /\ runDoctest' = FALSE
            /\ runHarnessTest' = FALSE
       ELSE IF editKind = "BodyOnly" /\ ~lineShiftedRefl /\ boundaryHit \notin {"B1_Macro", "B2_Trait", "B3_Entry"}
       THEN /\ mode' = "BodyOnly"
            /\ runEditedClippy' = TRUE
            /\ runRdepClippy' = FALSE
            /\ runDirectTest' = directReach
            /\ runAllClosure' = FALSE
            /\ runDoctest' = TRUE
            /\ runHarnessTest' = TRUE
       ELSE \* Interface edit OR Boundary 1/2/3/line-shift fail-closed -> full crate closure
            /\ mode' = "ScopedCrates"
            /\ runEditedClippy' = TRUE
            /\ runRdepClippy' = TRUE
            /\ runDirectTest' = TRUE
            /\ runAllClosure' = TRUE
            /\ runDoctest' = TRUE
            /\ runHarnessTest' = TRUE
    /\ LET caught ==
           CASE brokenKind = "None"         -> FALSE
             [] brokenKind = "RefFile"      -> (mode' = "Full")
             [] brokenKind = "RdepClippy"   -> runRdepClippy'
             [] brokenKind = "EditedClippy" -> runEditedClippy'
             [] brokenKind = "DirectTest"   -> (runDirectTest' \/ runAllClosure')
             [] brokenKind = "BoundaryTest" -> runAllClosure'
             [] brokenKind = "Doctest"      -> (runDoctest' \/ runAllClosure')
             [] brokenKind = "HarnessTest"  -> (runHarnessTest' \/ runAllClosure')
       IN verdict' = IF caught THEN "Failed" ELSE "Green"
    /\ UNCHANGED <<event, editKind, refByOtherFile, featureUnified, lineShiftedRefl,
                   testCalledByOther, directReach, boundaryHit, brokenKind>>

Stutter == /\ mode # "Pending" /\ UNCHANGED vars

Next == PlanAndExec \/ Stutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---
MainAlwaysFull     == (mode # "Pending" /\ event = "PushMain") => (mode = "Full")
NoFalseGreenImpact == (verdict = "Green") => ~ReachableFailure

Safety == MainAlwaysFull /\ NoFalseGreenImpact
========================================================================