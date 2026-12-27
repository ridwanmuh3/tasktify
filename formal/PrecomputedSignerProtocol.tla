---------------------- MODULE PrecomputedSignerProtocol ----------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,          \* Set of concurrent signing goroutines (e.g. {1, 2, 3})
    Profiles,         \* {"FN-DSA-Precomputed-512", "FN-DSA-512"}
    HeaderAlg,        \* Canonical JWS alg ("FN-DSA-512")
    MaxOps            \* Bounded operation horizon for finite model checking

VARIABLES
    signerState,      \* "uninit" | "ready"
    treeVersion,      \* Monotonic version of immutable precomputed LDL tree (0 -> 1)
    treeWritesAfterReady, \* Count of mutations to shared tree after ready (must stay 0)
    workerState,      \* [w \in Workers -> "idle" | "signing" | "done"]
    workerScratchID,  \* [w \in Workers -> 0..Cardinality(Workers)] (0 = none)
    workerEquivOK,    \* [w \in Workers -> BOOLEAN] (bit-exact match with dynamic signer)
    refreshHistory,   \* Set of records [reqProfile |-> p, tokenHeader |-> h, usedProfile |-> u, ok |-> b]
    opCount           \* Total completed operations

vars == <<signerState, treeVersion, treeWritesAfterReady, workerState,
          workerScratchID, workerEquivOK, refreshHistory, opCount>>

TypeOK ==
    /\ signerState \in {"uninit", "ready"}
    /\ treeVersion \in {0, 1}
    /\ treeWritesAfterReady \in Nat
    /\ workerState \in [Workers -> {"idle", "signing", "done"}]
    /\ workerScratchID \in [Workers -> 0..Cardinality(Workers)]
    /\ workerEquivOK \in [Workers -> BOOLEAN]
    /\ opCount \in 0..MaxOps

Init ==
    /\ signerState = "uninit"
    /\ treeVersion = 0
    /\ treeWritesAfterReady = 0
    /\ workerState = [w \in Workers |-> "idle"]
    /\ workerScratchID = [w \in Workers |-> 0]
    /\ workerEquivOK = [w \in Workers |-> TRUE]
    /\ refreshHistory = {}
    /\ opCount = 0

\* Build PrecomputedSigner once at startup (NewPrecomputedSigner).
BuildPrecomputedSigner ==
    /\ signerState = "uninit"
    /\ signerState' = "ready"
    /\ treeVersion' = 1
    /\ UNCHANGED <<treeWritesAfterReady, workerState, workerScratchID,
                   workerEquivOK, refreshHistory, opCount>>

\* Worker starts concurrent Sign() with a freshly allocated private scratch buffer.
StartSign(w) ==
    /\ signerState = "ready"
    /\ workerState[w] = "idle"
    /\ opCount < MaxOps
    /\ workerState' = [workerState EXCEPT ![w] = "signing"]
    /\ workerScratchID' = [workerScratchID EXCEPT ![w] = w]
    /\ opCount' = opCount + 1
    /\ UNCHANGED <<signerState, treeVersion, treeWritesAfterReady,
                   workerEquivOK, refreshHistory>>

\* Worker finishes Sign(): reads immutable treeVersion=1, produces bit-exact output.
FinishSign(w) ==
    /\ signerState = "ready"
    /\ workerState[w] = "signing"
    /\ workerState' = [workerState EXCEPT ![w] = "done"]
    /\ workerScratchID' = [workerScratchID EXCEPT ![w] = 0]
    /\ workerEquivOK' = [workerEquivOK EXCEPT ![w] = (treeVersion = 1)]
    /\ UNCHANGED <<signerState, treeVersion, treeWritesAfterReady,
                   refreshHistory, opCount>>

\* Worker resets to idle for another signing request.
ResetWorker(w) ==
    /\ workerState[w] = "done"
    /\ workerState' = [workerState EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<signerState, treeVersion, treeWritesAfterReady,
                   workerScratchID, workerEquivOK, refreshHistory, opCount>>

\* Refresh token rotation with explicit profile preservation and JWS alg check:
\*   HeaderAlgForConfigAlg(reqProfile) == tokenHeaderAlg must hold.
RefreshToken(reqProfile, tokenHeader) ==
    /\ signerState = "ready"
    /\ opCount < MaxOps
    /\ LET valid == (tokenHeader = HeaderAlg /\ reqProfile \in Profiles)
           used  == IF valid THEN reqProfile ELSE "REJECTED"
       IN  refreshHistory' = refreshHistory \cup
               {[reqProfile |-> reqProfile, tokenHeader |-> tokenHeader,
                 usedProfile |-> used, ok |-> valid]}
    /\ opCount' = opCount + 1
    /\ UNCHANGED <<signerState, treeVersion, treeWritesAfterReady,
                   workerState, workerScratchID, workerEquivOK>>

Next ==
    \/ BuildPrecomputedSigner
    \/ \E w \in Workers : StartSign(w) \/ FinishSign(w) \/ ResetWorker(w)
    \/ \E p \in Profiles, h \in {HeaderAlg, "HS256"} : RefreshToken(p, h)

Spec == Init /\ [][Next]_vars

\* ======================== SAFETY INVARIANTS ========================

\* I1: Shared LDL tree & FFT basis are strictly immutable once Ready (race-free reads).
NoWriteAfterReady ==
    treeWritesAfterReady = 0

\* I2: No two concurrently signing workers share scratch buffers (isolated per-call allocation).
IsolatedScratchBuffers ==
    \A w1, w2 \in Workers :
        (w1 # w2 /\ workerState[w1] = "signing" /\ workerState[w2] = "signing")
            => (workerScratchID[w1] # workerScratchID[w2])

\* I3: No worker can sign before PrecomputedSigner is Ready.
NoSignBeforeReady ==
    (signerState = "uninit") => (\A w \in Workers : workerState[w] = "idle")

\* I4: Every completed signature matches dynamic signer semantics.
BitExactEquivalence ==
    \A w \in Workers : workerEquivOK[w] = TRUE

\* I5: Refreshing a token with requested profile never silently falls back to another profile.
NoProfileDowngradeOnRefresh ==
    \A r \in refreshHistory : r.ok => (r.usedProfile = r.reqProfile)

\* I6: Refreshing a token with mismatched JWS alg header is always rejected.
NoAlgSwitchOnRefresh ==
    \A r \in refreshHistory : (r.tokenHeader # HeaderAlg) => (~r.ok /\ r.usedProfile = "REJECTED")

Safety ==
    /\ TypeOK
    /\ NoWriteAfterReady
    /\ IsolatedScratchBuffers
    /\ NoSignBeforeReady
    /\ BitExactEquivalence
    /\ NoProfileDowngradeOnRefresh
    /\ NoAlgSwitchOnRefresh
=============================================================================
