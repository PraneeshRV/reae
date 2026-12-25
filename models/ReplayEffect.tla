---------------------------- MODULE ReplayEffect ----------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Workers, MaxCrashes, Mode

VARIABLES pc, crashes, completion, effects

vars == <<pc, crashes, completion, effects>>

Init ==
    /\ pc = [w \in Workers |-> "start"]
    /\ crashes = [w \in Workers |-> 0]
    /\ completion = FALSE
    /\ effects = 0

Start(w) ==
    /\ pc[w] = "start"
    /\ pc' = [pc EXCEPT ![w] = "verified"]
    /\ UNCHANGED <<crashes, completion, effects>>

AtomicApply(w) ==
    /\ Mode = "atomic-effect-record"
    /\ pc[w] = "verified"
    /\ IF completion
          THEN /\ pc' = [pc EXCEPT ![w] = "committed"]
               /\ UNCHANGED <<crashes, completion, effects>>
          ELSE /\ pc' = [pc EXCEPT ![w] = "committed"]
               /\ completion' = TRUE
               /\ effects' = effects + 1
               /\ UNCHANGED crashes

BrokenApply(w) ==
    /\ Mode = "effect-before-record"
    /\ pc[w] = "verified"
    /\ IF completion
          THEN /\ pc' = [pc EXCEPT ![w] = "committed"]
               /\ UNCHANGED <<crashes, completion, effects>>
          ELSE /\ pc' = [pc EXCEPT ![w] = "effected"]
               /\ effects' = effects + 1
               /\ UNCHANGED <<crashes, completion>>

RecordResult(w) ==
    /\ Mode = "effect-before-record"
    /\ pc[w] = "effected"
    /\ pc' = [pc EXCEPT ![w] = "committed"]
    /\ completion' = TRUE
    /\ UNCHANGED <<crashes, effects>>

Return(w) ==
    /\ pc[w] = "committed"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<crashes, completion, effects>>

Crash(w) ==
    /\ pc[w] \in {"verified", "effected", "committed"}
    /\ crashes[w] < MaxCrashes
    /\ pc' = [pc EXCEPT ![w] = "start"]
    /\ crashes' = [crashes EXCEPT ![w] = @ + 1]
    /\ UNCHANGED <<completion, effects>>

Next == \E w \in Workers:
    Start(w) \/ AtomicApply(w) \/ BrokenApply(w) \/ RecordResult(w) \/ Return(w) \/ Crash(w)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ pc \in [Workers -> {"start", "verified", "effected", "committed", "done"}]
    /\ crashes \in [Workers -> 0..MaxCrashes]
    /\ completion \in BOOLEAN
    /\ effects \in 0..(Cardinality(Workers) * (MaxCrashes + 1))

AtMostOneEffect == effects <= 1

AtomicEffectLineage == (effects = 1) => completion

=============================================================================
