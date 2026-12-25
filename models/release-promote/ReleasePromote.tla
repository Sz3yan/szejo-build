---- MODULE ReleasePromote ----
EXTENDS Naturals, Sequences

CONSTANTS Commits, RequireApproval

None == "none"

VARIABLES built, live, previous, candidate, kind, stage, approval, switches

vars == <<built, live, previous, candidate, kind, stage, approval, switches>>

MaxSwitches == 4

Init ==
  /\ built = {}
  /\ live = None
  /\ previous = <<>>
  /\ candidate = None
  /\ kind = None
  /\ stage = "idle"
  /\ approval = None
  /\ switches = <<>>

Build(c) ==
  /\ c \notin built
  /\ built' = built \cup {c}
  /\ UNCHANGED <<live, previous, candidate, kind, stage, approval, switches>>

AskPromote(c) ==
  /\ stage = "idle"
  /\ c \in built
  /\ c # live
  /\ Len(switches) < MaxSwitches
  /\ candidate' = c
  /\ kind' = "promote"
  /\ stage' = "asked"
  /\ UNCHANGED <<built, live, previous, approval, switches>>

AskRollback ==
  /\ stage = "idle"
  /\ live # None
  /\ previous # <<>>
  /\ Len(switches) < MaxSwitches
  /\ candidate' = Head(previous)
  /\ kind' = "rollback"
  /\ stage' = "asked"
  /\ UNCHANGED <<built, live, previous, approval, switches>>

Approve ==
  /\ stage = "asked"
  /\ approval' = candidate
  /\ stage' = "checking"
  /\ UNCHANGED <<built, live, previous, candidate, kind, switches>>

SkipApproval ==
  /\ ~RequireApproval
  /\ stage = "asked"
  /\ stage' = "checking"
  /\ UNCHANGED <<built, live, previous, candidate, kind, approval, switches>>

Done ==
  /\ candidate' = None
  /\ kind' = None
  /\ stage' = "idle"
  /\ approval' = None

Refuse ==
  /\ stage = "asked"
  /\ Done
  /\ UNCHANGED <<built, live, previous, switches>>

Unhealthy ==
  /\ stage = "checking"
  /\ Done
  /\ UNCHANGED <<built, live, previous, switches>>

Healthy ==
  /\ stage = "checking"
  /\ live' = candidate
  /\ previous' =
       IF kind = "rollback"
       THEN Tail(previous)
       ELSE IF live = None THEN previous ELSE <<live>> \o previous
  /\ switches' = Append(switches, [commit |-> candidate, approved |-> approval = candidate])
  /\ Done
  /\ UNCHANGED built

Stop ==
  /\ stage = "idle"
  /\ Len(switches) = MaxSwitches
  /\ UNCHANGED vars

Next ==
  \/ \E c \in Commits : Build(c) \/ AskPromote(c)
  \/ AskRollback
  \/ Approve
  \/ SkipApproval
  \/ Refuse
  \/ Unhealthy
  \/ Healthy
  \/ Stop

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ built \subseteq Commits
  /\ live \in Commits \cup {None}
  /\ stage \in {"idle", "asked", "checking"}
  /\ Len(switches) <= MaxSwitches

NoUnapprovedLive ==
  \A i \in 1..Len(switches) : switches[i].approved

LiveIsBuilt ==
  live # None => live \in built

LiveIsLastSwitch ==
  IF switches = <<>> THEN live = None ELSE live = switches[Len(switches)].commit
====
