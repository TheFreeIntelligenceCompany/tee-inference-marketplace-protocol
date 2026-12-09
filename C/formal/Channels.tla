--------------------------- MODULE Channels ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Providers, Funds, MaxPrefix, RequireArchive
VARIABLES free, cap, produced, archived, paid, refunded, phase, expired,
          buyerUp, providerUp
vars == <<free, cap, produced, archived, paid, refunded, phase, expired,
          buyerUp, providerUp>>
Zero == [p \in Providers |-> 0]
Init == /\ free = Funds /\ cap = Zero /\ produced = Zero /\ archived = Zero
        /\ paid = Zero /\ refunded = Zero /\ phase = [p \in Providers |-> "unused"]
        /\ expired = FALSE /\ buyerUp = TRUE /\ providerUp = Providers

Fund(p,n) == /\ buyerUp /\ ~expired /\ phase[p] = "unused" /\ n <= free
             /\ free' = free - n /\ cap' = [cap EXCEPT ![p] = n]
             /\ phase' = [phase EXCEPT ![p] = "open"]
             /\ UNCHANGED <<produced,archived,paid,refunded,expired,buyerUp,providerUp>>
Produce(p) == /\ p \in providerUp /\ phase[p] = "open" /\ ~expired
              /\ produced[p] < cap[p]
              /\ produced' = [produced EXCEPT ![p] = @ + 1]
              /\ UNCHANGED <<free,cap,archived,paid,refunded,phase,expired,buyerUp,providerUp>>
Publish(p) == /\ p \in providerUp /\ ~expired
              /\ archived[p] < produced[p]
              /\ phase[p] = "open"
              /\ archived' = [archived EXCEPT ![p] = produced[p]]
              /\ UNCHANGED <<free,cap,produced,paid,refunded,phase,expired,buyerUp,providerUp>>
Stop(p) == /\ buyerUp /\ phase[p] = "open"
           /\ phase' = [phase EXCEPT ![p] = "stopped"]
           /\ UNCHANGED <<free,cap,produced,archived,paid,refunded,expired,buyerUp,providerUp>>
Claim(p) == /\ phase[p] \in {"open","stopped"} /\ ~expired
            /\ LET eligible == IF RequireArchive THEN archived[p] ELSE produced[p]
               IN /\ eligible > paid[p] /\ paid' = [paid EXCEPT ![p] = eligible]
            /\ UNCHANGED <<free,cap,produced,archived,refunded,phase,expired,buyerUp,providerUp>>
Tick == /\ ~expired /\ expired' = TRUE
        /\ UNCHANGED <<free,cap,produced,archived,paid,refunded,phase,buyerUp,providerUp>>
Recover(p) == /\ expired /\ phase[p] \in {"open","stopped"}
              /\ refunded' = [refunded EXCEPT ![p] = cap[p]-paid[p]]
              /\ free' = free + (cap[p]-paid[p])
              /\ phase' = [phase EXCEPT ![p] = "closed"]
              /\ UNCHANGED <<cap,produced,archived,paid,expired,buyerUp,providerUp>>
LoseBuyer == /\ buyerUp /\ buyerUp' = FALSE
             /\ UNCHANGED <<free,cap,produced,archived,paid,refunded,phase,expired,providerUp>>
LoseProvider(p) == /\ p \in providerUp /\ providerUp' = providerUp \ {p}
                   /\ UNCHANGED <<free,cap,produced,archived,paid,refunded,phase,expired,buyerUp>>
Next == Tick \/ LoseBuyer \/ \E p \in Providers :
            (\E n \in 1..MaxPrefix : Fund(p,n)) \/ Produce(p) \/ Publish(p) \/ Stop(p)
            \/ Claim(p) \/ Recover(p) \/ LoseProvider(p)
Spec == Init /\ [][Next]_vars /\ WF_vars(Tick) /\ (\A p \in Providers : WF_vars(Recover(p)))
RECURSIVE Total(_,_)
Total(f,S) == IF S = {} THEN 0 ELSE LET p == CHOOSE x \in S : TRUE
                                     IN f[p] + Total(f,S \ {p})
Held == [p \in Providers |-> IF phase[p] \in {"open","stopped"} THEN cap[p]-paid[p] ELSE 0]
Conserved == free + Total(Held,Providers) + Total(paid,Providers) = Funds
PaidDelivery == \A p \in Providers : paid[p] <= archived[p]
Bounded == \A p \in Providers : /\ archived[p] <= produced[p] /\ produced[p] <= cap[p]
                               /\ refunded[p] + paid[p] <= cap[p]
AllArchivedPaidAtExit == \A p \in Providers : phase[p] = "closed" => archived[p] = paid[p]
EventualExit == <> (expired /\ \A p \in Providers : phase[p] \in {"unused","closed"})
=======================================================================
