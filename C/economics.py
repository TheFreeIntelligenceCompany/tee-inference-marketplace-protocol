"""Deterministic event simulation. Times, costs and identities are scenario inputs."""
from dataclasses import asdict, dataclass


@dataclass
class Metrics:
    honest_served: int = 0
    abusive_reservations: int = 0
    wasted_slot_ticks: int = 0
    bad_offers_selected: int = 0
    dispute_work: int = 0
    honest_disputes: int = 0


def simulate(guarded, identities=1, ticks=100, slots=8):
    """Each tick requests arrive in fixed order, then a dispute and a route are selected."""
    leases = []
    result = Metrics()
    for tick in range(ticks):
        leases = [(owner, until) for owner, until in leases if until > tick]
        for index in range(8):
            owner = index % identities
            if len(leases) < slots and (not guarded or all(x != owner for x, _ in leases)):
                leases.append((owner, tick + (2 if guarded else 8)))
                result.abusive_reservations += 1
        result.wasted_slot_ticks += len(leases)
        result.honest_served += min(2, slots - len(leases))
        # Cheapest unverified advertisement is fictitious. A recent completed canary
        # probe excludes it for this trace. A provider could pass then selectively stall.
        advertised = [(1, False), (3, True)]
        _, recent_success = min(x for x in advertised if x[1] or not guarded)
        result.bad_offers_selected += int(not recent_success)
        # One real dispute follows ten stale duplicates. Budget is three reviews/tick.
        disputes = [('stale', tick)] * 10 + [('eligible', tick)]
        reviewed = [d for d in disputes if not guarded or d[0] == 'eligible'][:3]
        result.dispute_work += len(reviewed)
        result.honest_disputes += sum(d[0] == 'eligible' for d in reviewed)
    return asdict(result)
