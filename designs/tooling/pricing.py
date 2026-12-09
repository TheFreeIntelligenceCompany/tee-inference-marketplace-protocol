"""Client arithmetic reference for six-decimal settlement, including sub-micro token prices."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Schedule:
    # Integer micro-USDC per million tokens in each disjoint bucket.
    uncached: int
    cached: int
    visible: int
    reasoning: int

    def numerator(self, counts):
        rates = (self.uncached, self.cached, self.visible, self.reasoning)
        if len(counts) != 4 or any(type(v) is not int or not 0 <= v < 2**32 for v in (*rates,*counts)):
            raise ValueError('four uint32 rates and four uint32 disjoint counters required')
        return sum(rate * count for rate,count in zip(rates,counts))

    def cumulative_debit(self, counts):
        """One floor per cumulative request. Charge the increase since its last accepted prefix."""
        return self.numerator(counts) // 1_000_000

    def maximum(self, upper_counts):
        """Round a worst-case ceiling up so the buyer can reserve integer base units."""
        return (self.numerator(upper_counts) + 999_999) // 1_000_000


def break_even_gwei(gas, usd_per_eth, value_usd):
    if gas <= 0 or usd_per_eth <= 0 or value_usd < 0:
        raise ValueError('positive gas and ETH price required')
    return value_usd * 1e9 / (gas * usd_per_eth)
