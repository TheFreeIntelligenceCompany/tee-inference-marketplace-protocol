"""Bound public Base Sepolia log reads for the private trial."""

# The public endpoint rejected a 401-block request with HTTP 413.
# Keep the head fixed across pages and preserve duplicates for the caller.
PAGE_BLOCKS = 180
MAX_LOG_SCAN_BLOCKS = 5_000_000


def read_logs(event, start_block, end_block, filters):
    if start_block < 0 or end_block < start_block:
        raise ValueError("invalid historical event range")
    if end_block - start_block + 1 > MAX_LOG_SCAN_BLOCKS:
        raise RuntimeError("historical event search exceeds the configured safety bound")
    result = []
    for low in range(start_block, end_block + 1, PAGE_BLOCKS):
        high = min(end_block, low + PAGE_BLOCKS - 1)
        result.extend(event.get_logs(from_block=low, to_block=high, argument_filters=filters))
    return result
