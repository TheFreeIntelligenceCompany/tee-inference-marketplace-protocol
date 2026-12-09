"""Deterministic, single-pass buyer/keeper operations for an already selected chain and slot."""
from pathlib import Path

from eth_utils import keccak
from exchange import unseal


def offered(escrow, slot):
    events = escrow.events.Offered().get_logs(from_block=0, argument_filters={"slot": slot})
    if len(events) != 1:
        raise ValueError("expected one successful offer")
    return events[0]["args"]


def archived(directory, package_hash):
    path = Path(directory) / bytes(package_hash).hex()
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    return data if keccak(data) == package_hash else None


def inspect_offer(w3, escrow, slot, archive):
    offer = offered(escrow, slot)
    if archived(archive, offer["packageHash"]) is not None:
        return "retain"
    stage, deadline, *_ = escrow.functions.jobs(slot).call()
    if stage == 1 and w3.eth.get_block("latest").timestamp < deadline:
        return "challenge"
    return "unavailable"


def retrieve(w3, escrow, slot, reader, archive):
    offer = offered(escrow, slot)
    blob = archived(archive, offer["packageHash"])
    if blob is None:
        publications = escrow.events.Published().get_logs(from_block=0, argument_filters={"slot": slot})
        if len(publications) != 1:
            return None
        tx = w3.eth.get_transaction(publications[0]["transactionHash"])
        fn, args = escrow.decode_function_input(tx.input)
        if (tx.to != escrow.address or fn.fn_name != "publish"
                or escrow.functions.slotId(args["lane"], args["index"]).call() != slot):
            raise ValueError("publication mismatch")
        blob = args["encrypted"]
        if keccak(blob) != offer["packageHash"]:
            raise ValueError("published commitment mismatch")
    return unseal(slot, offer["job"], reader, blob, offer["release"])
