"""Return unused Base Sepolia deposits to the two test buyers after expiry."""
import argparse
import json

from qwen_buyer import credentials
from qwen_chain import Chain
from qwen_receipt import DEPOSIT, RATES, SELLER
from timp.wire import AUTH_EOA_ONLY

BUYERS = ("0xE51D7fC6d33445aE9a361717A2FEB2E2603B71E6", "0x23eF2E3C5887DB52a2549Ec9A30CeECc7b0859ef")


def refund_amount(state, buyer, paid, now):
    terms, owner, deposited, spent, _ = state
    if (buyer not in BUYERS or owner != buyer or terms[0] != SELLER or tuple(terms[4]) != RATES
            or terms[5] != AUTH_EOA_ONLY or deposited != DEPOSIT or spent != paid
            or not 0 < paid < DEPOSIT or now < terms[3]):
        raise ValueError("wrong or active channel")
    return DEPOSIT - paid


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("channel", type=bytes.fromhex)
    cli.add_argument("job", type=bytes.fromhex)
    cli.add_argument("paid", type=int)
    args = cli.parse_args()
    key, _ = credentials()
    chain = Chain(key, SELLER)
    f = chain.contract.functions
    buyer = chain.buyer
    state = f.state(args.channel).call()
    now = chain.w3.eth.get_block("latest")["timestamp"]
    amount = refund_amount(state, buyer, args.paid, now)
    if not f.paidJob(args.channel, args.job).call():
        raise ValueError("missing paid job")
    if f.credit(buyer).call() != (amount if state[4] else 0):
        raise ValueError("unexpected prior credit")
    closed = None
    if not state[4]:
        closed, _ = chain._send(f.close(args.channel))
        print("closed", closed, flush=True)
    if not f.state(args.channel).call()[4] or f.credit(buyer).call() != amount:
        raise ValueError("expected refund unavailable")
    balance = chain.token.functions.balanceOf(buyer)
    before = balance.call()
    tx, _ = chain._send(f.withdraw())
    if f.credit(buyer).call() or balance.call() - before != amount:
        raise ValueError("refund mismatch")
    print(json.dumps(dict(buyer=buyer, withdrawn=amount, tx=tx)))


if __name__ == "__main__":
    main()
