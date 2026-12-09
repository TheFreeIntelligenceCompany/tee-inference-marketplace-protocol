"""Local, matched lifecycle and fallback measurements for a two-lane funded batch."""
import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import secrets
import sys

from eth_abi import encode
from eth_utils import keccak
from nacl.exceptions import CryptoError
from web3.logs import DISCARD

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "B"))
from exchange import PrivateKey, SigningKey, request_id, seal, sign, unseal
from local_evm import address, local_chain


def leaf(position, job):
    return keccak(bytes([0, position]) + job)


def pair(left, right):
    return keccak(b"\x01" + left + right)


def merkle(values):
    return pair(pair(values[0], values[1]), pair(values[2], values[3]))


def proof(values, position):
    other = 2 if position < 2 else 0
    return [values[position ^ 1], pair(values[other], values[other+1])]


def hash_fields(types, fields):
    return keccak(encode(types, fields))


DOMAIN = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ITEM = keccak(text="Result(bytes32 batch,uint8 lane,uint8 position,bytes32 job,bytes32 countersHash,bytes32 ciphertextHash,bytes32 releaseHash)")
GROUP = keccak(text="LaneReceipt(bytes32 batch,uint8 lane,bytes32 root)")


def record_hash(batch, lane, p, item):
    job, counts, data, release = item
    return hash_fields(["bytes32","bytes32","uint8","uint8"]+["bytes32"]*4,
                       [ITEM,batch,lane,p,job,hash_fields(["uint32[4]"], [counts]),keccak(data),keccak(release)])


def typed(separator, body):
    return keccak(b"\x19\x01" + separator + body)


def private_slot(batch, lane, pos):
    return hash_fields(["bytes32","uint8","uint8"], [batch,lane,pos])


def deploy(w3, name, *args):
    artifact = json.loads((HERE / "out" / f"{name}.sol" / f"{name}.json").read_text())
    contract = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
    r = w3.eth.wait_for_transaction_receipt(contract.constructor(*args).transact({"from": w3.eth.accounts[0]}))
    assert r.status == 1
    return w3.eth.contract(address=r.contractAddress, abi=artifact["abi"])


@dataclass
class Measurements:
    rows: list = field(default_factory=list)

    def add(self, w3, receipt, phase):
        tx = w3.eth.get_transaction(receipt.transactionHash)
        self.rows.append(dict(phase=phase, gas=receipt.gasUsed, calldata_bytes=len(tx.input)))

    def report(self):
        return dict(transactions=len(self.rows), total_gas=sum(i["gas"] for i in self.rows),
                    calldata_bytes=sum(i["calldata_bytes"] for i in self.rows), receipts=self.rows)


def send(w3, fn, sender, measurements=None, phase=None):
    receipt = w3.eth.wait_for_transaction_receipt(fn.transact({"from":sender, "gas":8_000_000}))
    assert receipt.status == 1, fn.fn_name
    if measurements is not None:
        measurements.add(w3, receipt, phase)
    return receipt


class Benchmark:
    def __init__(self, w3, case):
        self.w3, self.case = w3, case
        self.buyer, self.relay, *self.payees = w3.eth.accounts[:4]
        self.meters = [SigningKey(), SigningKey()]
        self.reader = PrivateKey.generate()
        self.token = deploy(w3,"MockUSDC")
        self.b = deploy(w3,"BatchEscrow",self.token.address)
        deposit = case["reserve_per_job"] * case["jobs"]
        send(w3,self.token.functions.mint(self.buyer,deposit),self.buyer)
        send(w3,self.token.functions.approve(self.b.address,deposit),self.buyer)
        self.sep = hash_fields(["bytes32","bytes32","bytes32","uint256","address"],
                               [DOMAIN,keccak(text="BatchEscrow"),keccak(text="1"),w3.eth.chain_id,self.b.address])
        self.jobs = [[None]*4 for _ in range(2)]
        for i in range(8):  # Shared workload alternates providers.
            self.jobs[i%2][i//2] = request_id(secrets.token_bytes(32), b"mock-model-v1", f"request {i}".encode())
        self.leaves = [[leaf(p,j) for p,j in enumerate(jobs)] for jobs in self.jobs]
        lanes = [(self.payees[i],address(self.meters[i]),merkle(self.leaves[i])) for i in range(2)]
        self.config = (self.buyer,secrets.token_bytes(32),bytes(self.reader.public_key),
                       w3.eth.get_block("latest").timestamp + 3600,
                       case["reserve_per_job"],case["ceiling_per_job"],case["rates"],lanes)
        self.id = self.b.functions.idOf(self.config).call()

    def prepare(self):
        # The buyer's funding transaction already supplied the authorization, limits and Merkle paths.
        self.plain = [[secrets.token_bytes(self.case["response_bytes_per_job"]) for _ in range(4)] for _ in range(2)]
        self.items, self.singles, self.group_sigs = [], [], []
        for lane in range(2):
            items, singles, hashes = [], [], []
            for pos, job in enumerate(self.jobs[lane]):
                data, key = seal(private_slot(self.id,lane,pos), job, self.reader.public_key, self.plain[lane][pos])
                item = (job,self.case["counters"],data,key)
                ih = record_hash(self.id,lane,pos,item)
                digest = typed(self.sep,ih)
                assert digest == self.b.functions.oneDigest(self.id,lane,pos,item).call()
                singles.append(sign(self.meters[lane],digest))
                hashes.append(ih)
                items.append(item)
            gh = hash_fields(["bytes32","bytes32","uint8","bytes32"],[GROUP,self.id,lane,merkle(hashes)])
            digest = typed(self.sep,gh)
            assert digest == self.b.functions.fourDigest(self.id,lane,items).call()
            self.items.append(items)
            self.singles.append(singles)
            self.group_sigs.append(sign(self.meters[lane],digest))

    def settle(self, meters, fallback):
        for lane in range(2):
            if fallback:
                for p, item in enumerate(self.items[lane]):
                    path = proof(self.leaves[lane],p)
                    fn = self.b.functions.settleOne(self.config,lane,p,item,path,self.singles[lane][p])
                    send(self.w3,fn,self.relay,meters,"single receipt and proof")
            else:
                fn = self.b.functions.settleFour(self.config,lane,self.items[lane],self.group_sigs[lane])
                send(self.w3,fn,self.relay,meters,"four-job lane receipt")

    def recover(self):
        logs = self.b.events.Delivered().get_logs(from_block=0,argument_filters={"batch":self.id})
        positions = set()
        for event in logs:
            args = event.args
            lane, pos = args["lane"], args["position"]
            assert (lane,pos) not in positions and args["amount"] == self.case["actual_per_job"]
            receipt = self.w3.eth.get_transaction_receipt(event.transactionHash)
            tx = self.w3.eth.get_transaction(event.transactionHash)
            assert receipt.status == 1 and tx.to == self.b.address
            fn, fields = self.b.decode_function_input(tx.input)
            item = fields["r"] if fn.fn_name == "settleOne" else fields["results"][pos]
            assert keccak(item["ciphertext"]) == args["ciphertextHash"] and item["job"] == args["job"]
            slot = private_slot(self.id,lane,pos)
            plain = unseal(slot,item["job"],self.reader,item["ciphertext"],item["release"])
            assert plain == self.plain[lane][pos] and plain not in bytes(tx.input)
            try:
                unseal(slot,item["job"],PrivateKey.generate(),item["ciphertext"],item["release"])
            except CryptoError:
                pass
            else:
                raise AssertionError("observer opened response")
            positions.add((lane,pos))
        assert len(positions) == 8
        return len(positions)

    def lifecycle(self, opening, fallback=False):
        m = Measurements()
        m.add(self.w3,opening,"fund eight authorizations")
        self.settle(m,fallback)
        recovered = self.recover()
        expected = self.case["actual_per_job"] * 4
        refund = self.case["reserve_per_job"] * 8 - expected * 2
        for payee in self.payees:
            assert self.b.functions.credit(payee).call() == expected
            send(self.w3,self.b.functions.withdraw(),payee,m,"provider withdrawal")
            assert self.token.functions.balanceOf(payee).call() == expected
        assert self.b.functions.credit(self.buyer).call() == refund
        send(self.w3,self.b.functions.withdraw(),self.buyer,m,"buyer residual withdrawal")
        assert self.token.functions.balanceOf(self.buyer).call() == refund
        assert self.token.functions.balanceOf(self.b.address).call() == 0
        return {**m.report(),"total_paid":2 * expected,"returned":refund,"retrieved_jobs":recovered}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    case = json.loads((ROOT / "integration/workload.json").read_text())
    assert (case["jobs"],case["providers"],case["checkpoints_per_job"]) == (8,2,1)
    with local_chain() as w3:
        x = Benchmark(w3,case)
        opening = send(w3,x.b.functions.open(x.config,x.jobs),x.buyer)
        # Recover the authorization leaves from canonical opening calldata without the buyer.
        funded = x.b.events.Opened().process_receipt(opening, errors=DISCARD)
        assert len(funded) == 1 and funded[0].args["batch"] == x.id
        _, fields = x.b.decode_function_input(w3.eth.get_transaction(opening.transactionHash).input)
        x.leaves = [[leaf(p,j) for p,j in enumerate(jobs)] for jobs in fields["jobs"]]
        assert all(merkle(h) == x.config[-1][lane][2] for lane,h in enumerate(x.leaves))
        x.prepare()
        snap = w3.provider.make_request("evm_snapshot",[])["result"]
        result = x.lifecycle(opening)
        assert w3.provider.make_request("evm_revert",[snap])["result"]
        fallback = x.lifecycle(opening,True)
        output = {"mechanism":"Singleton escrow, two prepaid Merkle lanes, one signed four-job receipt per lane",
                  "jobs":8, "providers":2, "deposit":case["reserve_per_job"]*8,
                  "authorized_ceiling_sum":case["ceiling_per_job"]*8,
                  "evm":case["evm"], "client":w3.client_version, **result,
                  "all_individual_fallback":fallback,
                  "caveats":["Eight request commitments and both providers are known before funding.",
                             "Each provider has one trusted software meter, four nonoverlapping equal-cap tickets, one terminal settlement per ticket.",
                             "The reader needs direct contract submissions, retained canonical transaction input and the buyer key. Forwarded calls can require internal execution traces.",
                             "A released output may be readable before payment finality. Collection requires timely inclusion.",
                             "Excludes deployment, initial allowance, and fixture token/native balance creation for both paths."]}
        data = json.dumps(output,indent=2)
        if args.out:
            args.out.write_text(data+"\n")
        print(data)


if __name__ == "__main__":
    main()
