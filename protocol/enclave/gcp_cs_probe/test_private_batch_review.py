"""Offline regressions for read-only historical settleMany replay review."""

from types import SimpleNamespace as NS

import pytest
from eth_utils import to_checksum_address

import private_batch_review as batch_review
from private_relay import DEPOSIT, RATES, SELLER
from qwen_chain import CHAIN_ID, DELIVERY_CHANNEL_ADDRESS, TEST_USDC_ADDRESS
from test_private_relay import BUYER, METER_KEY, claim
from timp.wire import address_from_privkey, domain_separator


PRIOR = claim(channel=b"p" * 32, job=b"P" * 32)
CURRENT = claim(channel=b"c" * 32, job=b"C" * 32)
PRIOR_TX = "0x" + "11" * 32
CURRENT_TX = "0x" + "22" * 32
PRIOR_BLOCK = 100
CURRENT_BLOCK = 200
CURRENT_FUNDING_BLOCK = CURRENT_BLOCK - 2
AMOUNT = 3
PRIOR_BLOCK_HASH = b"a" * 32
CURRENT_BLOCK_HASH = b"b" * 32


class Reader:
    def __init__(self, *, chain_id=CHAIN_ID, contract=DELIVERY_CHANNEL_ADDRESS,
                 invalid_paid_state=False, malformed_paid_status=False,
                 reorg_after_anchor=False, malformed_receipt_status=False,
                 malformed_channel_status=False):
        self.buyer = BUYER
        self.provider = SELLER
        self.contract_address = DELIVERY_CHANNEL_ADDRESS
        self.token_address = TEST_USDC_ADDRESS
        self.w3 = NS(eth=NS(
            chain_id=chain_id,
            get_code=lambda _address: b"code",
            get_transaction=self._transaction,
            get_transaction_receipt=self._transaction_receipt,
            get_block=self._block,
        ))
        self.calls = []
        self.invalid_paid_state = invalid_paid_state
        self.malformed_paid_status = malformed_paid_status
        self.reorg_after_anchor = reorg_after_anchor
        self.malformed_receipt_status = malformed_receipt_status
        self.malformed_channel_status = malformed_channel_status
        self.block_reads = {}
        self.envelopes = {
            (PRIOR_TX, PRIOR.channel, PRIOR.receipt.job): (PRIOR, PRIOR_BLOCK, AMOUNT),
            (CURRENT_TX, CURRENT.channel, CURRENT.receipt.job): (CURRENT, CURRENT_BLOCK, AMOUNT),
        }
        state = self

        class Functions:
            @staticmethod
            def token():
                return NS(call=lambda: TEST_USDC_ADDRESS)

            @staticmethod
            def domainSeparator():
                return NS(call=lambda: domain_separator(CHAIN_ID, DELIVERY_CHANNEL_ADDRESS))

            @staticmethod
            def state(channel):
                provider_terms = (SELLER, address_from_privkey(METER_KEY), b"r" * 32,
                                  2_000_000_000, RATES, 0)
                def call(*, block_identifier):
                    if (bytes(channel) == CURRENT.channel
                            and block_identifier < CURRENT_FUNDING_BLOCK):
                        return (provider_terms, "0x0000000000000000000000000000000000000000",
                                0, 0, False)
                    spent = AMOUNT if bytes(channel) == PRIOR.channel or block_identifier >= CURRENT_BLOCK else 0
                    closed = 0 if state.malformed_channel_status else False
                    return (provider_terms, BUYER, DEPOSIT, spent, closed)
                return NS(call=call)

            @staticmethod
            def paidJob(channel, job):
                def call(*, block_identifier):
                    if state.malformed_paid_status:
                        return 1
                    if (state.invalid_paid_state and bytes(channel) == CURRENT.channel
                            and bytes(job) == CURRENT.receipt.job
                            and block_identifier == CURRENT_BLOCK):
                        return False
                    if bytes(channel) == PRIOR.channel and bytes(job) == PRIOR.receipt.job:
                        return block_identifier >= PRIOR_BLOCK
                    if bytes(channel) == CURRENT.channel and bytes(job) == CURRENT.receipt.job:
                        return block_identifier >= CURRENT_BLOCK
                    return False
                return NS(call=call)

            @staticmethod
            def settleMany(entries):
                def call(transaction, *, block_identifier):
                    state.calls.append((entries, transaction, block_identifier))
                    accepted = 0
                    for entry in entries:
                        channel, job = bytes(entry[0]), bytes(entry[4][0])
                        funded = (channel != CURRENT.channel
                                  or block_identifier >= CURRENT_FUNDING_BLOCK)
                        paid = ((channel == PRIOR.channel and block_identifier >= PRIOR_BLOCK)
                                or (channel == CURRENT.channel and block_identifier >= CURRENT_BLOCK))
                        if funded and not paid:
                            accepted += 1
                    return accepted
                return NS(call=call)

        class Contract:
            address = to_checksum_address(contract)
            functions = Functions()

        self.contract = Contract()

    def _transaction(self, tx_hash):
        block = PRIOR_BLOCK if tx_hash == PRIOR_TX else CURRENT_BLOCK
        block_hash = PRIOR_BLOCK_HASH if block == PRIOR_BLOCK else CURRENT_BLOCK_HASH
        return {"hash": bytes.fromhex(tx_hash[2:]), "blockNumber": block,
                "blockHash": block_hash, "to": DELIVERY_CHANNEL_ADDRESS}

    def _transaction_receipt(self, tx_hash):
        block = PRIOR_BLOCK if tx_hash == PRIOR_TX else CURRENT_BLOCK
        block_hash = PRIOR_BLOCK_HASH if block == PRIOR_BLOCK else CURRENT_BLOCK_HASH
        return {"transactionHash": bytes.fromhex(tx_hash[2:]), "blockNumber": block,
                "blockHash": block_hash,
                "status": True if self.malformed_receipt_status else 1}

    def _block(self, block_number):
        self.block_reads[block_number] = self.block_reads.get(block_number, 0) + 1
        block_hash = PRIOR_BLOCK_HASH if block_number == PRIOR_BLOCK else CURRENT_BLOCK_HASH
        if self.reorg_after_anchor and self.block_reads[block_number] > 1:
            block_hash = bytes([block_hash[0] ^ 1]) + block_hash[1:]
        return {"number": block_number, "hash": block_hash}

    def recover(self, tx_hash, channel, job):
        key = (tx_hash, bytes(channel), bytes(job))
        if key not in self.envelopes:
            raise ValueError("synthetic missing delivery")
        env, self.block, self.amount = self.envelopes[key]
        return env


def anchors():
    return (
        batch_review.DeliveryAnchor(BUYER, PRIOR.channel, PRIOR.receipt.job,
                                    PRIOR_TX, PRIOR_BLOCK, AMOUNT),
        batch_review.DeliveryAnchor(BUYER, CURRENT.channel, CURRENT.receipt.job,
                                    CURRENT_TX, CURRENT_BLOCK, AMOUNT),
    )


def test_replay_reviews_authenticated_pair_at_historical_blocks_without_writes():
    reader = Reader()
    prior, current = anchors()

    summary = batch_review.review_settle_many_replay(reader, prior, current)

    assert summary == {
        "accepted_counts": [0, 1, 1, 1, 0],
        "delivery_bytes": [len(PRIOR.encrypted), len(CURRENT.encrypted)],
        "blocks": {"prior": PRIOR_BLOCK, "current": CURRENT_BLOCK},
    }
    prepayment_block = CURRENT_BLOCK - 1
    assert [call[2] for call in reader.calls] == [prepayment_block] * 4 + [CURRENT_BLOCK]
    assert [call[1] for call in reader.calls] == [{"from": batch_review.KEEPER}] * 5
    assert reader.calls[0][0] == [PRIOR.as_claim_args()]
    assert reader.calls[1][0] == [CURRENT.as_claim_args()]
    assert reader.calls[2][0] == [PRIOR.as_claim_args(), CURRENT.as_claim_args()]
    assert reader.calls[3][0] == [CURRENT.as_claim_args(), PRIOR.as_claim_args()]
    assert reader.calls[4][0] == [PRIOR.as_claim_args(), CURRENT.as_claim_args()]


@pytest.mark.parametrize("field,value", [
    ("block", CURRENT_BLOCK + 1),
    ("amount", AMOUNT + 1),
    ("tx_hash", "0x" + "33" * 32),
])
def test_replay_refuses_changed_public_anchor(field, value):
    from dataclasses import replace

    reader = Reader()
    prior, current = anchors()
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(reader, prior, replace(current, **{field: value}))


def test_replay_refuses_wrong_chain_or_contract_target():
    prior, current = anchors()
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(Reader(chain_id=1), prior, current)
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(
            Reader(contract="0x0000000000000000000000000000000000000001"), prior, current)


def test_replay_refuses_paid_state_that_disagrees_with_the_claim_history():
    prior, current = anchors()
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(
            Reader(invalid_paid_state=True), prior, current)


def test_replay_refuses_malformed_paid_status():
    prior, current = anchors()
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(
            Reader(malformed_paid_status=True), prior, current)


@pytest.mark.parametrize("kwargs", [
    {"malformed_receipt_status": True},
    {"malformed_channel_status": True},
])
def test_replay_refuses_malformed_chain_status_types(kwargs):
    prior, current = anchors()
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(Reader(**kwargs), prior, current)


@pytest.mark.parametrize("field,value", [("block", True), ("amount", 3.0)])
def test_replay_refuses_non_integer_public_anchor_values(field, value):
    from dataclasses import replace

    prior, current = anchors()
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(
            Reader(), prior, replace(current, **{field: value}))


def test_replay_refuses_anchor_reorg_after_historical_calls():
    prior, current = anchors()
    with pytest.raises(batch_review.BatchReviewError):
        batch_review.review_settle_many_replay(
            Reader(reorg_after_anchor=True), prior, current)


def _cli_args():
    prior, current = anchors()
    args = ["--buyer", BUYER]
    for prefix, anchor in (("prior", prior), ("current", current)):
        args.extend([
            f"--{prefix}-channel", "0x" + anchor.channel.hex(),
            f"--{prefix}-job", "0x" + anchor.job.hex(),
            f"--{prefix}-tx", anchor.tx_hash,
            f"--{prefix}-block", str(anchor.block),
            f"--{prefix}-amount", str(anchor.amount),
        ])
    return args


def test_cli_outputs_only_fixed_public_summary(monkeypatch, capsys):
    monkeypatch.setattr(batch_review, "DeliveryReader", lambda *_args: Reader())

    assert batch_review.main(_cli_args()) == 0
    output = capsys.readouterr().out
    import json
    summary = json.loads(output)
    assert summary == {
        "ok": True,
        "accepted_counts": [0, 1, 1, 1, 0],
        "delivery_bytes": [len(PRIOR.encrypted), len(CURRENT.encrypted)],
        "blocks": {"prior": PRIOR_BLOCK, "current": CURRENT_BLOCK},
    }
    assert BUYER not in output and PRIOR_TX not in output and CURRENT_TX not in output
    assert PRIOR.encrypted.hex() not in output and CURRENT.encrypted.hex() not in output


def test_cli_sanitizes_verification_failures(monkeypatch, capsys):
    monkeypatch.setattr(batch_review, "DeliveryReader", lambda *_args: Reader(chain_id=1))

    assert batch_review.main(_cli_args()) == 1
    assert capsys.readouterr().out == '{"ok":false,"error":"verification_failed"}\n'
