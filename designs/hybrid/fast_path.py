"""Offline buyer appraisal for a pre-authorized terminal claim delivered before mining."""
from coincurve import PublicKey
from eth_utils import keccak
import client
from exchange import typed, unseal


def open_authorized(contract, domain, wire, voucher, expected_terms, buyer, reader):
    # A Web3 Contract with its local ABI is enough to decode. This function does no RPC.
    function, args = contract.decode_function_input(wire)
    provider, meter, reader_key, deadline, rates = expected_terms
    if not (function.fn_name == 'claim' and args['channel'] == voucher.channel
            and args['validUntil'] == voucher.valid_until <= deadline and args['ceiling'] == voucher.ceiling
            and bytes(reader.public_key) == reader_key):
        raise ValueError('unexpected enrollment or authorization')
    voucher.check_signature(domain,args['voucher'],buyer)
    receipt = args['receipt']
    encrypted, release = args['encrypted'], args['release']
    if not (receipt['job'] == voucher.job and receipt['packageHash'] == keccak(encrypted)
            and receipt['releaseHash'] == keccak(release)):
        raise ValueError('receipt commitment mismatch')
    counts = receipt['counters']
    amount = sum(r*c for r,c in zip(rates,counts)) // 1_000_000
    if not 0 < amount <= voucher.ceiling:
        raise ValueError('usage outside spending cap')
    h = typed(domain,['bytes32']*3 + ['uint32']*4 + ['bytes32']*2,
              [client.RECEIPT,voucher.channel,voucher.job,*counts,receipt['packageHash'],receipt['releaseHash']])
    sig = args['witness']
    if len(sig) != 65 or sig[-1] not in (27,28) or not 0 < int.from_bytes(sig[32:64],'big') <= client.HALF_ORDER:
        raise ValueError('invalid terminal signature')
    actual = PublicKey.from_signature_and_message(sig[:64]+bytes([sig[-1]-27]),h,hasher=None)
    if client.address(actual) != meter:
        raise ValueError('unexpected receipt signer')
    return unseal(voucher.channel,voucher.job,reader,encrypted,release), amount
