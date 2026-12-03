#!/usr/bin/env python3
"""Measures real gas of the three transaction types the client sends (mine, forward = ERC-20 transfer,
cancel = 0-value self-transfer) on the CURRENT contracts, including the worst cases: the very first
solution on a fresh contract (cold storage), a retarget on every solution (retarget interval 1), a
mine into a zero token balance (after a forward emptied the hot key), a forward to a fresh address.
Then checks run.py's default gas caps: cap >= 1.2 x worst measured (never blocks an honest tx) and
cap <= 3 x worst measured (still a meaningful bound). Prints one RESULT line and the numbers."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(1, os.path.dirname(HERE))
import lab, scenario
from Crypto.Hash import keccak


def k256(b):
    return keccak.new(digest_bits=256, data=b).digest()


def solve(miner, addr):
    ch = bytes(miner.functions.challenge().call()); tg = miner.functions.effectiveTarget().call()
    sb = bytes.fromhex(addr[2:])
    while True:
        n = os.urandom(32)
        if int.from_bytes(k256(ch + sb + n), 'big') <= tg:
            return int.from_bytes(n, 'big')


def main():
    import run
    port, = scenario.free_ports(1)
    cid, w3 = lab.start_anvil(port, [])
    try:
        token, miner = lab.deploy(w3, retarget=1)   # retarget runs on EVERY solution: worst case
        hk, hot = lab.KEYS['hot']; ok_, owner = lab.KEYS['owner']
        g = {'mine': [], 'forward': [], 'cancel': []}
        def mine_once():
            r = w3.eth.wait_for_transaction_receipt(lab.send(w3, hk, miner.functions.mine(solve(miner, hot)), gas=1_000_000))
            assert r['status'] == 1, r
            g['mine'].append(r['gasUsed'])
            w3.provider.make_request('evm_mine', [])
        for i in range(6):
            mine_once()
        # forward everything to a FRESH address (cold 0 -> nonzero balance slot), then mine into a zero balance
        fresh = w3.eth.account.create().address
        bal = token.functions.balanceOf(hot).call()
        r = w3.eth.wait_for_transaction_receipt(lab.send(w3, hk, token.functions.transfer(fresh, bal), gas=500_000))
        assert r['status'] == 1; g['forward'].append(r['gasUsed'])
        mine_once()
        bal = token.functions.balanceOf(hot).call()
        r = w3.eth.wait_for_transaction_receipt(lab.send(w3, hk, token.functions.transfer(owner, bal), gas=500_000))
        g['forward'].append(r['gasUsed'])
        acct = w3.eth.account.from_key(hk)
        tx = {'to': hot, 'value': 0, 'gas': 21000, 'nonce': w3.eth.get_transaction_count(hot), 'chainId': 31337,
              'maxFeePerGas': 10**10, 'maxPriorityFeePerGas': 10**8}
        r = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction))
        g['cancel'].append(r['gasUsed'])
        caps = run.Config.DEFAULT_GAS_CAPS
        worst = {k: max(v) for k, v in g.items()}
        # cancel is a plain 0-value transfer: 21000 is a protocol constant, so its band is [1x, 1.5x]
        lo = {'mine': 1.2, 'forward': 1.2, 'cancel': 1.0}; hi = {'mine': 3, 'forward': 3, 'cancel': 1.5}
        bad = {k: (worst[k], caps[k]) for k in caps if not (worst[k] * lo[k] <= caps[k] <= worst[k] * hi[k])}
        print('   measured gas:', json.dumps(g))
        print('   worst:', json.dumps(worst), ' default caps:', json.dumps(caps))
        ok = not bad
        print(f"RESULT GAS-caps-from-measured: {'PASS' if ok else 'FAIL'} worst mine={worst['mine']} "
              f"forward={worst['forward']} cancel={worst['cancel']}; caps {caps}; out of band (mine/forward [1.2x,3x], cancel [1x,1.5x]): {bad}",
              flush=True)
        return ok
    finally:
        lab.stop_anvil(cid)


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
