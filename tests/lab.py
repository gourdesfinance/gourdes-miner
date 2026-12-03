"""Regression-lab helpers: local anvil (pinned foundry image, loopback only), deploy of the CURRENT
GourdesMiner + Gourdes + EndpointV2Mock compiled in ../chain, anvil dev accounts (public throwaway
test keys only), and the pinned-config writer used by every test and by the e2e."""
import json, os, subprocess, time
from web3 import Web3
from Crypto.Hash import keccak as _keccak

HERE = os.path.dirname(os.path.abspath(__file__))
MINER = os.path.dirname(HERE)
CHAIN = os.path.join(MINER, 'chain')
IMAGE = 'ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46'
MAXU = (1 << 256) - 1
MAX_TARGET = MAXU >> 8

# anvil's standard dev accounts (publicly known, throwaway)
KEYS = {
    'deployer':   ('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80', '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266'),
    'hot':        ('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d', '0x70997970C51812dc3A010C7d01b50e0d17dc79C8'),
    'competitor': ('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a', '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'),
    'owner':      ('0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6', '0x90F79bf6EB2c4f870365E785982E1f101E93b906'),
}

MINER_ARTIFACT = os.path.join(CHAIN, 'out', 'GourdesMiner.sol', 'GourdesMiner.json')


def art(path):
    return json.load(open(os.path.join(CHAIN, 'out', path)))


def start_anvil(port, extra=()):
    cid = subprocess.run(['docker', 'run', '-d', '--rm', '--network', 'host', '--entrypoint', 'anvil', IMAGE,
                          '--host', '127.0.0.1', '--port', str(port), '--chain-id', '31337', *extra],
                         check=True, capture_output=True, text=True).stdout.strip()
    w3 = Web3(Web3.HTTPProvider(f'http://127.0.0.1:{port}'))
    for _ in range(150):
        try:
            w3.eth.chain_id
            return cid, w3
        except Exception:
            time.sleep(0.1)
    raise RuntimeError('anvil did not start')


def stop_anvil(cid):
    subprocess.run(['docker', 'kill', cid], capture_output=True)


def _deploy(w3, key, a, *args):
    acct = w3.eth.account.from_key(key)
    c = w3.eth.contract(abi=a['abi'], bytecode=a['bytecode']['object'])
    tx = c.constructor(*args).build_transaction({'from': acct.address,
                                                 'nonce': w3.eth.get_transaction_count(acct.address),
                                                 'gas': 15_000_000})
    h = w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction)
    r = w3.eth.wait_for_transaction_receipt(h)
    assert r['status'] == 1, r
    return w3.eth.contract(address=r['contractAddress'], abi=a['abi'])


def send(w3, key, fn, gas=500_000):
    acct = w3.eth.account.from_key(key)
    tx = fn.build_transaction({'from': acct.address,
                               'nonce': w3.eth.get_transaction_count(acct.address, 'pending'), 'gas': gas})
    return w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction)


def deploy(w3, budget=10**26, reward=10**18, halving=10**6, tst=60, retarget=10**6, target=MAX_TARGET, start=True):
    """Deploys EndpointV2Mock, Gourdes, GourdesMiner (current source, start() gate). Returns (token, miner)."""
    dk, da = KEYS['deployer']
    ep = _deploy(w3, dk, art('EndpointV2Mock.sol/EndpointV2Mock.json'), 1, da)
    nonce = w3.eth.get_transaction_count(da)
    from eth_utils import to_checksum_address, keccak
    import rlp
    miner_pred = to_checksum_address(keccak(rlp.encode([bytes.fromhex(da[2:]), nonce + 1]))[-20:])
    ga = art('Gourdes.sol/Gourdes.json')
    ctor = [x for x in ga['abi'] if x['type'] == 'constructor'][0]
    comp = [c['name'] for c in ctor['inputs'][-1]['components']]
    vals = {'maxLimit': 10**24, 'minLimit': 10**18, 'minWindow': 3600, 'maxWindow': 86400,
            'globalLimit': 10**24, 'globalWindow': 3600}
    bounds = tuple(vals[n] for n in comp)
    token = _deploy(w3, dk, ga, 'Gourdes', 'GOURDES', ep.address, da, miner_pred, budget, da, 0,
                    '0x0000000000000000000000000000000000000000',  # uncappedSender: none locally
                    bounds)
    miner = _deploy(w3, dk, art('GourdesMiner.sol/GourdesMiner.json'), token.address, budget, reward, halving,
                    tst, retarget, target, da)
    assert miner.address == miner_pred
    if start:
        w3.eth.wait_for_transaction_receipt(send(w3, dk, miner.functions.start()))
    return token, miner


def fund(w3, addr, eth=100):
    w3.provider.make_request('anvil_setBalance', [addr, hex(eth * 10**18)])


def code_hash(w3, addr):
    return '0x' + _keccak.new(digest_bits=256, data=bytes(w3.eth.get_code(addr))).hexdigest()


def make_config(w3, token, miner, path, rpc2=None, **over):
    """Writes the pinned config run.py requires: chain id, both addresses, both code hashes (computed
    from the HONEST w3 handed in — point it at the direct anvil, never at a stub), the ABI artifact,
    and test-friendly spend/gas/failure limits. Overrides via kwargs."""
    cfg = {
        'chain_id': 31337,
        'contract': miner.address,
        'token': token.address,
        'contract_code_hash': code_hash(w3, miner.address),
        'token_code_hash': code_hash(w3, token.address),
        'abi_file': MINER_ARTIFACT,
        'rpc2': rpc2,
        'confirmations': 1,
        'gas_caps': {'mine': 200_000, 'forward': 80_000, 'cancel': 25_000},
        'max_native_per_hour_wei': 10**18,
        'max_native_per_day_wei': 10**19,
        'max_consecutive_failures': 3,
        'unconfirmed_deadline_s': 60,
    }
    cfg.update(over)
    with open(path, 'w') as f:
        json.dump(cfg, f, indent=1)
    return path
