#!/usr/bin/env python3
"""End-to-end test for the GOURDES mining client (run.py) against the REAL GourdesMiner + Gourdes
token compiled from miner/chain (this worker's copy of contracts/), on a local anvil chain in the
pinned foundry Docker image (digest in contracts/DEPS.md), mining one block per second (--block-time 1:
the contract allows one solution per block, so an automine-only chain would stall after each solution).
Local loopback only; nothing touches a real chain. run.py gets a pinned --config (chain id, both
addresses, code hashes, ABI) and an explicit --gpu-uuid; only the GPU named by $GOURDES_TEST_GPU is ever opened.

Tests (each prints one RESULT line):
  T1 hours-window parser unit checks (pure python)
  T2 dry-run: solves and prints, sends nothing
  T3 keyfile permission enforcement (0644 rejected)
  T4 time window: outside the window the GPU stays idle
  T5 main loop: >=20 accepted solutions from run.py with a competing miner interleaving solutions
     (challenge changes under the GPU search), zero on-chain reverts from run.py, reward forwarding
     to the owner address every 5 solutions, stop file exits cleanly
  T6 stuck-tx handling: fee-bump replacement while automine is off, then a cancel replacement once
     the pending solution goes stale, then normal mining resumes
  T7 budget exhaustion: a 20-token budget with halvingInterval=1 mines down to reward 0; run.py
     exits 0 by itself, exactly once, no crash loop

The competitor mines on CPU from a second address. It defers its SUBMIT while run.py has a
transaction in flight (discoveries are serialized by anvil's automine; a same-millisecond
double-send is a block-inclusion race any client loses, not a stale-challenge bug), but it freely
lands solutions while run.py's GPU search is running — that is the staleness behavior under test.

Anvil dev keys only (publicly known test keys, never real funds).
"""
import json, os, shutil, subprocess, sys, threading, time
from datetime import datetime
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
MINER_DIR = os.path.dirname(HERE)
CHAIN_DIR = os.path.join(MINER_DIR, 'chain')
OUT = os.path.join(HERE, 'out')
PY = os.path.join(MINER_DIR, '.venv', 'bin', 'python')
RUN = os.path.join(MINER_DIR, 'run.py')
GPU = os.environ.get('GOURDES_TEST_GPU', '')  # full uuid of the one GPU the tests may open (nvidia-smi -L)
H_PER_S = 1.35e9   # measured kernel rate on this GPU; used to convert logged hashes into GPU-seconds
RPC_PORT = 8560
RPC = f'http://127.0.0.1:{RPC_PORT}'
MAXU = (1 << 256) - 1

# anvil's standard dev accounts (public test keys)
KEYS = {
    'deployer':   ('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80', '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266'),
    'hot':        ('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d', '0x70997970C51812dc3A010C7d01b50e0d17dc79C8'),
    'competitor': ('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a', '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'),
    'owner':      ('0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6', '0x90F79bf6EB2c4f870365E785982E1f101E93b906'),
    'hot2':       ('0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a', '0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65'),
}

sys.path.insert(0, MINER_DIR)
sys.path.insert(1, os.path.join(MINER_DIR, 'tests'))
import lab  # noqa: E402
from run import parse_hours, in_window  # noqa: E402
from Crypto.Hash import keccak as _k  # noqa: E402

RESULTS = []
def result(name, ok, detail=''):
    line = f"RESULT {name}: {'PASS' if ok else 'FAIL'} {detail}"
    print(line, flush=True)
    RESULTS.append((name, ok, line))

def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)

def k256(b):
    return _k.new(digest_bits=256, data=b).digest()

# --------------------------------------------------------------------------- chain plumbing
def start_anvil():
    return lab.start_anvil(RPC_PORT, ['--block-time', '1'])

CONFIGS = {}
def deploy(w3, budget, reward, halving, tst, retarget, target):
    token, miner = lab.deploy(w3, budget=budget, reward=reward, halving=halving, tst=tst,
                              retarget=retarget, target=target)
    cfg = os.path.join(OUT, f'config_{miner.address}.json')
    lab.make_config(w3, token, miner, cfg, max_native_per_hour_wei=10 * 10**18,
                    max_native_per_day_wei=100 * 10**18)
    CONFIGS[miner.address] = cfg
    return token.address, miner.address

MINER_ABI = json.load(open(os.path.join(CHAIN_DIR, 'out/GourdesMiner.sol/GourdesMiner.json')))['abi']
TOKEN_ABI = json.load(open(os.path.join(CHAIN_DIR, 'out/Gourdes.sol/Gourdes.json')))['abi']

def rpc_call(w3, method, params=None):
    r = w3.provider.make_request(method, params or [])
    assert 'error' not in r, f'{method}: {r}'
    return r.get('result')

# --------------------------------------------------------------------------- run.py harness
class MinerProc:
    def __init__(self, name, contract, extra, send_key=None):
        self.logf = os.path.join(OUT, f'{name}.log')
        self.stop_file = os.path.join(OUT, f'{name}.stop')
        self.status_file = os.path.join(OUT, f'{name}.status')
        for p in (self.logf, self.stop_file, self.status_file):
            if os.path.exists(p):
                os.remove(p)
        args = [PY, RUN, '--rpc', RPC, '--config', CONFIGS[contract], '--gpu-uuid', GPU,
                '--stop-file', self.stop_file, '--status-file', self.status_file,
                '--max-fee-gwei', '1000', '--max-solve-seconds', '25'] + extra
        if send_key:
            kf = os.path.join(OUT, f'{name}.key')
            with open(kf, 'w') as f:
                f.write(send_key)
            os.chmod(kf, 0o600)
            args += ['--send', '--keyfile', kf]
            if '--price-wei-per-gourde' not in extra:
                args += ['--no-profit-gate']
        self.fh = open(self.logf, 'w')
        self.p = subprocess.Popen(args, stdout=self.fh, stderr=subprocess.STDOUT, cwd=MINER_DIR)

    def events(self, ev=None):
        out = []
        try:
            with open(self.logf) as f:
                for line in f:
                    try:
                        j = json.loads(line)
                    except ValueError:
                        continue
                    if ev is None or j.get('ev') == ev:
                        out.append(j)
        except FileNotFoundError:
            pass
        return out

    def wait_event(self, ev, count=1, timeout=60):
        t0 = time.time()
        while time.time() - t0 < timeout:
            e = self.events(ev)
            if len(e) >= count:
                return e
            if self.p.poll() is not None and len(self.events(ev)) < count:
                e = self.events(ev)
                if len(e) >= count:
                    return e
                raise AssertionError(f'process exited (rc={self.p.returncode}) before {ev} x{count}; '
                                     f'tail: {open(self.logf).read()[-1500:]}')
            time.sleep(0.2)
        raise AssertionError(f'timeout waiting for {ev} x{count}; tail: {open(self.logf).read()[-1500:]}')

    def stop(self, timeout=45):
        open(self.stop_file, 'w').close()
        rc = self.p.wait(timeout=timeout)
        self.fh.close()
        return rc

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        self.fh.close()

    def in_flight(self):
        """True when run.py announced a solution/submission whose acceptance isn't logged yet."""
        evs = self.events()
        pend = 0
        for j in evs:
            if j['ev'] in ('solution', 'submitted'):
                pend = 1
            elif j['ev'] in ('accepted', 'reverted_onchain', 'stale_discard', 'cancel_sent',
                             'mining_finished', 'stale_abort', 'submit_error', 'skip_unprofitable',
                             'gas_over_ceiling', 'exit'):
                pend = 0
        return pend == 1

# --------------------------------------------------------------------------- competitor
class Competitor(threading.Thread):
    def __init__(self, w3, miner_c, key, addr, pacer=None, gap=1.0, instant=False):
        super().__init__(daemon=True)
        self.instant = instant       # mine the competitor's tx at once (evm_mine), like automine did
        from eth_account import Account
        self.w3, self.miner_c = w3, miner_c
        self.acct = Account.from_key(key)
        self.addr_b = bytes.fromhex(addr[2:])
        self.pacer = pacer           # callable: True => hold the submit
        self.gap = gap
        self.accepted = 0
        self.halt = threading.Event()

    def cpu_solve(self, ch, target):
        pre = ch + self.addr_b
        base = int.from_bytes(os.urandom(12), 'big') << 160
        i = 0
        while True:
            nonce = (base + i).to_bytes(32, 'big')
            if int.from_bytes(k256(pre + nonce), 'big') <= target:
                return nonce
            i += 1
            if i % 8192 == 0:
                if self.halt.is_set():
                    return None
                if bytes(self.miner_c.functions.challenge().call()) != ch:
                    return None  # stale: restart on the new challenge

    def run(self):
        while not self.halt.is_set():
            try:
                ch = bytes(self.miner_c.functions.challenge().call())
                tg = self.miner_c.functions.effectiveTarget().call()
                nonce = self.cpu_solve(ch, tg)
                if nonce is None:
                    continue
                while self.pacer and self.pacer() and not self.halt.is_set():
                    time.sleep(0.05)
                if bytes(self.miner_c.functions.challenge().call()) != ch:
                    continue
                fn = self.miner_c.functions.mine(int.from_bytes(nonce, 'big'))
                gas = fn.estimate_gas({'from': self.acct.address})
                tx = fn.build_transaction({'from': self.acct.address, 'nonce':
                                           self.w3.eth.get_transaction_count(self.acct.address),
                                           'gas': gas * 2, 'maxFeePerGas': 10**12,
                                           'maxPriorityFeePerGas': 10**7, 'chainId': 31337, 'type': 2})
                del tx['from']
                h = self.w3.eth.send_raw_transaction(self.acct.sign_transaction(tx).raw_transaction)
                if self.instant:
                    self.w3.provider.make_request('evm_mine', [])
                r = self.w3.eth.wait_for_transaction_receipt(h, timeout=30)
                if r['status'] == 1:
                    self.accepted += 1
                time.sleep(self.gap)
            except Exception:
                time.sleep(0.3)  # lost a race (estimate reverted) or RPC blip: retry

# --------------------------------------------------------------------------- tests
def t1_hours():
    tz = ZoneInfo('America/New_York')
    iv = parse_hours('sun-thu:19:00-08:00,fri:19:00-24:00,sat:00:00-24:00,sun:00:00-24:00')
    # (weekday 0=mon, hour, minute) -> expected
    cases = [(0, 7, 59, True), (0, 8, 0, False), (2, 12, 0, False), (2, 19, 0, True),
             (4, 18, 59, False), (4, 19, 0, True), (5, 3, 0, True), (5, 12, 0, True),
             (6, 23, 0, True), (6, 2, 0, True), (1, 0, 30, True), (3, 8, 1, False)]
    bad = []
    for wd, h, m, want in cases:
        wm = wd * 1440 + h * 60 + m
        got = any(a <= wm < b for a, b in iv)
        if got != want:
            bad.append((wd, h, m, want, got))
    always = parse_hours('always') is None
    result('T1-hours-parser', not bad and always, f'{len(cases)} boundary cases' + (f' FAILED={bad}' if bad else ''))

def t4_window(contract):
    now = datetime.now(ZoneInfo('America/New_York'))
    far_day = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'][(now.weekday() + 3) % 7]
    m = MinerProc('t4_window', contract, ['--sender', KEYS['owner'][1], '--hours', f'{far_day}:01:00-01:01'])
    try:
        t0 = time.time()
        while time.time() - t0 < 30:
            if os.path.exists(m.status_file) and 'state=window_wait' in open(m.status_file).read():
                break
            time.sleep(0.3)
        else:
            raise AssertionError('never reached window_wait')
        time.sleep(3)
        solved = m.events('solution')
        rc = m.stop()
        result('T4-time-window', rc == 0 and not solved, f'window_wait held, solutions={len(solved)}, exit={rc}')
    except Exception as e:
        m.kill()
        result('T4-time-window', False, str(e)[:300])

def main():
    os.makedirs(OUT, exist_ok=True)
    from web3 import Web3

    t1_hours()

    os.chmod(OUT, 0o700)   # run.py refuses a keyfile whose directory is group/world-writable
    anvil, _ = start_anvil()
    try:
        w3 = Web3(Web3.HTTPProvider(RPC, request_kwargs={'timeout': 10}))
        print(f'# anvil up (container {anvil[:12]}), chain id {w3.eth.chain_id}, block time 1 s', flush=True)

        # main instance: 10 GOURDES / solution, halving far away, target ~2^-20 (CPU-raceable)
        token, miner = deploy(w3, budget=500_000 * 10**18, reward=10 * 10**18, halving=1000,
                              tst=1, retarget=8, target=MAXU >> 20)
        print(f'# deployed TOKEN={token} MINER={miner}', flush=True)
        miner_c = w3.eth.contract(address=miner, abi=MINER_ABI)
        token_c = w3.eth.contract(address=token, abi=TOKEN_ABI)

        # ---- T2 dry-run: a solution is found, nothing is sent
        m = MinerProc('t2_dry', miner, ['--sender', KEYS['owner'][1], '--hours', 'always',
                                        '--batch', str(1 << 24), '--poll-interval', '0.15'])
        try:
            m.wait_event('solution', 1, timeout=90)
            time.sleep(1.5)
            rc = m.stop()
            sols_onchain = miner_c.functions.solutionCount().call()
            ok = rc == 0 and sols_onchain == 0 and not m.events('submitted')
            result('T2-dry-run', ok, f'solution printed, onchain solutionCount={sols_onchain}, '
                                     f'submitted={len(m.events("submitted"))}, exit={rc}')
        except Exception as e:
            m.kill(); result('T2-dry-run', False, str(e)[:300])

        # ---- T3 keyfile permissions
        badkey = os.path.join(OUT, 'bad.key')
        with open(badkey, 'w') as f:
            f.write(KEYS['hot'][0])
        os.chmod(badkey, 0o644)
        p = subprocess.run([PY, RUN, '--rpc', RPC, '--config', CONFIGS[miner], '--gpu-uuid', GPU, '--send',
                            '--keyfile', badkey, '--no-profit-gate', '--hours', 'always'], capture_output=True, text=True, timeout=30)
        ok = p.returncode != 0 and 'mode 600' in (p.stdout + p.stderr)
        result('T3-keyfile-mode', ok, f'exit={p.returncode}, msg={"mode 600" in (p.stdout + p.stderr)}')
        os.remove(badkey)

        # ---- T4 time window
        t4_window(miner)

        # ---- T5 main end-to-end with competitor
        m = MinerProc('t5_main', miner,
                      ['--hours', 'always', '--batch', str(1 << 16), '--sleep-between', '0.08',
                       '--poll-interval', '0.15', '--replace-after', '10',
                       '--price-wei-per-gourde', str(10**15), '--max-gas-reward-fraction', '0.25',
                       '--forward-to', KEYS['owner'][1], '--forward-every', '5'],
                      send_key=KEYS['hot'][0])
        comp = Competitor(w3, miner_c, KEYS['competitor'][0], KEYS['competitor'][1],
                          pacer=m.in_flight, gap=1.0, instant=os.environ.get('E2E_COMPETITOR_INSTANT', '1') == '1')
        comp.start()
        try:
            t0 = time.time()
            while time.time() - t0 < 300:
                acc = len(m.events('accepted'))
                if acc >= 20 and comp.accepted >= 5:
                    break
                if m.p.poll() is not None:
                    raise AssertionError(f'run.py exited early rc={m.p.returncode}: '
                                         f'{open(m.logf).read()[-1500:]}')
                time.sleep(1)
            comp.halt.set()
            rc = m.stop()
            acc = len(m.events('accepted'))
            reverts = len(m.events('reverted_onchain'))
            stale_aborts = len(m.events('stale_abort'))
            stale_discards = len(m.events('stale_discard'))
            forwards = len(m.events('forwarded'))
            # every run.py revert: did the competitor land a solution in the same block (a race no
            # client can see in advance) or not (a client bug)?
            same_blk = 0
            for ev_ in m.events('reverted_onchain'):
                rc_ = w3.eth.get_transaction_receipt('0x' + ev_['tx'].removeprefix('0x'))
                blk = w3.eth.get_block(rc_['blockNumber'], full_transactions=True)
                if any(t['from'] == KEYS['competitor'][1] and w3.eth.get_transaction_receipt(t['hash'])['status'] == 1
                       for t in blk['transactions']):
                    same_blk += 1
            hot_bal = token_c.functions.balanceOf(KEYS['hot'][1]).call()
            own_bal = token_c.functions.balanceOf(KEYS['owner'][1]).call()
            minted_to_hot = 10 * 10**18 * acc
            ok = (acc >= 20 and comp.accepted >= 5 and reverts == 0 and rc == 0
                  and forwards >= acc // 5 - 1 and forwards >= 1
                  and own_bal > 0 and hot_bal + own_bal == minted_to_hot
                  and hot_bal <= 5 * 10 * 10**18)
            result('T5-main-e2e', ok,
                   f'accepted={acc} competitor={comp.accepted} onchain_reverts={reverts} '
                   f'(same-block competitor races={same_blk}) stale_aborts={stale_aborts} stale_discards={stale_discards} forwards={forwards} '
                   f'owner_bal={own_bal/1e18:.0f} hot_bal={hot_bal/1e18:.0f} exit={rc}')
        except Exception as e:
            comp.halt.set(); m.kill()
            result('T5-main-e2e', False, str(e)[:400])
        comp.join(timeout=30)

        # ---- T6 stuck tx: replacement bump, then cancel after the solution goes stale
        rpc_call(w3, 'evm_setIntervalMining', [0])   # freeze the chain: txs stay pending
        rpc_call(w3, 'anvil_setAutomine', [False])   # (interval 0 alone may fall back to automine)
        rpc_call(w3, 'evm_mine')                     # one fresh block so OneSolutionPerBlock is clear
        m = MinerProc('t6_stuck', miner,
                      ['--hours', 'always', '--batch', str(1 << 24), '--poll-interval', '0.15',
                       '--replace-after', '6'], send_key=KEYS['hot'][0])
        try:
            sub = m.wait_event('submitted', 1, timeout=90)[0]
            rep = m.wait_event('replaced', 1, timeout=30)[0]      # fee bump while not stale
            # drop every pending tx from the hot key, land a competitor solution, expect a cancel
            def drop_hot():
                pool = rpc_call(w3, 'txpool_content')
                n = 0
                for sender, txs in (pool.get('pending') or {}).items():
                    if sender.lower() == KEYS['hot'][1].lower():
                        for _, t in txs.items():
                            rpc_call(w3, 'anvil_dropTransaction', [t['hash']]); n += 1
                return n
            dropped = drop_hot()
            ch = bytes(miner_c.functions.challenge().call())
            tg = miner_c.functions.effectiveTarget().call()
            comp2 = Competitor(w3, miner_c, KEYS['competitor'][0], KEYS['competitor'][1], gap=0.1)
            nonce = comp2.cpu_solve(ch, tg)
            fn = miner_c.functions.mine(int.from_bytes(nonce, 'big'))
            tx = fn.build_transaction({'from': comp2.acct.address,
                                       'nonce': w3.eth.get_transaction_count(comp2.acct.address),
                                       'gas': 300_000, 'maxFeePerGas': 10**12,
                                       'maxPriorityFeePerGas': 10**7, 'chainId': 31337, 'type': 2})
            del tx['from']
            w3.eth.send_raw_transaction(comp2.acct.sign_transaction(tx).raw_transaction)
            drop_hot()                      # a re-bump may have slipped in; clear it before mining
            rpc_call(w3, 'evm_mine')        # competitor's solution lands -> challenge changes
            cancel = m.wait_event('cancel_sent', 1, timeout=30)[0]
            time.sleep(0.5)
            rpc_call(w3, 'evm_mine')        # the cancel lands
            rpc_call(w3, 'evm_setIntervalMining', [1])
            m.wait_event('accepted', 1, timeout=60)  # mining resumed on the new challenge
            reverts = len(m.events('reverted_onchain'))
            rc = m.stop()
            ok = rc == 0 and reverts == 0
            result('T6-stuck-replace-cancel', ok,
                   f'submitted={sub["tx"][:12]} replaced={rep["tx"][:12]} dropped={dropped} '
                   f'cancel={cancel["tx"][:12]} resumed_accepted={len(m.events("accepted"))} '
                   f'onchain_reverts={reverts} exit={rc}')
        except Exception as e:
            m.kill()
            rpc_call(w3, 'evm_setIntervalMining', [1])
            result('T6-stuck-replace-cancel', False, str(e)[:400])

        # ---- T7 budget exhaustion (separate deployment: 20 GOURDES budget, halving every solution)
        token2, miner2 = deploy(w3, budget=20 * 10**18, reward=10 * 10**18, halving=1,
                                tst=60, retarget=100, target=MAXU >> 20)
        miner2_c = w3.eth.contract(address=miner2, abi=MINER_ABI)
        m = MinerProc('t7_budget', miner2,
                      ['--hours', 'always', '--batch', str(1 << 24), '--poll-interval', '0.1',
                       '--replace-after', '10'], send_key=KEYS['hot2'][0])
        try:
            rc = m.p.wait(timeout=240)
            acc = len(m.events('accepted'))
            fin = len(m.events('mining_finished'))
            reward_now = miner2_c.functions.currentReward().call()
            sols = miner2_c.functions.solutionCount().call()
            ok = rc == 0 and fin == 1 and acc == 64 and sols == 64 and reward_now == 0
            result('T7-budget-exhaustion', ok,
                   f'accepted={acc} onchain_solutions={sols} reward_now={reward_now} '
                   f'mining_finished_events={fin} exit={rc} (no restart loop: single clean exit)')
            m.fh.close()
        except Exception as e:
            m.kill(); result('T7-budget-exhaustion', False, str(e)[:400])

    finally:
        lab.stop_anvil(anvil)
    # GPU budget accounting: every run.py exit log carries the hashes it computed on the GPU
    hashes = 0
    for f in os.listdir(OUT):
        if f.endswith('.log'):
            for line in open(os.path.join(OUT, f)):
                try:
                    j = json.loads(line)
                except ValueError:
                    continue
                if j.get('ev') == 'exit':
                    hashes += int(j.get('hashes', 0))
    print(f'# GPU work: {hashes:.3e} hashes = ~{hashes / H_PER_S:.1f} GPU-seconds at full rate on {GPU}', flush=True)

    print('\n==== SUMMARY ====')
    for _, _, line in RESULTS:
        print(line)
    sys.exit(0 if all(ok for _, ok, _ in RESULTS) else 1)

if __name__ == '__main__':
    main()
