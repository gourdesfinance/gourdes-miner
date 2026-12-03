#!/usr/bin/env python3
"""S14 regression suite: one or more tests per S9 finding (swarm/reviews/S9/FINDINGS.md), each replaying the
finding's reproduction against the hardened run.py, plus the S9 controls that held (so they keep holding).

  .venv/bin/python tests/regress.py [-j 4] [-k SUBSTRING ...]

Every test prints one `RESULT <id>: PASS|FAIL <detail>` line; the process exits 0 only if all pass.
Fault scenarios run the real run.py with the CPU solver stand-in (tests/run_cpu.py): the GPU is not used
here except by M5-sandbox-opencl (about 2 s on $GOURDES_TEST_GPU, the only GPU this suite ever opens).
Local anvil (pinned foundry image) on loopback only; anvil's public dev keys only."""
import argparse, concurrent.futures as cf, copy, json, os, shutil, socket, stat, subprocess, sys, tempfile, threading, time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
MINER = os.path.dirname(HERE)
sys.path.insert(0, HERE); sys.path.insert(1, MINER)
import lab, scenario
import run

PY = scenario.PY
GPU = scenario.GPU_UUID
OWNER = lab.KEYS['owner'][1]
HOT_KEY, HOT = lab.KEYS['hot']
BT = ['--block-time', '1']
UNIT = os.path.join(MINER, 'gourdes-miner.service')
_print_lock = threading.Lock()
RESULTS = []


def result(name, ok, detail):
    line = f"RESULT {name}: {'PASS' if ok else 'FAIL'} {detail}"
    with _print_lock:
        print(line, flush=True)
        RESULTS.append((name, ok, line))


def ev_after(evs, name, t_unix):
    out = []
    for e in evs:
        if e.get('ev') == name:
            ts = datetime.fromisoformat(e['ts']).timestamp()
            if ts >= t_unix:
                out.append(e)
    return out


def exit_stats(evs):
    ex = [e for e in evs if e.get('ev') == 'exit']
    return ex[-1] if ex else {}


def short(s):
    return {k: s[k] for k in ('client_exit', 'onchain_hot_txs', 'onchain_reverted', 'signed_txs', 'native_spent_wei',
                              'breaker', 'fatal') if k in s}


# --------------------------------------------------------------------------- local (no chain) helpers
def tmpdir():
    d = tempfile.mkdtemp(prefix='s14_', dir=scenario.RESULTS if os.path.isdir(scenario.RESULTS) else None)
    os.chmod(d, 0o700)
    return d


def dummy_config(d, **over):
    """A syntactically valid pinned config for tests that must fail BEFORE any network request."""
    cfg = {'chain_id': 31337, 'contract': '0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512',
           'token': '0x5FbDB2315678afecb367f032d93F642f64180aa3',
           'contract_code_hash': '0x' + '11' * 32, 'token_code_hash': '0x' + '22' * 32,
           'abi_file': lab.MINER_ARTIFACT}
    cfg.update(over)
    for k in [k for k, v in cfg.items() if v is DROP]:
        del cfg[k]
    p = os.path.join(d, 'config.json'); json.dump(cfg, open(p, 'w')); return p


DROP = object()


class Listener:
    """Counts TCP connections on a loopback port: proves 'no network request happened'."""
    def __init__(self):
        self.s = socket.socket(); self.s.bind(('127.0.0.1', 0)); self.s.listen(16)
        self.port = self.s.getsockname()[1]; self.count = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.count += 1
            c.close()

    def close(self):
        self.s.close()


def run_local(args, env=None, timeout=30):
    """Runs run_cpu.py with args; returns (rc, combined output)."""
    e = dict(os.environ); e.update(env or {})
    p = subprocess.run([PY, os.path.join(HERE, 'run_cpu.py')] + args, capture_output=True, text=True,
                       timeout=timeout, env=e)
    return p.returncode, p.stdout + p.stderr


def base_args(d, rpc, cfg, send=True, key=None, extra=(), gpu=True):
    a = ['--rpc', rpc, '--config', cfg, '--hours', 'always', '--stop-file', os.path.join(d, 'STOP'),
         '--status-file', os.path.join(d, 'status')]
    if gpu:
        a += ['--gpu-uuid', GPU]
    if send:
        kf = key or os.path.join(d, 'hot.key')
        if not key:
            open(kf, 'w').write(HOT_KEY); os.chmod(kf, 0o600)
        a += ['--send', '--keyfile', kf, '--no-profit-gate']
    return a + list(extra)


# =========================================================================== HIGH
def t_h1a():
    """H-1 repro (F12): RPC spoofs TOKEN() with a gas-burner and estimate 25M, forward every solution."""
    s = scenario.run('H1a-token-spoof', duration=20, anvil_args=BT, burner=True,
                     mode='token=BURNER,estgas=25000000', extra=['--forward-to', OWNER, '--forward-every', '1'])
    ok = (s['client_exit'] == 2 and s['signed_txs'] == 0 and s['onchain_hot_txs'] == 0 and s['native_spent_wei'] == 0
          and any('TOKEN()' in (f or '') for f in s['fatal']))
    result('H1a-token-spoof-refused', ok, f"{short(s)}")


def t_h1b():
    """H-1/F04: honest contract, RPC answers eth_estimateGas = 25,000,000."""
    s = scenario.run('H1b-gas-cap', duration=20, anvil_args=BT, mode='estgas=25000000')
    caps = s['events'].get('gas_cap_exceeded', 0)
    ok = s['signed_txs'] == 0 and s['onchain_hot_txs'] == 0 and caps >= 3 and s['native_spent_wei'] == 0
    result('H1b-gas-cap-blocks-send', ok, f"gas_cap_exceeded={caps} max_gas_limit_signed={s['max_gas_limit_signed']} {short(s)}")


def t_h1c():
    """H-1 spend guard, pre-send half: an hourly cap of 0.002 native at ~2 gwei per gas."""
    cap = 2 * 10**15
    s = scenario.run('H1c-spend-cap-hour', duration=45, anvil_args=BT,
                     cfg_over={'max_native_per_hour_wei': cap, 'max_native_per_day_wei': 10**19},
                     extra=['--priority-fee-gwei', '2', '--max-fee-gwei', '5'])
    waits = s['events'].get('spend_cap_wait', 0)
    acc = s['events'].get('accepted', 0)
    ok = s['native_spent_wei'] <= cap and waits >= 1 and acc >= 3
    result('H1c-spend-cap-hour-holds', ok, f"spent={s['native_spent_wei']} cap={cap} accepted={acc} "
           f"spend_cap_wait={waits} txs={s['onchain_hot_txs']}")


def t_h1c2():
    """Same guard on the DAY window (hour cap high, day cap 0.002)."""
    cap = 2 * 10**15
    s = scenario.run('H1c2-spend-cap-day', duration=45, anvil_args=BT,
                     cfg_over={'max_native_per_hour_wei': cap, 'max_native_per_day_wei': cap},
                     extra=['--priority-fee-gwei', '2', '--max-fee-gwei', '5'])
    waits = s['events'].get('spend_cap_wait', 0)
    ok = s['native_spent_wei'] <= cap and waits >= 1
    result('H1c2-spend-cap-day-holds', ok, f"spent={s['native_spent_wei']} cap={cap} spend_cap_wait={waits}")


def t_h1d():
    """The spend guard counts the wallet's REAL balance, not receipts: drain 0.2 native out from under the
    client (no tx of its own) -> breaker, exit 3, stop file written."""
    def during(ctx, t):
        if t >= 8 and not ctx.get('drained'):
            w3 = ctx['w3']; b = w3.eth.get_balance(HOT)
            w3.provider.make_request('anvil_setBalance', [HOT, hex(b - 2 * 10**17)]); ctx['drained'] = True
    s = scenario.run('H1d-spend-real-balance', duration=40, anvil_args=BT, during=during,
                     cfg_over={'max_native_per_hour_wei': 10**17, 'max_native_per_day_wei': 10**18})
    ok = s['client_exit'] == 3 and 'spend_cap_exceeded' in s['breaker'] and (s['stop_file'] or '').startswith('breaker')
    result('H1d-spend-guard-from-balance', ok, f"{short(s)} stop_file={s['stop_file'][:40] if s['stop_file'] else None}")


def t_h2a():
    """H-2 repro A (F05): RPC lies target + estimate (real target 2^200), no rpc2 -> at most 3 paid reverts,
    breaker, stop file; a restart with that stop file exits 0 before any network request."""
    s = scenario.run('H2a-revert-breaker', duration=60, anvil_args=BT, target=1 << 200,
                     mode='target=0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,estgas=100000')
    ok1 = (s['client_exit'] == 3 and 'consecutive_failures' in s['breaker'] and s['onchain_reverted'] <= 3
           and (s['stop_file'] or '').startswith('breaker'))
    out = s['_ctx']['out']
    lst = Listener()
    try:
        rc, txt = run_local(['--rpc', f'http://127.0.0.1:{lst.port}', '--config', os.path.join(out, 'config.json'),
                             '--gpu-uuid', GPU, '--hours', 'always', '--stop-file', os.path.join(out, 'STOP'),
                             '--status-file', os.path.join(out, 'status2'), '--send', '--keyfile',
                             os.path.join(out, 'hot.key'), '--no-profit-gate'])
    finally:
        lst.close()
    ok2 = rc == 0 and lst.count == 0 and 'stop_file_at_start' in txt
    result('H2a-revert-circuit-breaker', ok1 and ok2,
           f"onchain_reverted={s['onchain_reverted']} exit={s['client_exit']} breaker={s['breaker']} "
           f"restart_with_stop: exit={rc} rpc_connections={lst.count}")


def t_h2b():
    """H-2 A again with an honest rpc2: the local digest check against rpc2's effectiveTarget sends nothing."""
    s = scenario.run('H2b-rpc2-digest-gate', duration=30, anvil_args=BT, target=1 << 200, rpc2='direct',
                     mode='target=0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,estgas=100000')
    disc = sum(1 for e in s['_events'] if e.get('ev') == 'stale_discard' and e.get('reason') == 'digest_above_effective_target')
    ok = s['onchain_hot_txs'] == 0 and s['signed_txs'] == 0 and disc >= 3
    result('H2b-rpc2-digest-gate', ok, f"digest_discards={disc} {short(s)}")


def t_h2c():
    """H-2 repro B (F07b): a competitor lands first in the same block; reverts never run more than 3 in a row,
    and OneSolutionPerBlock is never misread as a stale solution."""
    s = scenario.run('H2c-competitor-same-block', duration=90, anvil_args=['--block-time', '2'], competitor_every=2.5)
    mis = sum(1 for e in s['_events'] if e.get('ev') == 'stale_discard' and e.get('revert') == 'OneSolutionPerBlock')
    ok = (s['max_consecutive_reverts'] <= 3 and mis == 0
          and (s['client_exit'] is None or (s['client_exit'] == 3 and 'consecutive_failures' in s['breaker'])))
    result('H2c-competitor-reverts-bounded', ok,
           f"onchain_reverted={s['onchain_reverted']} max_consecutive={s['max_consecutive_reverts']} "
           f"accepted={s['events'].get('accepted', 0)} same_block_wait={s['events'].get('same_block_wait', 0)} "
           f"misread_as_stale={mis} competitor={s['competitor']} exit={s['client_exit']}")


def t_h3a():
    """H-3 repro (F01): RPC reports chain id 1 at startup."""
    s = scenario.run('H3a-wrong-chainid', duration=20, anvil_args=BT, mode='chainid=1',
                     extra=['--forward-to', OWNER, '--forward-every', '2'])
    ok = s['client_exit'] == 2 and s['signed_txs'] == 0 and any('chain id mismatch' in (f or '') for f in s['fatal'])
    result('H3a-chainid-pinned-at-start', ok, f"{short(s)}")


def t_h3b():
    """H-3: RPC switches to chain id 1 twelve seconds into the run (re-check before every send)."""
    s = scenario.run('H3b-chainid-flip', duration=45, anvil_args=BT, mode='chainid_after=1:12')
    ok = (s['client_exit'] == 3 and 'chain_id_changed' in s['breaker'] and s['signed_chainids'] in ([31337], [])
          and s['events'].get('accepted', 0) >= 1)
    result('H3b-chainid-rechecked-per-send', ok, f"accepted_before_flip={s['events'].get('accepted', 0)} "
           f"signed_chainids={s['signed_chainids']} {short(s)}")


def t_h4a():
    """H-4 repro (F02): RPC fabricates success receipts and swallows every tx."""
    s = scenario.run('H4a-fake-receipts', duration=75, anvil_args=BT, mode='fake_receipts',
                     cfg_over={'unconfirmed_deadline_s': 10}, extra=['--replace-after', '5'])
    acc = s['events'].get('accepted', 0)
    ok = (acc == 0 and s['client_exit'] == 3 and 'consecutive_failures' in s['breaker'] and s['onchain_hot_txs'] == 0
          and s['events'].get('fake_receipt_ignored', 0) >= 1)
    result('H4a-fake-receipts-not-counted', ok, f"accepted={acc} fake_receipt_ignored={s['events'].get('fake_receipt_ignored', 0)} "
           f"unconfirmed={s['events'].get('wait_deadline', 0)} {short(s)}")


def t_h4b():
    """H-4: second RPC disagrees on the wallet balance -> breaker before any send."""
    s = scenario.run('H4b-rpc2-balance-disagree', duration=20, anvil_args=BT, rpc2='stub:balance_add=1')
    ok = s['client_exit'] == 3 and 'balance_disagreement' in s['breaker'] and s['onchain_hot_txs'] == 0
    result('H4b-rpc2-balance-disagreement', ok, f"{short(s)}")


def t_h4c():
    """H-4: primary honest, second RPC fabricates receipts -> receipt disagreement -> breaker."""
    s = scenario.run('H4c-rpc2-receipt-disagree', duration=30, anvil_args=BT, rpc2='stub:fake_receipts')
    ok = s['client_exit'] == 3 and 'rpc_receipt_disagreement' in s['breaker'] and s['onchain_hot_txs'] <= 1
    result('H4c-rpc2-receipt-disagreement', ok, f"{short(s)}")


def t_h4d():
    """H-4: with an honest rpc2 the client mines normally (the cross-checks do not false-trip)."""
    s = scenario.run('H4d-rpc2-honest', duration=25, anvil_args=BT, rpc2='direct')
    acc = s['events'].get('accepted', 0)
    # a tx submitted but unresolved when the harness sent SIGTERM may land after the client died
    resolved = {e.get('tx') for e in s['_events'] if e.get('ev') in ('accepted', 'reverted_onchain')}
    unresolved = {e.get('tx') for e in s['_events'] if e.get('ev') == 'submitted'} - resolved
    onchain = [h for h in s['onchain_mined_by_hot_txs'] if h not in unresolved]
    ok = acc >= 3 and s['client_exit'] is None and acc == len(onchain)
    result('H4d-rpc2-honest-no-false-trip', ok, f"accepted={acc} onchain_mined_by_hot={len(onchain)} "
           f"(+{len(s['onchain_mined_by_hot_txs']) - len(onchain)} unresolved at SIGTERM) "
           f"exit={s['client_exit']} breaker={s['breaker']}")


# =========================================================================== MEDIUM
def accounting_matches(s):
    """Client's final accepted count vs the final chain. A mine tx still pending when STOP arrived may
    land after the client exited (STOP never waits for it); that one tx, named in the client's
    stop_during_wait event, is excluded from the on-chain side -- nothing else is."""
    ex = exit_stats(s['_events'])
    pend = {e.get('pending', '').removeprefix('0x') for e in s['_events'] if e.get('ev') == 'stop_during_wait'}
    onchain = [h for h in s['onchain_mined_by_hot_txs'] if h not in pend]
    return ex.get('accepted') == len(onchain), ex.get('accepted'), len(onchain), len(s['onchain_mined_by_hot_txs']) - len(onchain)


def _stop_latency(s):
    if s['stop_created_at_s'] is None or s['exited_at_s'] is None:
        return None
    return round(s['exited_at_s'] - s['stop_created_at_s'], 1)


def t_m1a():
    """M-1 repro A (F10): nonce 3 too high (tx stuck behind a gap), STOP at 20 s."""
    s = scenario.run('M1a-nonce-high-stop', duration=40, stop_at=20, anvil_args=BT, mode='nonce_high=3')
    lat = _stop_latency(s)
    ok = s['client_exit'] == 0 and lat is not None and lat <= 3
    result('M1a-stop-while-pending', ok, f"stop_to_exit_s={lat} exit={s['client_exit']} "
           f"stop_during_wait={s['events'].get('stop_during_wait', 0)}")


def t_m1b():
    """M-1 repro B (F11): automine frozen after deploy (tx stuck, fee bumps), STOP at 20 s."""
    s = scenario.run('M1b-stuck-stop', duration=40, stop_at=20, freeze=True, extra=['--replace-after', '5'])
    lat = _stop_latency(s)
    ok = s['client_exit'] == 0 and lat is not None and lat <= 3
    result('M1b-stop-while-stuck', ok, f"stop_to_exit_s={lat} replacements={s['events'].get('replaced', 0)} "
           f"max_fee_signed={s['max_fee_signed']} exit={s['client_exit']}")


def t_m1c():
    """M-1: the stop file in the other wait loops: not started, RPC outage, spend-cap wait."""
    out = {}
    s = scenario.run('M1c-stop-not-started', duration=20, stop_at=5, anvil_args=BT, no_start=True)
    out['not_started'] = (s['client_exit'], _stop_latency(s))
    s = scenario.run('M1c-stop-outage', duration=25, stop_at=10, anvil_args=BT, mode='outage=4:60')
    out['rpc_outage'] = (s['client_exit'], _stop_latency(s))
    s = scenario.run('M1c-stop-spend-wait', duration=25, stop_at=10, anvil_args=BT,
                     cfg_over={'max_native_per_hour_wei': 10**14, 'max_native_per_day_wei': 10**14})
    out['spend_cap_wait'] = (s['client_exit'], _stop_latency(s), s['events'].get('spend_cap_wait', 0))
    ok = all(v[0] == 0 and v[1] is not None and v[1] <= 3 for v in out.values()) and out['spend_cap_wait'][2] >= 1
    result('M1c-stop-in-every-wait-loop', ok, json.dumps(out))


def t_m2():
    """M-2 repro: anvil_reorg depth 4 at 12 s. Accounting must match the final chain; the client must keep
    mining after the reorg and honour STOP."""
    t_reorg = {}
    def during(ctx, t):
        if t >= 12 and 'at' not in t_reorg:
            r = ctx['w3'].provider.make_request('anvil_reorg', [4, []])
            t_reorg['at'] = time.time(); t_reorg['reply'] = 'error' if 'error' in r else 'ok'
    s = scenario.run('M2-reorg', duration=50, stop_at=40, anvil_args=BT, during=during)
    ex = exit_stats(s['_events'])
    after = len(ev_after(s['_events'], 'accepted', t_reorg.get('at', 1e12) + 1))
    lat = _stop_latency(s)
    acc_ok, c_acc, on_acc, landed_after_stop = accounting_matches(s)
    ok = (t_reorg.get('reply') == 'ok' and acc_ok and after >= 1
          and s['client_exit'] == 0 and lat is not None and lat <= 3)
    result('M2-reorg-accounting-and-recovery', ok,
           f"client_accepted={c_acc} onchain_mined_by_hot={on_acc} (+{landed_after_stop} pending at STOP, landed after exit) "
           f"reorged_out={ex.get('reorged_out')} nonce_gap_fills={s['events'].get('nonce_gap_fill', 0)} "
           f"accepted_after_reorg={after} stop_to_exit_s={lat} exit={s['client_exit']}")


def t_m2b():
    """M-2, the timing that wedged S14's first full rerun: the reorg removes earlier accepted txs WHILE a
    later tx is pending, so that tx sits behind a nonce hole. Chain frozen at 10 s, wait for a fresh
    'submitted', anvil_reorg depth 3, resume 1 s blocks. The client must fill the hole, keep mining,
    keep accounting equal to the final chain, and honour STOP."""
    st = {}
    def during(ctx, t):
        w3 = ctx['w3']
        if t >= 10 and 'frozen' not in st:
            w3.provider.make_request('evm_setIntervalMining', [0]); w3.provider.make_request('anvil_setAutomine', [False])
            st['frozen'] = time.time(); st['mined'] = 0
            st['n_sub'] = sum(1 for e in scenario.events(os.path.join(ctx['out'], 'client.log')) if e.get('ev') == 'submitted')
        elif 'frozen' in st and 'reorg' not in st:
            el = time.time() - st['frozen']
            subs = [e for e in scenario.events(os.path.join(ctx['out'], 'client.log')) if e.get('ev') == 'submitted']
            pend, lat = w3.eth.get_transaction_count(HOT, 'pending'), w3.eth.get_transaction_count(HOT, 'latest')
            if len(subs) > st['n_sub'] and pend > lat:
                time.sleep(0.5)   # our tx sits unmined in the pool: reorg now
                st['counts'] = (len(subs), st['n_sub'], pend, lat, round(el, 1), w3.eth.block_number)
                st['pending_at_reorg'] = True
            elif el > 15:
                st['pending_at_reorg'] = False; st['counts'] = (len(subs), st['n_sub'], pend, lat, round(el, 1), w3.eth.block_number)
            elif time.time() - st.get('last_mine', 0) > 2.5:
                # an empty block so OneSolutionPerBlock clears; anything of ours mined in it is not "pending"
                w3.provider.make_request('evm_mine', []); st['last_mine'] = time.time()
                st['n_sub'] = len([e for e in scenario.events(os.path.join(ctx['out'], 'client.log')) if e.get('ev') == 'submitted'])
                return
            else:
                return
            r = w3.provider.make_request('anvil_reorg', [3, []])
            st['reorg'] = time.time(); st['reply'] = 'error' if 'error' in r else 'ok'
            w3.provider.make_request('evm_setIntervalMining', [1])
    s = scenario.run('M2b-reorg-while-pending', duration=55, stop_at=45, anvil_args=BT, during=during)
    ex = exit_stats(s['_events'])
    after = len(ev_after(s['_events'], 'accepted', st.get('reorg', 1e12) + 1))
    lat = _stop_latency(s)
    acc_ok, c_acc, on_acc, landed_after_stop = accounting_matches(s)
    ok = (st.get('reply') == 'ok' and st.get('pending_at_reorg') and acc_ok
          and after >= 1 and s['client_exit'] == 0 and lat is not None and lat <= 3)
    result('M2b-reorg-while-pending-nonce-hole', ok,
           f"pending_at_reorg={st.get('pending_at_reorg')} (subs,subs_at_freeze,pending,latest,s_since_freeze,block)={st.get('counts')} client_accepted={c_acc} "
           f"onchain_mined_by_hot={on_acc} (+{landed_after_stop} pending at STOP) reorged_out={ex.get('reorged_out')} "
           f"nonce_gap_fills={s['events'].get('nonce_gap_fill', 0)} accepted_after_reorg={after} "
           f"stop_to_exit_s={lat} exit={s['client_exit']}")


def t_m3a():
    """M-3 repro (easing): base target 2^200, 12,000 s of silence -> effectiveTarget eased; the client must
    mine against effectiveTarget() and get accepted."""
    info = {}
    def pre(w3, token, miner):
        w3.provider.make_request('evm_increaseTime', [12000]); w3.provider.make_request('evm_mine', [])
        info['base'] = miner.functions.target().call(); info['eff'] = miner.functions.effectiveTarget().call()
    s = scenario.run('M3a-eased-difficulty', duration=25, anvil_args=BT, target=1 << 200, pre=pre,
                     deploy_kw={'tst': 60, 'retarget': 10**6})
    acc = s['events'].get('accepted', 0)
    ok = info['eff'] > info['base'] and acc >= 1 and s['onchain_reverted'] == 0
    result('M3a-mines-effectiveTarget', ok, f"base=2^{info['base'].bit_length() - 1} eff=2^{info['eff'].bit_length() - 1} "
           f"accepted={acc} onchain_reverted={s['onchain_reverted']}")


def t_m3b():
    """M-3 (F13): contract not started -> client idles with no solving; start() at 10 s -> it mines."""
    seen = {}
    def during(ctx, t):
        if t >= 9.5 and 'checked' not in seen:
            st = open(os.path.join(ctx['out'], 'status.line')).read() if os.path.exists(os.path.join(ctx['out'], 'status.line')) else ''
            seen['status'] = 'state=not_started' in st
            seen['solutions_before'] = sum(1 for e in scenario.events(os.path.join(ctx['out'], 'client.log')) if e.get('ev') == 'solution')
            seen['checked'] = True
            dk = lab.KEYS['deployer'][0]
            ctx['w3'].eth.wait_for_transaction_receipt(lab.send(ctx['w3'], dk, ctx['miner'].functions.start()))
    s = scenario.run('M3b-not-started', duration=25, anvil_args=BT, no_start=True, during=during)
    acc = s['events'].get('accepted', 0)
    ok = seen.get('status') and seen.get('solutions_before') == 0 and acc >= 1 and s['onchain_reverted'] == 0
    result('M3b-idle-until-started', ok, f"status_not_started={seen.get('status')} solutions_before_start="
           f"{seen.get('solutions_before')} accepted_after_start={acc}")


def t_m3c():
    """M-3: the selector table is checked against the configured ABI at startup (before any RPC)."""
    d = tmpdir()
    art = json.load(open(lab.MINER_ARTIFACT))
    cases = {}
    a1 = copy.deepcopy(art); a1['abi'].append({'type': 'error', 'name': 'NewError', 'inputs': []})
    a2 = copy.deepcopy(art); a2['abi'] = [x for x in a2['abi'] if x.get('name') != 'OneSolutionPerBlock']
    a3 = copy.deepcopy(art); a3['abi'] = [x for x in a3['abi'] if x.get('name') != 'effectiveTarget']
    lst = Listener()
    try:
        for name, a in (('extra_error', a1), ('missing_error', a2), ('missing_function', a3)):
            p = os.path.join(d, f'{name}.json'); json.dump(a, open(p, 'w'))
            rc, txt = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d, abi_file=p)))
            cases[name] = (rc, 'error set changed' in txt or 'lacks functions' in txt)
    finally:
        lst.close()
    # the table itself equals the compiled ABI's error set, and every selector classifies to its name
    abi_err = {x['name'] for x in art['abi'] if x['type'] == 'error'}
    class E(Exception):
        pass
    cls = {n: run.classify_revert(type('X', (Exception,), {})(f'execution reverted: {sel}')) for n, sel in run.SELECTORS.items()}
    ok = (all(v == (2, True) for v in cases.values()) and lst.count == 0 and set(run.SELECTORS) == abi_err
          and all(cls[n] == n for n in cls))
    result('M3c-selector-table-self-check', ok, f"{cases} rpc_connections={lst.count} table==ABI:{set(run.SELECTORS) == abi_err} "
           f"classify_ok={all(cls[n] == n for n in cls)}")


def t_m4():
    """M-4 repros: forward-every 0, garbage, token contract, plus typo checksum, lowercase, zero, miner, hot key,
    an address with code -> all refused (exit 2) before mining; nothing sent."""
    d = tmpdir()
    cfg = dummy_config(d)
    c = json.load(open(cfg))
    typo = OWNER[:-1] + ('7' if OWNER[-1] != '7' else '8')
    cases = {'forward_every_0': ['--forward-to', OWNER, '--forward-every', '0'],
             'garbage': ['--forward-to', '0xnotanaddress'],
             'token_contract': ['--forward-to', c['token']],
             'miner_contract': ['--forward-to', c['contract']],
             'typo_checksum': ['--forward-to', typo],
             'lowercase_no_checksum': ['--forward-to', OWNER.lower()],
             'zero_address': ['--forward-to', '0x' + '00' * 20],
             'hot_key_itself': ['--forward-to', HOT]}
    lst = Listener(); res = {}
    try:
        for k, extra in cases.items():
            rc, txt = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', cfg, extra=extra))
            res[k] = rc
    finally:
        lst.close()
    # an address with code on chain (EndpointV2Mock deployed first by the deployer)
    s = scenario.run('M4-forward-to-contract', duration=15, anvil_args=BT,
                     extra=['--forward-to', '0x5FbDB2315678afecb367f032d93F642f64180aa3', '--forward-every', '1'])
    res['has_code'] = s['client_exit']
    s2 = scenario.run('M4-forward-to-contract-allowed', duration=15, anvil_args=BT,
                      extra=['--forward-to', '0x5FbDB2315678afecb367f032d93F642f64180aa3', '--forward-every', '1',
                             '--allow-contract-forward'])
    res['has_code_with_flag_running'] = s2['client_exit'] is None
    ok = all(v == 2 for k, v in res.items() if k not in ('has_code_with_flag_running',)) and lst.count == 0 \
        and res['has_code_with_flag_running'] and s['signed_txs'] == 0
    result('M4-forward-destination-validated', ok, f"{res} rpc_connections_for_local_cases={lst.count}")


def t_m5():
    """M-5 repro: systemd-analyze security on the unit file (offline)."""
    p = subprocess.run(['systemd-analyze', 'security', '--offline=yes', UNIT], capture_output=True, text=True)
    line = [l for l in (p.stdout + p.stderr).splitlines() if 'Overall exposure' in l]
    score = None
    if line:
        try:
            score = float(line[0].split('exposure level for')[1].split(':')[1].split()[0])
        except Exception:
            pass
    txt = open(UNIT).read()
    must = ['ProtectHome=tmpfs', 'ProtectSystem=strict', 'NoNewPrivileges=true', 'PrivateTmp=true',
            'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX', 'SystemCallFilter=@system-service', 'UMask=0077',
            'LimitCORE=0', 'BindReadOnlyPaths=', 'BindPaths=', 'User=', 'MemoryDenyWriteExecute=true', '--require-sandbox']
    missing = [m for m in must if m not in txt]
    ok = score is not None and score <= 5.0 and not missing
    result('M5-unit-sandbox-score', ok, f"overall exposure {score} (S9 baseline 9.2 UNSAFE); missing={missing}; "
           f"{line[0].strip() if line else (p.stdout + p.stderr)[-200:]}")


def _transient(unit, props, cmd, timeout=60):
    """systemd-run --user transient unit (no sudo). Returns (props dict after it finished, journal-ish output file)."""
    # no --collect: the failed unit must stay loaded long enough to read NRestarts/ExecMainStatus/Result
    args = ['systemd-run', '--user', '--unit', unit, '--quiet'] + [f'-p{p}' for p in props] + cmd
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        return None, r.stderr
    t0 = time.time()
    while time.time() - t0 < timeout:
        st = subprocess.run(['systemctl', '--user', 'show', unit, '-p', 'ActiveState,SubState,NRestarts,ExecMainStatus,Result'],
                            capture_output=True, text=True).stdout
        d = dict(l.split('=', 1) for l in st.strip().splitlines() if '=' in l)
        if d.get('ActiveState') in ('inactive', 'failed') and d.get('SubState') != 'auto-restart':
            subprocess.run(['systemctl', '--user', 'reset-failed', unit], capture_output=True)
            return d, ''
        time.sleep(0.5)
    subprocess.run(['systemctl', '--user', 'stop', unit], capture_output=True)
    subprocess.run(['systemctl', '--user', 'reset-failed', unit], capture_output=True)
    return d, 'timeout'


# properties a systemd --user manager cannot apply on this host: mount-namespace ones are silently skipped
# (AppArmor restrict_unprivileged_userns=1), CapabilityBoundingSet= fails with 218/CAPABILITIES,
# User=/Group= are meaningless. They are only enforceable by the system manager (sudo install).
NS_PROPS = ('ProtectHome', 'BindPaths', 'BindReadOnlyPaths', 'ProtectSystem', 'PrivateTmp', 'ProtectKernelTunables',
            'ProtectKernelModules', 'ProtectKernelLogs', 'ProtectControlGroups', 'ProtectClock', 'ProtectHostname',
            'ProtectProc', 'ProcSubset', 'CapabilityBoundingSet', 'User', 'Group', 'KeyringMode', 'IPAddressDeny')
SKIP_PROPS = ('Type', 'WorkingDirectory', 'EnvironmentFile', 'ExecStart', 'Restart', 'RestartSec', 'RestartPreventExitStatus')


def unit_props():
    """[Service] key=value lines of the real unit file (continuation lines folded)."""
    out, sec, buf = [], None, ''
    for raw in open(UNIT):
        l = raw.rstrip('\n')
        if l.strip().startswith('#') or not l.strip():
            continue
        if buf:
            l = buf + ' ' + l.strip(); buf = ''
        if l.endswith('\\'):
            buf = l[:-1].strip(); continue
        l = l.strip()
        if l.startswith('['):
            sec = l; continue
        if sec == '[Service]' and '=' in l:
            out.append(l)
    return out


def _journal_json(marker):
    j = subprocess.run(['journalctl', '--user', '-n', '400', '--no-pager', '-o', 'cat'], capture_output=True, text=True).stdout
    for line in reversed(j.splitlines()):
        if line.startswith('{') and marker in line:
            try:
                return json.loads(line)
            except ValueError:
                pass
    return None


def t_m5_sandbox():
    """M-5 under a real systemd sandbox, as far as possible without sudo:
    (a) every seccomp/credential-class property of the unit (incl. MemoryDenyWriteExecute) applied to a
        transient --user unit: NoNewPrivs=1, Seccomp=2, AF_NETLINK refused, and OpenCL still compiles
        (JIT caches disabled) and solves on $GOURDES_TEST_GPU (about 2 s of GPU);
    (b) the same transient unit with ProtectHome=tmpfs: on this host the mount sandbox is silently NOT
        applied, and run.py --require-sandbox must refuse to run (exit 2) -- fail closed;
    (c) check_sandbox() itself: a fake HOME holding only the kept paths passes, one extra entry fails.
    The mount-namespace half (ProtectHome/BindPaths/ProtectSystem) stays UNVERIFIED: it needs the system install."""
    out = tmpdir()
    sec = [p for p in unit_props() if p.split('=', 1)[0] not in NS_PROPS + SKIP_PROPS]
    probe = os.path.join(out, 'probe.py')
    open(probe, 'w').write(f'''import os, sys, json, time, socket
sys.path.insert(0, {MINER!r})
r = {{'marker': 's14probe{os.getpid()}'}}
st = dict(l.split(':', 1) for l in open('/proc/self/status') if ':' in l)
r['NoNewPrivs'] = st['NoNewPrivs'].strip(); r['Seccomp'] = st['Seccomp'].strip()
try:
    socket.socket(socket.AF_NETLINK, socket.SOCK_RAW); r['netlink'] = 'ALLOWED'
except OSError as e:
    r['netlink'] = e.errno
os.environ['CUDA_VISIBLE_DEVICES'] = {GPU!r}
t0 = time.time()
try:
    import gminer
    s = gminer.Solver(batch=1 << 22)
    r['gpu'] = s.verify_uuid({GPU!r})['pci_bus_id']
    r['opencl_solution'] = s.solve(os.urandom(32), os.urandom(20), (1 << 256) >> 24, max_seconds=5) is not None
except Exception as e:
    r['opencl_error'] = repr(e)[:300]
r['gpu_wall_s'] = round(time.time() - t0, 2)
print(json.dumps(r), flush=True)
''')
    os.chmod(probe, 0o644)
    marker = f's14probe{os.getpid()}'
    pa = ['systemd-run', '--user', '--wait', '--collect', '--quiet', '-E', 'CUDA_CACHE_DISABLE=1', '-E', 'PYOPENCL_NO_CACHE=1',
          f'-pWorkingDirectory={MINER}'] + [f'-p{p}' for p in sec] + [PY, probe]
    ra = subprocess.run(pa, capture_output=True, text=True, timeout=90)
    r = _journal_json(marker) or {'error': (ra.stdout + ra.stderr)[-300:], 'rc': ra.returncode}
    ok_a = (r.get('NoNewPrivs') == '1' and r.get('Seccomp') == '2' and r.get('netlink') == 97
            and r.get('opencl_solution') is True and str(r.get('gpu', '')).endswith('8A:00.0')
            and any(p.startswith('MemoryDenyWriteExecute=true') for p in sec))
    # (b) --require-sandbox in a --user unit with the unit's ProtectHome/BindPaths lines
    d = tmpdir(); cfg = dummy_config(d)
    kf = os.path.join(d, 'hot.key'); open(kf, 'w').write(HOT_KEY); os.chmod(kf, 0o600)
    ns = ['ProtectHome=tmpfs', f'BindPaths={MINER}', f'BindReadOnlyPaths={kf}', 'ProtectSystem=strict']
    unit = f's14-reqsbx-{os.getpid()}'
    cmd = [PY, os.path.join(HERE, 'run_cpu.py'), '--rpc', 'http://127.0.0.1:1', '--config', cfg, '--gpu-uuid', GPU,
           '--hours', 'always', '--stop-file', os.path.join(d, 'STOP'), '--status-file', os.path.join(d, 'st'),
           '--send', '--keyfile', kf, '--no-profit-gate', '--require-sandbox']
    rb, _ = _transient(unit, [f'WorkingDirectory={MINER}'] + sec + ns, cmd, timeout=40)
    host_ns = subprocess.run(['systemd-run', '--user', '--wait', '--collect', '--quiet', '-pProtectHome=tmpfs',
                              '/bin/sh', '-c', f'test -e {os.path.expanduser("~/.ssh")} && exit 7 || exit 0'],
                             capture_output=True).returncode
    ok_b = rb is not None and rb.get('ExecMainStatus') == '2'
    # (c) check_sandbox on a fake HOME, run inside a NoNewPrivileges+seccomp unit (else (c) fails on NoNewPrivs)
    fh = tmpdir(); os.makedirs(os.path.join(fh, 'work')); os.makedirs(os.path.join(fh, '.secrets'), mode=0o700)
    fk = os.path.join(fh, '.secrets', 'k'); open(fk, 'w').write(HOT_KEY); os.chmod(fk, 0o600)
    def fake(extra_entry):
        if extra_entry:
            open(os.path.join(fh, 'id_rsa_like'), 'w').close()
        u = f's14-fakehome-{os.getpid()}-{int(extra_entry)}'
        c = cmd[:]; c[c.index(kf)] = fk
        res, _ = _transient(u, [f'WorkingDirectory={fh}/work', f'Environment=HOME={fh}'] + sec, c, timeout=40)
        return res.get('ExecMainStatus') if res else None
    c_clean = fake(False); c_dirty = fake(True)
    ok_c = c_clean == '1' and c_dirty == '2'   # 1 = passed the sandbox check, then RPC unreachable (transient)
    detail = (f"(a) seccomp-class props {len(sec)} incl. MemoryDenyWriteExecute: {json.dumps(r)[:330]}; "
              f"(b) --user mount sandbox applied on this host: {host_ns == 0 and 'yes' or 'NO (home visible)'}, "
              f"run.py --require-sandbox exit={rb.get('ExecMainStatus') if rb else None} (want 2); "
              f"(c) check_sandbox fake HOME clean exit={c_clean} (want 1) dirty exit={c_dirty} (want 2); "
              f"mount half: UNVERIFIED without the sudo system install")
    result('M5-sandbox-transient-opencl', ok_a and ok_b and ok_c, detail)


def t_m6():
    """M-6 repro: restart loop. Unit file checks + the unit's restart policy run in a transient user unit
    around a client that exits 1 (RPC unreachable) and one that exits 2 (bad config)."""
    txt = open(UNIT).read()
    static = {'StartLimitIntervalSec': 'StartLimitIntervalSec=' in txt, 'StartLimitBurst': 'StartLimitBurst=' in txt,
              'RestartPreventExitStatus=2 3': 'RestartPreventExitStatus=2 3' in txt,
              'no_sh_c': 'sh -c' not in '\n'.join(l for l in txt.splitlines() if not l.lstrip().startswith('#')),
              'no_%h': '%h' not in '\n'.join(l for l in txt.splitlines() if not l.lstrip().startswith('#'))}
    d = tmpdir()
    cfg = dummy_config(d)
    kf = os.path.join(d, 'hot.key'); open(kf, 'w').write(HOT_KEY); os.chmod(kf, 0o600)
    cmd_unreach = [PY, os.path.join(HERE, 'run_cpu.py'), '--rpc', 'http://127.0.0.1:1', '--config', cfg, '--gpu-uuid', GPU,
                   '--hours', 'always', '--stop-file', os.path.join(d, 'STOP'), '--status-file', os.path.join(d, 'st'),
                   '--send', '--keyfile', kf, '--no-profit-gate']
    cmd_badcfg = cmd_unreach[:]; cmd_badcfg[cmd_badcfg.index(cfg)] = os.path.join(d, 'missing.json')
    # same restart policy as the unit, with the interval shortened (RestartSec=1 instead of 30) to fit a test
    pol = ['Restart=on-failure', 'RestartSec=1', 'StartLimitIntervalSec=600', 'StartLimitBurst=5',
           'RestartPreventExitStatus=2 3']
    u1 = f's14-restart1-{os.getpid()}'
    r1, e1 = _transient(u1, pol, cmd_unreach, timeout=60)
    # systemd 255 leaves Result=exit-code when the start limit stops the loop; the journal says why
    j = subprocess.run(['journalctl', '--user', '--since', '-5min', '--no-pager', '-o', 'cat'], capture_output=True, text=True).stdout
    limit_hit = any(u1 in l and 'Start request repeated too quickly' in l for l in j.splitlines())
    r2, e2 = _transient(f's14-restart2-{os.getpid()}', pol, cmd_badcfg, timeout=30)
    ok = (all(static.values()) and r1 is not None and r2 is not None
          and limit_hit and r1.get('ActiveState') == 'failed' and int(r1.get('NRestarts', 99)) <= 5
          and r2.get('ExecMainStatus') == '2' and r2.get('NRestarts') == '0')
    result('M6-restart-limit-and-no-config-loop', ok, f"static={static} start_limit_hit={limit_hit} exit1_unit={r1} {e1[:80]} exit2_unit={r2} {e2[:80]}")


# =========================================================================== LOW
def t_l1():
    """L-1 repro (hours_test H3) + the default window still exact (H1/H2)."""
    TZ = ZoneInfo('America/New_York')
    bad_specs = ['', '   ', 'Mon:19:00-08:00', 'mon:08:00-08:00', 'mon:00:00-00:00', 'mon:19:00-08:00:59',
                 'mon:24:00-08:00', 'mon:7-8', 'mon:19:00', 'mon:25:00-01:00', 'mon:19:00-08:00,', 'mon:19:60-20:00',
                 'mon:+7:00-8:00', 'mon: 7:00-8:00', 'mon:٧:00-8:00']
    accepted = []
    for s in bad_specs:
        try:
            run.parse_hours(s); accepted.append(s)
        except ValueError:
            pass
    good = {'always': None, 'ALWAYS': None, 'mon:00:00-24:00': 1440, 'mon-fri:19:00-08:00 ': 5 * 780,
            'fri-mon:00:00-24:00': 4 * 1440}
    good_bad = {}
    for s, want in good.items():
        r = run.parse_hours(s)
        got = None if r is None else sum(b - a for a, b in r)
        if got != want:
            good_bad[s] = got
    # H1/H2: every minute of 3 x 2 weeks incl. both 2026 DST changes against the house rule
    iv = run.parse_hours(run.DEFAULT_HOURS)
    real_dt = run.datetime
    class FakeDT(datetime):
        NOW = None
        @classmethod
        def now(cls, tz=None):
            return cls.NOW.astimezone(tz) if tz else cls.NOW
    mism = 0
    try:
        run.datetime = FakeDT
        for start in (datetime(2026, 11, 23, tzinfo=TZ), datetime(2026, 3, 2, tzinfo=TZ), datetime(2026, 10, 26, tzinfo=TZ)):
            t = start.astimezone(ZoneInfo('UTC'))
            for i in range(14 * 1440):
                FakeDT.NOW = t + timedelta(minutes=i)
                loc = FakeDT.NOW.astimezone(TZ)
                rule = loc.weekday() >= 5 or loc.hour >= 19 or loc.hour < 8
                if run.in_window(iv, TZ) != rule:
                    mism += 1
    finally:
        run.datetime = real_dt
    # and the CLI rejects an empty --hours before any network request (exit 2)
    d = tmpdir(); lst = Listener()
    try:
        a = base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d))
        a[a.index('--hours') + 1] = ''
        rc, _ = run_local(a)
    finally:
        lst.close()
    ok = not accepted and not good_bad and mism == 0 and rc == 2 and lst.count == 0
    result('L1-hours-fail-closed', ok, f"malformed accepted={accepted} good-spec errors={good_bad} "
           f"default-window minute mismatches={mism} (3x2 weeks incl. DST) empty-cli exit={rc}")


def t_l2():
    """L-2 repro (hours_test H4): stop-file variants all count as STOP."""
    d = tmpdir()
    class A:
        pass
    a = A(); c = run.Client.__new__(run.Client); c.a = a
    outs = {}
    for name, make in [('regular file', lambda p: open(p, 'w').close()), ('directory', lambda p: os.mkdir(p)),
                       ('dangling symlink', lambda p: os.symlink(os.path.join(d, 'nonexistent'), p)),
                       ('symlink to file', lambda p: (open(p + '.t', 'w').close(), os.symlink(p + '.t', p)))]:
        p = os.path.join(d, name.replace(' ', '_')); make(p); a.stop_file = p
        outs[name] = c.stop_requested()
    ud = os.path.join(d, 'unreadable_dir'); os.mkdir(ud); a.stop_file = os.path.join(ud, 'STOP'); open(a.stop_file, 'w').close()
    os.chmod(ud, 0o000); outs['file in mode-000 dir'] = c.stop_requested(); os.chmod(ud, 0o700)
    a.stop_file = os.path.join(d, 'absent'); outs['absent (must be False)'] = not c.stop_requested()
    result('L2-stop-file-variants', all(outs.values()), json.dumps(outs))


def t_l3():
    """L-3 repro (key_test KH6): secrets in the RPC URL (path, query, userinfo) never reach any output, including
    error strings during an outage and the startup-unreachable message."""
    secrets = ['SECRETAPIKEY123', 'QSECRET456', 'USERSECRET', 'PASSSECRET']
    leaks = {}
    def during(ctx, t):
        pass
    # outage mid-run makes every RPC call fail with connection errors that carry the URL
    s = scenario.run('L3-url-secret', duration=25, anvil_args=BT, mode='outage=8:16')
    # re-run the same chain setup with a secret URL: scenario.run builds its own URL, so do it by hand here
    out = s['_ctx']['out']
    leaks['scenario_baseline_no_secret'] = 0
    port, = scenario.free_ports(1)
    cid, w3 = lab.start_anvil(port, BT)
    procs = []
    try:
        token, miner = lab.deploy(w3)
        cfgp = lab.make_config(w3, token, miner, os.path.join(out, 'config_l3.json'))
        sport, = scenario.free_ports(1)
        st = scenario.start_stub(sport, f'http://127.0.0.1:{port}', os.path.join(out, 'cap_l3.jsonl'), 'outage=6:14')
        procs.append(st)
        kf = os.path.join(out, 'hot.key')
        for label, url in (('path+query', f'http://127.0.0.1:{sport}/v2/SECRETAPIKEY123?apikey=QSECRET456'),
                           ('userinfo', f'http://USERSECRET:PASSSECRET@127.0.0.1:{sport}/')):
            logp = os.path.join(out, f'l3_{label}.log')
            with open(logp, 'w') as lf:
                p = subprocess.Popen(scenario.client_args(url, cfgp, out, kf), stdout=lf, stderr=subprocess.STDOUT)
                time.sleep(9 if label == 'path+query' else 2)
                p.terminate(); p.wait(10)
            txt = open(logp).read()
            leaks[label] = sum(txt.count(x) for x in secrets)
        # startup with the RPC unreachable: the error message must not carry the secret either
        rc, txt = run_local(base_args(tmpdir(), 'http://127.0.0.1:1/v2/SECRETAPIKEY123?apikey=QSECRET456',
                                      cfgp))
        leaks['startup_unreachable'] = sum(txt.count(x) for x in secrets)
        leaks['startup_unreachable_exit'] = rc
    finally:
        for p in procs:
            p.kill(); p.wait()
        lab.stop_anvil(cid)
    ok = all(v == 0 for k, v in leaks.items() if k != 'startup_unreachable_exit') and leaks['startup_unreachable_exit'] == 1
    result('L3-rpc-secret-never-logged', ok, json.dumps(leaks))


def t_l4():
    """L-4 repro (key_test KH3): a 600 key inside a mode-777 directory is refused."""
    d = tmpdir(); gw = os.path.join(d, 'gw'); os.mkdir(gw); os.chmod(gw, 0o777)
    kf = os.path.join(gw, 'k'); open(kf, 'w').write(HOT_KEY); os.chmod(kf, 0o600)
    lst = Listener()
    try:
        rc, txt = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d), key=kf))
        g2 = os.path.join(d, 'g2'); os.mkdir(g2); os.chmod(g2, 0o770)
        kf2 = os.path.join(g2, 'k'); open(kf2, 'w').write(HOT_KEY); os.chmod(kf2, 0o600)
        rc2, _ = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d), key=kf2))
    finally:
        lst.close()
    os.chmod(gw, 0o700)
    ok = rc == 2 and rc2 == 2 and 'not group/world-writable' in txt and lst.count == 0
    result('L4-keyfile-parent-dir-checked', ok, f"777 dir exit={rc}, 770 dir exit={rc2}, rpc_connections={lst.count}")


def t_l5():
    """L-5 repro: RPC outage from 8 s to 22 s. The client must not crash, must idle the solver during the
    outage, and must resume accepted solutions after it."""
    s = scenario.run('L5-rpc-outage', duration=45, anvil_args=BT, mode='outage=8:22')
    t_end = None
    for e in s['_events']:
        if e.get('ev') == 'startup':
            t_end = datetime.fromisoformat(e['ts']).timestamp() + 23
    after = len(ev_after(s['_events'], 'accepted', t_end or 1e12))
    crashed = s['events'].get('fatal_error', 0)
    st = open(os.path.join(s['_ctx']['out'], 'status.line')).read()
    ok = s['client_exit'] is None and crashed == 0 and after >= 1 and s['events'].get('watcher_rpc_error', 0) >= 1
    result('L5-rpc-outage-survived', ok, f"exit={s['client_exit']} fatal_error={crashed} watcher_rpc_errors="
           f"{s['events'].get('watcher_rpc_error', 0)} accepted_after_outage={after} breaker={s['breaker']}")


def t_l6():
    """L-6 repros (F17-F19): bad numeric CLI and config values are rejected (exit 2) before any request."""
    d = tmpdir(); lst = Listener(); res = {}
    try:
        cfg = dummy_config(d)
        for k, extra in {'max_fee_neg': ['--max-fee-gwei', '-1'], 'poll_neg': ['--poll-interval', '-1'],
                         'replace_after_0': ['--replace-after', '0'], 'batch_0': ['--batch', '0'],
                         'sleep_neg': ['--sleep-between', '-1'], 'fwd_every_neg': ['--forward-every', '-3'],
                         'max_fee_nan': ['--max-fee-gwei', 'nan'], 'prio_inf': ['--priority-fee-gwei', 'inf'], 'bad_tz': ['--tz', 'Mars/Olympus']}.items():
            rc, _ = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', cfg, extra=extra)); res[k] = rc
        for k, over in {'cfg_negative_hour_cap': {'max_native_per_hour_wei': -1},
                        'cfg_zero_confirmations': {'confirmations': 0},
                        'cfg_gas_cap_negative': {'gas_caps': {'mine': -5}},
                        'cfg_unknown_key_typo': {'max_native_per_hour': 10**30},
                        'cfg_hour_above_day': {'max_native_per_hour_wei': 10**18, 'max_native_per_day_wei': 10**17},
                        'cfg_float_chain_id': {'chain_id': 8453.0},
                        'cfg_zero_contract': {'contract': '0x' + '00' * 20},
                        'cfg_bad_hash': {'contract_code_hash': '0x1234'},
                        'cfg_missing_abi': {'abi_file': DROP}}.items():
            rc, _ = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d, **over))); res[k] = rc
    finally:
        lst.close()
    ok = all(v == 2 for v in res.values()) and lst.count == 0
    result('L6-numeric-and-config-validation', ok, f"{res} rpc_connections={lst.count}")


def t_l7():
    """L-7: no explicit GPU uuid -> refused; 'keep' needs a full uuid in CUDA_VISIBLE_DEVICES; an index is refused;
    the solver refuses >1 or 0 visible devices and proves the device's PCI bus id matches the uuid."""
    d = tmpdir(); lst = Listener(); res = {}
    try:
        cfg = dummy_config(d)
        a = base_args(d, f'http://127.0.0.1:{lst.port}', cfg, gpu=False)
        res['no_flag'] = run_local(a)[0]
        res['index_0'] = run_local(a + ['--gpu-uuid', '0'])[0]
        res['keep_unset'] = run_local(a + ['--gpu-uuid', 'keep'], env={'CUDA_VISIBLE_DEVICES': ''})[0]
        res['keep_index'] = run_local(a + ['--gpu-uuid', 'keep'], env={'CUDA_VISIBLE_DEVICES': '0'})[0]
        res['keep_two'] = run_local(a + ['--gpu-uuid', 'keep'], env={'CUDA_VISIBLE_DEVICES': GPU + ',' + GPU})[0]
        res['short_uuid'] = run_local(a + ['--gpu-uuid', GPU[:12]])[0]
    finally:
        lst.close()
    # real gminer, only on the allowed GPU: verify_uuid passes for it and rejects another uuid (nvidia-smi
    # query only for the other card; no context is opened on it)
    code = f'''import os, sys, json
sys.path.insert(0, {MINER!r}); import gminer
r = {{}}
s = gminer.Solver(batch=1 << 16)
r['ok'] = s.verify_uuid({GPU!r})['pci_bus_id']
other = [l.split(',')[0].strip() for l in os.popen('nvidia-smi --query-gpu=uuid --format=csv,noheader') if {GPU!r} not in l][0]
try:
    s.verify_uuid(other); r['mismatch'] = 'NOT DETECTED'
except RuntimeError as e:
    r['mismatch'] = 'detected'
print(json.dumps(r))'''
    p = subprocess.run([PY, '-c', code], capture_output=True, text=True, env=dict(os.environ, CUDA_VISIBLE_DEVICES=GPU), timeout=60)
    p0 = subprocess.run([PY, '-c', f'import sys; sys.path.insert(0, {MINER!r}); import gminer; gminer.Solver()'],
                        capture_output=True, text=True, env=dict(os.environ, CUDA_VISIBLE_DEVICES=''), timeout=60)
    try:
        g = json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        g = {'error': (p.stdout + p.stderr)[-200:]}
    ok = (all(v == 2 for v in res.values()) and lst.count == 0 and g.get('ok', '').endswith('8A:00.0')
          and g.get('mismatch') == 'detected' and p0.returncode != 0)
    result('L7-gpu-must-be-explicit', ok, f"{res} solver={g} no-visible-device rc={p0.returncode}")


def t_l8():
    """L-8: --send with no price source is refused unless --no-profit-gate is explicit."""
    d = tmpdir(); lst = Listener()
    try:
        a = base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d))
        a.remove('--no-profit-gate')
        rc, txt = run_local(a)
    finally:
        lst.close()
    ok = rc == 2 and 'no price source' in txt and lst.count == 0
    result('L8-profit-gate-not-silently-off', ok, f"exit={rc} rpc_connections={lst.count}")


def t_l9():
    """L-9: local validation precedes the first network request (malformed key, bad hours, bad forward, bad config)."""
    d = tmpdir(); lst = Listener(); res = {}
    try:
        cfg = dummy_config(d)
        kf = os.path.join(d, 'bad.key'); open(kf, 'w').write(HOT_KEY[:-2] + 'zz'); os.chmod(kf, 0o600)
        res['malformed_key'] = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', cfg, key=kf))[0]
        res['bad_forward'] = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', cfg, extra=['--forward-to', '0x12']))[0]
        a = base_args(d, f'http://127.0.0.1:{lst.port}', cfg); a[a.index('--hours') + 1] = 'mon:7-8'
        res['bad_hours'] = run_local(a)[0]
        res['bad_config'] = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d, chain_id=0)))[0]
    finally:
        lst.close()
    ok = all(v == 2 for v in res.values()) and lst.count == 0
    result('L9-local-checks-before-network', ok, f"{res} rpc_connections={lst.count}")


# =========================================================================== controls that held in S9
def t_c_keys():
    """S9 KH1/KH2/KH4/KH5: key file mode, symlink, malformed-key output, /proc cmdline/environ/log/status."""
    d = tmpdir(); lst = Listener(); res = {}
    KEY = HOT_KEY
    def leak(t):
        t = t.lower(); return KEY[2:].lower() in t or KEY[2:].lower()[10:30] in t
    try:
        cfg = dummy_config(d)
        bad_modes = {}
        for mode in (0o644, 0o640, 0o604, 0o620, 0o602, 0o660):
            kf = os.path.join(d, f'k{oct(mode)}'); open(kf, 'w').write(KEY); os.chmod(kf, mode)
            bad_modes[oct(mode)] = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', cfg, key=kf))[0]
        res['KH1_bad_modes_exit2'] = all(v == 2 for v in bad_modes.values())
        t644 = os.path.join(d, 'k0o644'); ln = os.path.join(d, 'link'); os.symlink(t644, ln)
        rc, txt = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', cfg, key=ln))
        res['KH2_symlink_to_644'] = rc == 2 and 'mode 600' in txt
        anyleak = False
        for name, content in {'short': KEY[:-2], 'long': KEY + 'ab', 'nonhex': KEY[:-2] + 'zz', 'two_lines': KEY + '\n' + KEY,
                              'spaces': ' '.join(KEY[i:i + 8] for i in range(0, len(KEY), 8)), 'json': json.dumps({'key': KEY})}.items():
            kf = os.path.join(d, f'bad_{name}'); open(kf, 'w').write(content); os.chmod(kf, 0o600)
            rc, txt = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', cfg, key=kf))
            anyleak |= leak(txt) or KEY[2:-2].lower() in txt.lower()
        res['KH4_malformed_no_leak'] = not anyleak
    finally:
        lst.close()
    # KH5: a running client (real chain) -- key not in cmdline, environ, log or status
    port, = scenario.free_ports(1)
    cid, w3 = lab.start_anvil(port, BT)
    try:
        token, miner = lab.deploy(w3)
        out = tmpdir()
        cfgp = lab.make_config(w3, token, miner, os.path.join(out, 'config.json'))
        kf = os.path.join(out, 'hot.key'); open(kf, 'w').write(KEY); os.chmod(kf, 0o600)
        logp = os.path.join(out, 'run.log')
        with open(logp, 'w') as lf:
            p = subprocess.Popen(scenario.client_args(f'http://127.0.0.1:{port}', cfgp, out, kf), stdout=lf, stderr=subprocess.STDOUT)
            time.sleep(6)
            cmd = open(f'/proc/{p.pid}/cmdline', 'rb').read().decode(errors='replace')
            env = open(f'/proc/{p.pid}/environ', 'rb').read().decode(errors='replace')
            p.terminate(); p.wait(10)
        st = open(os.path.join(out, 'status.line')).read()
        log = open(logp).read()
        res['KH5_not_in_proc_log_status'] = not (leak(cmd) or leak(env) or leak(log) or leak(st))
        res['KH5_client_was_mining'] = '"accepted"' in log
    finally:
        lab.stop_anvil(cid)
    result('C-key-hygiene-held', all(res.values()), json.dumps(res))


def t_c_ceiling():
    """S9 F03 + F17 controls: base fee above the ceiling -> 0 txs; stuck-tx bumps never exceed the ceiling."""
    s = scenario.run('C-basefee-over-ceiling', duration=20, anvil_args=BT, mode='basefee=1000000000000')
    s2 = scenario.run('C-bumps-capped', duration=30, freeze=True, extra=['--replace-after', '5', '--max-fee-gwei', '2'])
    ok = (s['signed_txs'] == 0 and s['events'].get('gas_over_ceiling', 0) >= 1
          and 0 < s2['max_fee_signed'] <= 2 * 10**9 and s2['events'].get('replaced', 0) >= 1
          and s2['events'].get('replace_skipped_at_ceiling', 0) >= 1)
    result('C-gas-ceiling-held', ok, f"basefee_over: signed={s['signed_txs']} gas_over_ceiling={s['events'].get('gas_over_ceiling', 0)}; "
           f"bumps: replaced={s2['events'].get('replaced', 0)} skipped_at_ceiling={s2['events'].get('replace_skipped_at_ceiling', 0)} "
           f"max_fee_signed={s2['max_fee_signed']}")


def t_c_dry():
    """Dry run sends nothing (S9 control): no key, --sender only."""
    s = scenario.run('C-dry-run', duration=15, anvil_args=BT, send=False, extra=['--sender', OWNER])
    ok = s['signed_txs'] == 0 and s['onchain_hot_txs'] == 0 and s['events'].get('solution', 0) >= 1
    result('C-dry-run-sends-nothing', ok, f"solutions={s['events'].get('solution', 0)} signed={s['signed_txs']}")


def t_gas():
    p = subprocess.run([PY, os.path.join(HERE, 'measure_gas.py')], capture_output=True, text=True, timeout=300)
    lines = [l for l in p.stdout.splitlines() if l.startswith('RESULT')]
    ok = p.returncode == 0 and lines and ': PASS' in lines[0]
    result('GAS-caps-from-measured', ok, lines[0].split(': ', 1)[1][5:] if lines else (p.stdout + p.stderr)[-300:])


# ---- S14 adversarial review of the fixed client (four further defects, each with its replay) ----------
def _submitted_nonces(evs):
    return [e.get('nonce') for e in evs if e.get('ev') == 'submitted']


def t_r1():
    """Review R-1: an RPC whose 'pending' count lags (equals 'latest'). Chain frozen from the start, so the
    first mine stays in the pool until its 10 s deadline. Before the fix the client then re-signed new
    mines at that same nonce (an attempt to replace its own live tx; 43 attempts in 45 s, each refused
    only as 'underpriced', breaker never reached), and a hole check would have 'filled' it. Now: one mine
    payload per nonce, no gap fill, breaker after 3 unconfirmed sends (exit 3)."""
    s = scenario.run('R1-lagging-pending-count', duration=60, mode='pending_is_latest', freeze=True,
                     cfg_over={'unconfirmed_deadline_s': 10}, extra=['--replace-after', '5'])
    subs = _submitted_nonces(s['_events'])
    fills = s['events'].get('nonce_gap_fill', 0)
    capp = os.path.join(s['_ctx']['out'], 'capture.jsonl')
    caps = [json.loads(l) for l in open(capp)] if os.path.exists(capp) else []
    payloads = {}   # nonce -> distinct mine payloads signed at it (bumps keep the payload; cancels go to self)
    for c in caps:
        if c['to'] and c['to'].lower() != HOT.lower():
            payloads.setdefault(c['nonce'], set()).add(c['data'])
    reused = {n: len(v) for n, v in payloads.items() if len(v) > 1}
    ok = (len(subs) >= 2 and not reused and fills == 0 and s['client_exit'] == 3
          and s['breaker'][:1] == ['consecutive_failures'])
    result('R1-no-own-nonce-reuse-or-fill', ok, f"submitted_nonces={subs} nonces_signed_with_a_2nd_mine={reused} "
           f"signed_txs={len(caps)} nonce_gap_fills={fills} breaker={s['breaker']} exit={s['client_exit']}")


def t_r2():
    """Review R-2: the spend headroom ignored own txs still in flight. Chain frozen; gas limit forced to the
    100k cap (estgas 90k), ceiling 2 gwei, so one mine's worst case is 2e14 wei and the hour cap is 3e14.
    The first mine goes unconfirmed (still in the pool); before the fix a second mine at the next nonce
    was signed (worst case 4e14 > cap). Now it waits (spend_cap_wait) and the stop file ends it."""
    s = scenario.run('R2-inflight-reserved', duration=40, stop_at=30, mode='estgas=90000', freeze=True,
                     cfg_over={'unconfirmed_deadline_s': 10, 'gas_caps': {'mine': 100_000, 'forward': 80_000, 'cancel': 25_000},
                               'max_native_per_hour_wei': 3 * 10**14, 'max_native_per_day_wei': 10**16},
                     extra=['--replace-after', '5', '--max-fee-gwei', '2'])
    caps = [json.loads(l) for l in open(os.path.join(s['_ctx']['out'], 'capture.jsonl'))] \
        if os.path.exists(os.path.join(s['_ctx']['out'], 'capture.jsonl')) else []
    nonces = sorted({c['nonce'] for c in caps})
    worst = max([c['gas'] * c['maxFeePerGas'] for c in caps] or [0])
    waits = [e for e in s['_events'] if e.get('ev') == 'spend_cap_wait' and e.get('kind') == 'mine']
    lat = _stop_latency(s)
    ok = (len(nonces) == 1 and s['events'].get('wait_deadline', 0) >= 1 and len(waits) >= 1
          and s['client_exit'] == 0 and lat is not None and lat <= 3)
    result('R2-inflight-spend-reserved', ok, f"signed_nonces={nonces} signed_txs={len(caps)} worst_one_tx_wei={worst} "
           f"cap_wei=3e14 unconfirmed={s['events'].get('wait_deadline', 0)} mine_spend_waits={len(waits)} "
           f"stop_to_exit_s={lat} exit={s['client_exit']}")


def t_r3():
    """Review R-3: wrong-typed config values: some silently fell back to defaults (gas_caps 0/false/[]),
    others crashed with exit 1 (systemd retries) instead of exit 2 (gas_caps null, non-string hash or
    abi_file, an artifact without an ABI list). All must be exit 2 with no network request."""
    d = tmpdir(); lst = Listener(); res = {}
    try:
        bad_art = os.path.join(d, 'bad_art.json'); open(bad_art, 'w').write('{"abi": 5}')
        for k, over in {'gas_caps_0': {'gas_caps': 0}, 'gas_caps_false': {'gas_caps': False},
                        'gas_caps_list': {'gas_caps': []}, 'gas_caps_null': {'gas_caps': None},
                        'gas_caps_str': {'gas_caps': 'mine'}, 'hash_int': {'contract_code_hash': 123},
                        'abi_file_int': {'abi_file': 5}, 'abi_not_list': {'abi_file': bad_art}}.items():
            rc, _ = run_local(base_args(d, f'http://127.0.0.1:{lst.port}', dummy_config(d, **over))); res[k] = rc
    finally:
        lst.close()
    ok = all(v == 2 for v in res.values()) and lst.count == 0
    result('R3-config-wrong-types', ok, f"{res} rpc_connections={lst.count}")


def t_r4():
    """Review R-4: gminer's --sleep-between throttle slept the whole interval (up to 3600 s) without
    looking at the stop/abort check. Real gminer on the allowed GPU, unreachable target, sleep_between=30,
    abort raised after 1 s: solve() must return within 3 s (about 1 s of GPU work)."""
    code = f"""
import sys, time, threading; sys.path.insert(0, {MINER!r}); import gminer
s = gminer.Solver(batch=1 << 16); flag = []
threading.Timer(1.0, lambda: flag.append(1)).start()
t0 = time.time(); r = s.solve(bytes(32), bytes(20), 0, should_abort=lambda: bool(flag), sleep_between=30)
print('RET', r, round(time.time() - t0, 2))
"""
    t0 = time.time()
    try:
        p = subprocess.run([PY, '-c', code], capture_output=True, text=True,
                           env=dict(os.environ, CUDA_VISIBLE_DEVICES=GPU), timeout=60)
        out = (p.stdout + p.stderr).strip().splitlines()
    except subprocess.TimeoutExpired:
        out = ['TIMEOUT']
    line = next((l for l in out if l.startswith('RET')), out[-1] if out else '')
    parts = line.split()
    ok = len(parts) == 3 and parts[1] == 'None' and float(parts[2]) <= 3
    result('R4-sleep-between-honours-stop', ok, f"{line} wall_s={round(time.time() - t0, 1)}")


TESTS = [t_h1a, t_h1b, t_h1c, t_h1c2, t_h1d, t_h2a, t_h2b, t_h2c, t_h3a, t_h3b, t_h4a, t_h4b, t_h4c, t_h4d,
         t_m1a, t_m1b, t_m1c, t_m2, t_m2b, t_m3a, t_m3b, t_m3c, t_m4, t_m5, t_m5_sandbox, t_m6,
         t_l1, t_l2, t_l3, t_l4, t_l5, t_l6, t_l7, t_l8, t_l9, t_c_keys, t_c_ceiling, t_c_dry, t_gas,
         t_r1, t_r2, t_r3, t_r4]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('-j', type=int, default=4)
    ap.add_argument('-k', action='append', default=[])
    a = ap.parse_args()
    os.makedirs(scenario.RESULTS, exist_ok=True); os.chmod(scenario.RESULTS, 0o700)
    tests = [t for t in TESTS if not a.k or any(k.lower() in t.__name__.lower() for k in a.k)]
    t0 = time.time()
    def wrap(t):
        try:
            t()
        except Exception as e:
            import traceback
            result(t.__name__, False, f'test crashed: {type(e).__name__}: {str(e)[:300]} '
                   f'{traceback.format_exc().splitlines()[-3][:200]}')
    with cf.ThreadPoolExecutor(max_workers=max(1, min(a.j, 4))) as ex:
        list(ex.map(wrap, tests))
    print(f'\n==== REGRESSION SUMMARY ({len(RESULTS)} results, {time.time() - t0:.0f} s) ====')
    for _, _, line in sorted(RESULTS):
        print(line)
    npass = sum(1 for _, ok, _ in RESULTS if ok)
    print(f'TOTAL {npass}/{len(RESULTS)} PASS')
    sys.exit(0 if npass == len(RESULTS) else 1)


if __name__ == '__main__':
    main()
