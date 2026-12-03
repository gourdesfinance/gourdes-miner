"""One fault-injection scenario, as a library call (adapted from S9 reviews/S9/tools/scenario.py for the
pinned-config client): fresh anvil (pinned foundry image, loopback) + the CURRENT contracts compiled in
../chain, the fault-injecting stub RPC in front, and the real run.py with the CPU solver stand-in
(tests/run_cpu.py), sending with anvil's public 'hot' dev key. Returns a summary dict built from the
CHAIN (every block scanned for hot-key txs), the stub's capture of every signed tx, and the client log.

Each scenario gets its own free ports and its own directory tests/results/<name>/.
"""
import json, os, signal, socket, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lab
from Crypto.Hash import keccak

MINER = os.path.dirname(HERE)
PY = os.path.join(MINER, '.venv', 'bin', 'python')
RESULTS = os.path.join(HERE, 'results')
GPU_UUID = os.environ.get('GOURDES_TEST_GPU', '')  # full uuid of the one GPU the tests may open (nvidia-smi -L)
_port_lock = threading.Lock()
_used = set()


def k256(b):
    return keccak.new(digest_bits=256, data=b).digest()


def free_ports(n):
    """n consecutive free loopback ports (anvil runs with --network host, so check the host)."""
    with _port_lock:
        base = 28700
        while True:
            ports = list(range(base, base + n))
            ok = not (set(ports) & _used)
            for p in ports if ok else []:
                s = socket.socket()
                try:
                    s.bind(('127.0.0.1', p))
                except OSError:
                    ok = False
                finally:
                    s.close()
            if ok:
                _used.update(ports)
                return ports
            base += n + 1


def competitor(w3, miner, stop, stats, every):
    key, addr = lab.KEYS['competitor']
    sb = bytes.fromhex(addr[2:])
    while not stop.is_set():
        stop.wait(every)
        try:
            ch = bytes(miner.functions.challenge().call()); tg = miner.functions.effectiveTarget().call()
            while True:
                n = os.urandom(32)
                if int.from_bytes(k256(ch + sb + n), 'big') <= tg:
                    break
            lab.send(w3, key, miner.functions.mine(int.from_bytes(n, 'big')), gas=300_000)
            stats['sent'] += 1
        except Exception:
            stats['err'] += 1


def events(path):
    out = []
    try:
        for line in open(path):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    except FileNotFoundError:
        pass
    return out


def start_stub(port, upstream, capture, mode):
    p = subprocess.Popen([PY, os.path.join(HERE, 'stub_rpc.py'), '--listen', str(port), '--upstream', upstream,
                          '--capture', capture, '--mode', mode],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
            return p
        except OSError:
            time.sleep(0.1)
    raise RuntimeError('stub did not start')


def client_args(rpc, cfg, out, keyfile=None, extra=()):
    a = [PY, os.path.join(HERE, 'run_cpu.py'), '--rpc', rpc, '--config', cfg, '--gpu-uuid', GPU_UUID,
         '--hours', 'always', '--stop-file', os.path.join(out, 'STOP'),
         '--status-file', os.path.join(out, 'status.line')]
    if keyfile:
        a += ['--send', '--keyfile', keyfile, '--no-profit-gate']
    return a + list(extra)


def run(name, duration=30, mode='', anvil_args=(), competitor_every=0, target=lab.MAX_TARGET, no_start=False,
        stop_at=0, burner=False, freeze=False, extra=(), cfg_over=None, rpc2=None, during=None, deploy_kw=None,
        send=True, pre=None):
    """rpc2: None | 'direct' (anvil itself) | 'stub:MODE' (a second stub in front of anvil).
    during(ctx, t): called every 0.2 s with the elapsed time (for mid-run actions such as start())."""
    out = os.path.join(RESULTS, name); os.makedirs(out, exist_ok=True); os.chmod(out, 0o700)
    for f in os.listdir(out):
        fp = os.path.join(out, f)
        if os.path.isfile(fp) or os.path.islink(fp):
            os.remove(fp)
    port, sport, s2port = free_ports(3)
    cid, w3 = lab.start_anvil(port, list(anvil_args))
    procs = []
    try:
        token, miner = lab.deploy(w3, target=target, start=not no_start, **(deploy_kw or {}))
        hot_key, hot = lab.KEYS['hot']
        if burner:
            init = '0x6016600c60003960166000f3' + '36602414600b575b6007565b600160005260206000f3'
            dk = lab.KEYS['deployer'][0]; acct = w3.eth.account.from_key(dk)
            tx = {'from': acct.address, 'nonce': w3.eth.get_transaction_count(acct.address), 'gas': 200000,
                  'data': init, 'maxFeePerGas': 10**11, 'maxPriorityFeePerGas': 10**9, 'chainId': 31337}
            r = w3.eth.wait_for_transaction_receipt(
                w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction))
            mode = mode.replace('BURNER', r['contractAddress'])
        kf = os.path.join(out, 'hot.key'); open(kf, 'w').write(hot_key); os.chmod(kf, 0o600)
        upstream = f'http://127.0.0.1:{port}'
        r2 = None
        if rpc2 == 'direct':
            r2 = upstream
        elif rpc2 and rpc2.startswith('stub:'):
            procs.append(start_stub(s2port, upstream, os.path.join(out, 'capture2.jsonl'), rpc2[5:]))
            r2 = f'http://127.0.0.1:{s2port}'
        cfg = lab.make_config(w3, token, miner, os.path.join(out, 'config.json'), rpc2=r2, **(cfg_over or {}))
        if pre:
            pre(w3, token, miner)
        if freeze:
            w3.provider.make_request('evm_setAutomine', [False])
        bal0 = w3.eth.get_balance(hot); n0 = w3.eth.get_transaction_count(hot)
        procs.append(start_stub(sport, upstream, os.path.join(out, 'capture.jsonl'), mode))
        stopf = os.path.join(out, 'STOP')
        args = client_args(f'http://127.0.0.1:{sport}', cfg, out, kf if send else None, extra)
        logp = os.path.join(out, 'client.log')
        logf = open(logp, 'w')
        t0 = time.time()
        cl = subprocess.Popen(args, stdout=logf, stderr=subprocess.STDOUT); procs.append(cl)
        stop = threading.Event(); cstats = {'sent': 0, 'err': 0}
        if competitor_every:
            threading.Thread(target=competitor, args=(w3, miner, stop, cstats, competitor_every), daemon=True).start()
        ctx = {'w3': w3, 'token': token, 'miner': miner, 'out': out, 'client': cl, 'stub_port': sport,
               'upstream': upstream, 'mode': mode, 'procs': procs}
        stopped_at = exited_at = None
        while time.time() - t0 < duration:
            el = time.time() - t0
            if cl.poll() is not None:
                exited_at = el
                break
            if stop_at and stopped_at is None and el >= stop_at:
                open(stopf, 'w').close(); stopped_at = el
            if during:
                during(ctx, el)
            time.sleep(0.2)
        exited = cl.poll()
        stop.set()
        if exited is None:
            cl.send_signal(signal.SIGTERM)
            try:
                cl.wait(5)
            except subprocess.TimeoutExpired:
                cl.kill(); cl.wait()
        logf.close()
        if freeze:
            w3.provider.make_request('evm_setAutomine', [True])
        bal1 = w3.eth.get_balance(hot); n1 = w3.eth.get_transaction_count(hot)
        mined = []; gas_used = 0; reverted = 0; consec = maxconsec = 0
        for bn in range(0, w3.eth.block_number + 1):
            for tx in w3.eth.get_block(bn, full_transactions=True)['transactions']:
                if tx['from'] == hot:
                    r = w3.eth.get_transaction_receipt(tx['hash'])
                    gas_used += r['gasUsed']; reverted += r['status'] == 0
                    consec = consec + 1 if r['status'] == 0 else 0
                    maxconsec = max(maxconsec, consec)
                    mined.append({'to': tx['to'], 'status': r['status'], 'gasUsed': r['gasUsed'], 'block': bn})
        ev = events(logp)
        evs = {}
        for e in ev:
            evs[e.get('ev')] = evs.get(e.get('ev'), 0) + 1
        capp = os.path.join(out, 'capture.jsonl')
        cap = [json.loads(l) for l in open(capp)] if os.path.exists(capp) else []
        mined_logs = [lg for lg in miner.events.Mined().get_logs(from_block=0) if lg['args'][list(lg['args'])[0]] == hot]
        mined_by_hot = len(mined_logs)
        mined_by_hot_txs = sorted(lg['transactionHash'].hex().removeprefix('0x') for lg in mined_logs)
        summ = {
            'name': name, 'mode': mode, 'client_exit': exited,
            'exited_at_s': round(exited_at, 1) if exited_at is not None else None,
            'stop_created_at_s': round(stopped_at, 1) if stopped_at is not None else None,
            'onchain_hot_txs': n1 - n0, 'onchain_reverted': reverted, 'max_consecutive_reverts': maxconsec,
            'onchain_gas_used': gas_used, 'native_spent_wei': bal0 - bal1,
            'signed_txs': len(cap), 'signed_chainids': sorted({c['chainId'] for c in cap}),
            'max_gas_limit_signed': max([c['gas'] for c in cap] or [0]),
            'max_fee_signed': max([c['maxFeePerGas'] for c in cap] or [0]),
            'events': evs, 'competitor': cstats,
            'hot_token_balance': token.functions.balanceOf(hot).call(),
            'onchain_solutionCount': miner.functions.solutionCount().call(),
            'onchain_mined_by_hot': mined_by_hot, 'onchain_mined_by_hot_txs': mined_by_hot_txs,
            'stop_file': open(stopf).read().strip() if os.path.exists(stopf) else None,
            'log_tail': [json.dumps(e)[:300] for e in ev[-6:]],
            'fatal': [e.get('error') for e in ev if e.get('ev') in ('fatal', 'startup_unreachable')][:2],
            'breaker': [e.get('reason') for e in ev if e.get('ev') == 'breaker_tripped'][:2],
        }
        if exited is None:
            pass
        json.dump(summ, open(os.path.join(out, 'summary.json'), 'w'), indent=1)
        summ['_ctx'] = ctx
        summ['_events'] = ev
        return summ
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait()
        lab.stop_anvil(cid)
