#!/usr/bin/env python3
"""Fault-injecting JSON-RPC proxy for the miner robustness test (loopback only).

  stub_rpc.py --listen 8641 --upstream http://127.0.0.1:8640 --capture cap.jsonl --mode MODE[,MODE...]

Forwards every request to the upstream anvil and mutates replies according to --mode:
  chainid=N        eth_chainId returns N. Raw txs whose chainId != upstream's are CAPTURED (not forwarded)
                   and answered with their real hash; their receipts are faked (status 1).
  chainid_after=N:SECS  eth_chainId answers honestly for SECS seconds after stub start, then N
                   (an RPC that silently moves the client to another chain mid-run).
  fake_receipts    every eth_sendRawTransaction is captured, NOT forwarded; every receipt query returns a
                   success receipt for whatever hash is asked (a lying / compromised RPC).
  basefee=WEI      baseFeePerGas in every block reply is replaced by WEI.
  estgas=N         eth_estimateGas always answers N (never reverts).
  target=X         eth_call of target()/effectiveTarget() answers X (hex or int).
  challenge_random eth_call of challenge() answers fresh random bytes on every call.
  nonce_low        eth_getTransactionCount answers 0.
  nonce_high=K     eth_getTransactionCount answers real + K.
  pending_is_latest  eth_getTransactionCount(addr, 'pending') answers the 'latest' count (a load-balanced
                   RPC whose backend has no view of our mempool txs).
  token=ADDR       eth_call of TOKEN() answers ADDR.
  reward=N         eth_call of currentReward() answers N.
  balance_add=N    eth_getBalance answers real + N (a provider that lies about the wallet balance).
  outage=A:B       between A and B seconds after stub start every request gets a dropped connection
                   (an RPC outage).
Every raw tx seen (forwarded or captured) is decoded and appended to --capture as JSON.
"""
import argparse, json, os, threading, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from eth_account import Account
from eth_account.typed_transactions import TypedTransaction
from hexbytes import HexBytes
from Crypto.Hash import keccak

def sel(sig):
    return '0x' + keccak.new(digest_bits=256, data=sig.encode()).digest()[:4].hex()

SEL = {sel('challenge()'): 'challenge', sel('target()'): 'target', sel('effectiveTarget()'): 'target',
       sel('TOKEN()'): 'token', sel('currentReward()'): 'reward'}

def word(x):
    return '0x' + int(x).to_bytes(32, 'big').hex()

class Stub:
    def __init__(self, a):
        self.up = a.upstream
        self.modes = {}
        for m in filter(None, (a.mode or '').split(',')):
            k, _, v = m.partition('=')
            self.modes[k] = v
        self.cap = open(a.capture, 'a') if a.capture else None
        self.lock = threading.Lock()
        self.fake = set()
        self.t0 = __import__('time').time()
        self.up_chain = int(self.upstream('eth_chainId', [])['result'], 16)

    def upstream(self, method, params, rid=1):
        body = json.dumps({'jsonrpc': '2.0', 'id': rid, 'method': method, 'params': params}).encode()
        req = urllib.request.Request(self.up, body, {'Content-Type': 'application/json'})
        return json.loads(urllib.request.urlopen(req, timeout=30).read())

    def record(self, raw, forwarded):
        b = bytes.fromhex(raw[2:])
        h = '0x' + keccak.new(digest_bits=256, data=b).hexdigest()
        tx = TypedTransaction.from_bytes(HexBytes(b)).as_dict() if b[0] < 0x80 else {}
        sender = Account.recover_transaction(raw)
        rec = {'hash': h, 'from': sender, 'chainId': tx.get('chainId'), 'nonce': tx.get('nonce'),
               'to': '0x' + bytes(tx['to']).hex() if tx.get('to') else None, 'gas': tx.get('gas'),
               'maxFeePerGas': tx.get('maxFeePerGas'), 'maxPriorityFeePerGas': tx.get('maxPriorityFeePerGas'),
               'data': '0x' + bytes(tx.get('data', b'')).hex()[:72], 'forwarded': forwarded, 'raw_len': len(b)}
        with self.lock:
            if self.cap:
                self.cap.write(json.dumps(rec) + '\n'); self.cap.flush()
        return h, rec

    def handle(self, req):
        m, p, rid = req.get('method'), req.get('params', []), req.get('id')
        M = self.modes
        ok = lambda r: {'jsonrpc': '2.0', 'id': rid, 'result': r}
        if m == 'eth_chainId' and 'chainid' in M:
            return ok(hex(int(M['chainid'])))
        if m == 'eth_chainId' and 'chainid_after' in M:
            n, _, s = M['chainid_after'].partition(':')
            if __import__('time').time() - self.t0 > float(s):
                return ok(hex(int(n)))
        if m == 'eth_sendRawTransaction':
            raw = p[0]
            b = bytes.fromhex(raw[2:])
            cid = TypedTransaction.from_bytes(HexBytes(b)).as_dict().get('chainId') if b[0] < 0x80 else None
            if 'fake_receipts' in M or ('chainid' in M and cid != self.up_chain):
                h, _ = self.record(raw, False)
                with self.lock: self.fake.add(h)
                return ok(h)
            self.record(raw, True)
        if m == 'eth_getTransactionReceipt':
            h = p[0]
            if 'fake_receipts' in M or h in self.fake:
                blk = self.upstream('eth_blockNumber', [])['result']
                return ok({'transactionHash': h, 'status': '0x1', 'blockNumber': blk, 'blockHash': '0x' + '11' * 32,
                           'transactionIndex': '0x0', 'gasUsed': '0x5208', 'cumulativeGasUsed': '0x5208',
                           'effectiveGasPrice': '0x1', 'logs': [], 'logsBloom': '0x' + '00' * 256, 'type': '0x2',
                           'from': '0x' + '00' * 20, 'to': '0x' + '00' * 20, 'contractAddress': None})
        if m == 'eth_getBalance' and 'balance_add' in M:
            r = self.upstream(m, p, rid)
            return ok(hex(int(r['result'], 16) + int(M['balance_add'])))
        if m == 'eth_estimateGas' and 'estgas' in M:
            return ok(hex(int(M['estgas'])))
        if m == 'eth_getTransactionCount':
            if 'nonce_low' in M:
                return ok('0x0')
            if 'nonce_high' in M:
                r = self.upstream(m, p, rid)
                return ok(hex(int(r['result'], 16) + int(M['nonce_high'])))
            if 'pending_is_latest' in M and len(p) > 1 and p[1] == 'pending':
                return self.upstream(m, [p[0], 'latest'], rid)
        if m == 'eth_call':
            what = SEL.get((p[0].get('data') or p[0].get('input') or '')[:10])
            if what == 'challenge' and 'challenge_random' in M:
                return ok('0x' + os.urandom(32).hex())
            if what == 'target' and 'target' in M:
                return ok(word(int(M['target'], 0)))
            if what == 'token' and 'token' in M:
                return ok('0x' + '00' * 12 + M['token'][2:].lower())
            if what == 'reward' and 'reward' in M:
                return ok(word(int(M['reward'], 0)))
        r = self.upstream(m, p, rid)
        if m in ('eth_getBlockByNumber', 'eth_getBlockByHash') and 'basefee' in M and r.get('result'):
            r['result']['baseFeePerGas'] = hex(int(M['basefee']))
        return r

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--listen', type=int, required=True)
    ap.add_argument('--upstream', required=True)
    ap.add_argument('--capture')
    ap.add_argument('--mode', default='')
    a = ap.parse_args()
    stub = Stub(a)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *x): pass
        def do_POST(self):
            if 'outage' in stub.modes:
                a_, _, b_ = stub.modes['outage'].partition(':')
                el = __import__('time').time() - stub.t0
                if float(a_) <= el < float(b_):
                    self.close_connection = True
                    self.connection.close()
                    return
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            out = [stub.handle(x) for x in body] if isinstance(body, list) else stub.handle(body)
            data = json.dumps(out).encode()
            self.send_response(200); self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)

    ThreadingHTTPServer(('127.0.0.1', a.listen), H).serve_forever()

if __name__ == '__main__':
    main()
