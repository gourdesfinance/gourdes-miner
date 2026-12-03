"""CPU stand-in for gminer.Solver with the identical interface, so run.py's control logic can be fault-tested
for minutes without GPU load (the GPU budget for this review is 60 s total). Only used where the kernel is not
the thing under test; the kernel itself is tested separately in kernel_test.py."""
import os, time
from Crypto.Hash import keccak

class _Dev:
    name = 'CPU stand-in (S9 test harness)'

class Solver:
    def __init__(self, batch=1 << 26):
        self.dev = _Dev(); self.batch = 4096

    def verify_uuid(self, uuid):
        # the stand-in opens no GPU; report that honestly instead of pretending to have checked one
        return {'uuid': uuid, 'pci_bus_id': 'none (CPU stand-in, no GPU opened)'}

    def solve(self, challenge, sender, target, max_seconds=None, stats=None, should_abort=None, sleep_between=0.0):
        t0 = time.time()
        while True:
            for _ in range(self.batch):
                n = os.urandom(32)
                d = keccak.new(digest_bits=256, data=challenge + sender + n).digest()
                if int.from_bytes(d, 'big') <= target:
                    if stats is not None: stats['hashes'] = stats.get('hashes', 0) + 1
                    return int.from_bytes(n, 'big'), d
            if stats is not None: stats['hashes'] = stats.get('hashes', 0) + self.batch
            if max_seconds and time.time() - t0 > max_seconds: return None
            if should_abort and should_abort(): return None
            if sleep_between:  # sliced like gminer.py, so stop/abort is seen within 0.5 s
                t_end = time.time() + sleep_between
                while time.time() < t_end:
                    time.sleep(min(0.5, max(0.0, t_end - time.time())))
                    if should_abort and should_abort(): return None
