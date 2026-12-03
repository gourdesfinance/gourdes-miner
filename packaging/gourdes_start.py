#!/usr/bin/env python3
"""Easy start for the $GOURDES miner (Windows bundle and Docker image).

It wraps run.py, the same mining client served at https://gourdes.finance/miner/, without changing it:
  setup   ask for the mining wallet's private key (hidden input), the Base endpoint and the devices, and
          write config.json with the code hashes read from two independent Base endpoints
  list    list the OpenCL devices (graphics cards, and processors with an OpenCL driver)
  bench   measure the hash rate of the chosen devices for 10 seconds
  test    run the client without sending anything (dry run): it only prints the solutions it finds
  mine    run the client for real: it sends each solution as a transaction from the mining wallet

Everything it writes goes in the data folder (--data): settings.json, config.json, keys/hot.key, STOP and
status.line. The private key is never printed and never leaves that file except to sign transactions.
"""
import argparse, getpass, json, os, shutil, stat, subprocess, sys, time

APP = os.path.dirname(os.path.abspath(__file__))
if APP not in sys.path:
    sys.path.insert(0, APP)

IS_WIN = os.name == 'nt'
DEFAULT_RPC = 'https://mainnet.base.org'
CHECK_RPC = 'https://base-rpc.publicnode.com'   # second operator, used to cross-check the code hashes
BASE_CHAIN_ID = 8453

# ------------------------------------------------------------------ Windows compatibility for run.py/msolver.py
# These run at import time, so they also apply inside the solver worker processes, which multiprocessing
# starts by importing this file again (spawn). They only replace POSIX-only behaviour; Linux is unchanged.
if IS_WIN:
    import ctypes
    from ctypes import wintypes
    _k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _k32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.GetCurrentProcess.restype = wintypes.HANDLE
    _k32.SetPriorityClass.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _SYNCHRONIZE, _WAIT_TIMEOUT, _IDLE_PRIORITY_CLASS = 0x00100000, 0x102, 0x40
    _parent_handles = {}

    def _win_orphaned(parent):
        """Windows does not re-parent orphans, so os.getppid() never changes when the client dies.
        Hold a handle to the parent from the first check on and ask whether that process has exited."""
        h = _parent_handles.get(parent)
        if h is None:
            h = _k32.OpenProcess(_SYNCHRONIZE, False, parent)
            if not h:
                return True
            _parent_handles[parent] = h
        return _k32.WaitForSingleObject(h, 0) != _WAIT_TIMEOUT

    def _win_nice(_inc):
        """os.nice does not exist on Windows: processor threads run at idle priority instead."""
        _k32.SetPriorityClass(_k32.GetCurrentProcess(), _IDLE_PRIORITY_CLASS)
        return 19

    os.nice = _win_nice
    try:
        import msolver
        msolver._orphaned = _win_orphaned
    except ImportError:
        pass


# ------------------------------------------------------------------ OpenCL kernel portability
# keccak.cl declares its round-constant tables as `static const` at program scope. NVIDIA's compiler accepts that,
# but OpenCL 1.2 compilers (PoCL, and some AMD/Intel drivers) only allow program-scope data in the __constant
# address space. For every device that is not NVIDIA the tables are compiled as `__constant` instead: the same
# values, read-only either way. NVIDIA devices compile keccak.cl unchanged.
def _portable_kernel(src):
    return src.replace('static const ulong RC[', '__constant ulong RC[') \
              .replace('static const int ROTC[', '__constant int ROTC[') \
              .replace('static const int PIL[', '__constant int PIL[')


class _PortableCL:
    def __init__(self, cl):
        self._cl = cl

    def __getattr__(self, name):
        return getattr(self._cl, name)

    def Program(self, ctx, src, *args, **kw):
        if not all('NVIDIA' in d.platform.name for d in ctx.devices):
            src = _portable_kernel(src)
        return self._cl.Program(ctx, src, *args, **kw)


try:
    import gminer
    if not isinstance(gminer.cl, _PortableCL):
        gminer.cl = _PortableCL(gminer.cl)
except Exception:  # no OpenCL loader at all: processor threads still work
    pass


def say(msg=''):
    print(msg, flush=True)


def ask(prompt, default=None):
    tail = f' [{default}]' if default not in (None, '') else ''
    try:
        v = input(f'{prompt}{tail}: ').strip()
    except EOFError:
        v = ''
    return v or (default if default is not None else '')


def die(msg, code=2):
    say(f'\nERROR: {msg}')
    sys.exit(code)


# ------------------------------------------------------------------ key file
def _win_sid():
    out = subprocess.run(['whoami', '/user', '/fo', 'csv', '/nh'], capture_output=True, text=True, check=True).stdout
    return out.strip().split(',')[-1].strip().strip('"')


def _win_acl_sids(path):
    ps = ("$ErrorActionPreference='Stop'; (Get-Acl -LiteralPath $env:GK_PATH).Access | ForEach-Object { "
          "$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value + '|' + $_.AccessControlType }")
    r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True, text=True,
                       env={**os.environ, 'GK_PATH': path})
    if r.returncode != 0:
        raise OSError(f'cannot read the permissions of {path}')
    return [l.strip().split('|') for l in r.stdout.splitlines() if '|' in l]


def _win_lock_down(path):
    """Replaces the permissions of the file or folder with one entry: full control for the current Windows user
    (no inherited entries, no other accounts)."""
    ps = ("$ErrorActionPreference='Stop'; $p=$env:GK_PATH; $sid=New-Object Security.Principal.SecurityIdentifier($env:GK_SID); "
          "if (Test-Path -LiteralPath $p -PathType Container) { $acl=New-Object Security.AccessControl.DirectorySecurity; "
          "$r=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow') } "
          "else { $acl=New-Object Security.AccessControl.FileSecurity; "
          "$r=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow') }; "
          "$acl.SetOwner($sid); $acl.SetAccessRuleProtection($true,$false); $acl.AddAccessRule($r); "
          "Set-Acl -LiteralPath $p -AclObject $acl")
    r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True, text=True,
                       env={**os.environ, 'GK_PATH': path, 'GK_SID': _win_sid()})
    if r.returncode != 0:
        raise OSError(f'cannot restrict the permissions of {path}: {(r.stderr or r.stdout).strip()[:300]}')


def win_check_keyfile(path):
    """Windows version of run.py's key-file rule (mode 600 in a directory only you can write): the key file must
    be a regular file whose permissions grant nobody but you, SYSTEM and Administrators."""
    # you, SYSTEM, Administrators, and the OWNER RIGHTS / CREATOR OWNER placeholders (which stand for the owner)
    allowed = {_win_sid(), 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-4', 'S-1-3-0'}
    if os.path.islink(path) or not os.path.isfile(path):
        raise OSError(f'{path} is not a regular file')
    for target in (path, os.path.dirname(os.path.abspath(path))):
        for sid, kind in _win_acl_sids(target):
            if kind == 'Allow' and sid not in allowed:
                raise OSError(f'{target} can be opened by another account ({sid}). Run setup-miner.bat again: '
                              'it restricts the key folder and file to your account')


def _install_win_key_loader():
    import run

    def _load_key(path):
        from eth_account import Account
        if not path:
            run.fatal('--send requires --keyfile')
        try:
            win_check_keyfile(path)
        except OSError as e:
            run.fatal(f'keyfile: {e}')
        key = open(path).read().strip()
        try:
            acct = Account.from_key(key)
        except Exception as e:
            run.fatal(f'keyfile {path}: not a valid private key ({type(e).__name__})')
        del key
        return acct

    run.Client._load_key = staticmethod(_load_key)


def write_key(keydir, keyfile):
    from eth_account import Account
    say('\nThe miner needs the private key of the wallet it mines with. Use a NEW wallet made only for mining,')
    say('with a little ETH on Base for gas and nothing else in it. The key is stored in')
    say(f'  {keyfile}')
    say('readable only by you. Typing is hidden: paste the key and press Enter.')
    for _ in range(3):
        try:
            if sys.stdin.isatty():
                k = getpass.getpass('Private key (64 hex digits, 0x optional): ').strip()
            else:  # piped in (scripted setup): read one line, print nothing of it
                say('Private key: (read from standard input)')
                k = sys.stdin.readline().strip()
                if not k:
                    raise EOFError
        except EOFError:
            die('no key given (run setup in an interactive window)')
        if k[:2] in ('0x', '0X'):
            k = k[2:]
        try:
            if len(k) != 64:
                raise ValueError
            bytes.fromhex(k)
            acct = Account.from_key(k)
            break
        except Exception:
            say('That is not a 64-digit hex private key. Try again.')
    else:
        die('no valid key given')
    os.makedirs(keydir, mode=0o700, exist_ok=True)
    if IS_WIN:
        _win_lock_down(keydir)
    else:
        os.chmod(keydir, 0o700)
    tmp = keyfile + '.new'
    if os.path.exists(tmp):
        os.remove(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write('0x' + k)
    del k
    if IS_WIN:
        _win_lock_down(tmp)
    os.replace(tmp, keyfile)
    if IS_WIN:
        win_check_keyfile(keyfile)
    say(f'Key saved. Mining address: {acct.address}')
    return acct.address


def key_address(keyfile):
    from eth_account import Account
    with open(keyfile) as f:
        return Account.from_key(f.read().strip()).address


# ------------------------------------------------------------------ config.json
def code_hash(rpc, addr):
    from web3 import Web3
    w = Web3(Web3.HTTPProvider(rpc, request_kwargs={'timeout': 15}))
    cid = w.eth.chain_id
    if cid != BASE_CHAIN_ID:
        raise RuntimeError(f'endpoint is on chain {cid}, not Base ({BASE_CHAIN_ID})')
    code = w.eth.get_code(Web3.to_checksum_address(addr))
    if not code:
        raise RuntimeError(f'no contract code at {addr}')
    return '0x' + bytes(Web3.keccak(code)).hex()


def write_config(data, rpc):
    path = os.path.join(data, 'config.json')
    conf = json.load(open(os.path.join(APP, 'config.example.json')))
    abi = os.path.join(APP, conf.get('abi_file') or 'GourdesMiner.abi.json')
    try:
        conf['abi_file'] = os.path.relpath(abi, data).replace('\\', '/')
    except ValueError:  # another drive letter
        conf['abi_file'] = abi
    say('\nReading the code hashes of the miner contract and the coin from two Base endpoints ...')
    for k, addr in (('contract_code_hash', conf['contract']), ('token_code_hash', conf['token'])):
        a = code_hash(rpc, addr)
        if rpc.rstrip('/') != CHECK_RPC:
            try:
                b = code_hash(CHECK_RPC, addr)
            except Exception as e:
                die(f'the check endpoint could not be read ({type(e).__name__}); try again later')
            if a != b:
                die(f'the two endpoints disagree about the code at {addr}; not writing the config')
        conf[k] = a
        say(f'  {k}: {a}')
    tmp = path + '.new'
    with open(tmp, 'w') as f:
        json.dump(conf, f, indent=2)
        f.write('\n')
    os.replace(tmp, path)
    say(f'Config written: {path}')


# ------------------------------------------------------------------ devices
def opencl_devices():
    try:
        import gminer
        return gminer.list_opencl_devices()
    except Exception as e:
        say(f'(OpenCL not available: {type(e).__name__}: {str(e)[:200]})')
        return []


def print_devices(devs):
    if not devs:
        say('No OpenCL device found. Graphics cards need their vendor driver; the processor can still mine.')
    for i, (pi, di, pn, dn, dt) in enumerate(devs, 1):
        say(f'  {i}. {pi}:{di}  {dt:<5} {dn}  [{pn}]')


def default_cpu_threads():
    return max(1, (os.cpu_count() or 2) // 2)


def choose_devices(devs):
    gpus = [d for d in devs if d[4] == 'GPU']
    say('\nOpenCL devices on this computer:')
    print_devices(devs)
    default = ','.join(str(devs.index(d) + 1) for d in gpus) or 'none'
    sel = ask('Which devices should mine? Numbers separated by commas, or "none"', default)
    chosen = []
    if sel.lower() != 'none':
        for part in sel.replace(' ', '').split(','):
            if not part:
                continue
            if not part.isdigit() or not 1 <= int(part) <= len(devs):
                die(f'{part!r} is not one of the numbers above')
            d = devs[int(part) - 1]
            chosen.append(f'{d[0]}:{d[1]}')
    cpu_default = '0' if chosen else str(default_cpu_threads())
    say(f'This computer has {os.cpu_count()} processor threads. Processor mining is far slower than a graphics card '
        'and runs at the lowest priority.')
    cpu = ask('How many processor threads should mine (0 = none)', cpu_default)
    if not cpu.isdigit():
        die('enter a whole number')
    if not chosen and int(cpu) == 0:
        die('choose at least one device or one processor thread')
    return sorted(set(chosen)), int(cpu)


def parse_devices(spec):
    """Non-interactive device choice: 'gpus' (every OpenCL GPU), 'all' (every OpenCL device) or 'P:D,P:D'."""
    devs = opencl_devices()
    if spec in ('gpus', 'all'):
        return [f'{d[0]}:{d[1]}' for d in devs if spec == 'all' or d[4] == 'GPU']
    return [s.strip() for s in spec.split(',') if s.strip()]


# ------------------------------------------------------------------ settings
def settings_path(data):
    return os.path.join(data, 'settings.json')


def load_settings(data):
    p = settings_path(data)
    if not os.path.exists(p):
        return None
    return json.load(open(p))


def save_settings(data, s):
    p = settings_path(data)
    with open(p + '.new', 'w') as f:
        json.dump(s, f, indent=2)
        f.write('\n')
    os.replace(p + '.new', p)


def setup(a):
    data = a.data
    os.makedirs(data, exist_ok=True)
    keydir = os.path.join(data, 'keys')
    keyfile = os.path.join(keydir, 'hot.key')
    say('=== $GOURDES miner setup ===')
    if os.path.exists(keyfile):
        try:
            addr = key_address(keyfile)
        except Exception:
            die(f'{keyfile} does not hold a valid key; delete it and run setup again')
        if IS_WIN:  # (re)apply the permissions, in case the folder was copied or unzipped elsewhere
            _win_lock_down(keydir)
            _win_lock_down(keyfile)
        say(f'Using the key already saved in {keyfile} (address {addr}).')
        if ask('Replace it with another key? (y/N)', 'n').lower().startswith('y'):
            addr = write_key(keydir, keyfile)
    else:
        addr = write_key(keydir, keyfile)
    rpc = a.rpc or ask('\nBase JSON-RPC endpoint', DEFAULT_RPC)
    if not rpc.startswith(('https://', 'http://')):
        die('the endpoint must start with https://')
    write_config(data, rpc)
    if a.devices:
        devices, cpu = parse_devices(a.devices), a.cpu_threads
    else:
        devices, cpu = choose_devices(opencl_devices())
    s = {'rpc': rpc, 'opencl_devices': devices, 'cpu_threads': cpu, 'address': addr,
         'max_fee_gwei': 5.0, 'extra_args': []}
    save_settings(data, s)
    say(f'\nSettings saved in {settings_path(data)}. Edit that file to change the devices later.')
    return s


def need_settings(a):
    s = load_settings(a.data)
    if s is None:
        if not sys.stdin.isatty():
            die('not set up yet: run setup first in an interactive window')
        s = setup(a)
    if not os.path.exists(os.path.join(a.data, 'config.json')):
        write_config(a.data, s['rpc'])
    if a.devices:
        s['opencl_devices'], s['cpu_threads'] = parse_devices(a.devices), a.cpu_threads
    if a.cpu_threads and not a.devices:
        s['cpu_threads'] = a.cpu_threads
    return s


def check_stop_file(data):
    stop = os.path.join(data, 'STOP')
    if not os.path.lexists(stop):
        return
    try:
        why = open(stop).read().strip()
    except OSError:
        why = '(unreadable)'
    if why.startswith('stop requested'):
        os.remove(stop)  # left by stop-miner; starting again is what the user asked for
        return
    say(f'A STOP file is in {data}:\n  {why}')
    say('The miner wrote it because a safety limit tripped. Read the reason, fix the cause, then delete the STOP '
        'file and start again.')
    sys.exit(3)


def run_client(a, send):
    s = need_settings(a)
    data = a.data
    check_stop_file(data)
    argv = ['run.py', '--rpc', s['rpc'], '--config', os.path.join(data, 'config.json'),
            '--stop-file', os.path.join(data, 'STOP'), '--status-file', os.path.join(data, 'status.line'),
            '--max-fee-gwei', str(s.get('max_fee_gwei', 5.0))]
    for d in s.get('opencl_devices') or []:
        argv += ['--opencl-device', d]
    if s.get('cpu_threads'):
        argv += ['--cpu-threads', str(int(s['cpu_threads']))]
    if send:
        argv += ['--send', '--keyfile', os.path.join(data, 'keys', 'hot.key'), '--no-profit-gate']
    else:
        argv += ['--sender', s.get('address') or key_address(os.path.join(data, 'keys', 'hot.key'))]
    argv += list(s.get('extra_args') or []) + list(a.extra or [])
    say(('MINING: solutions are sent as transactions from ' if send else
         'TEST RUN: nothing is sent; solutions are only printed. Address: ') + s.get('address', ''))
    say('Stop with Ctrl+C' + (' or stop-miner.bat' if IS_WIN else ' or by creating the STOP file') + '.\n')
    if IS_WIN:
        _install_win_key_loader()
    import run
    sys.argv = argv
    run.main()


def bench(a):
    s = load_settings(a.data) or {}
    devices = parse_devices(a.devices) if a.devices else (s.get('opencl_devices') or [])
    cpu = a.cpu_threads if a.cpu_threads else (0 if a.devices else int(s.get('cpu_threads') or 0))
    secs = a.seconds
    if not devices and not cpu:
        devices = parse_devices('gpus')
        cpu = 0 if devices else 1
    import gminer
    for d in devices:
        pi, di = (int(x) for x in d.split(':'))
        sol = gminer.Solver(opencl_device=(pi, di))
        st = {}
        t0 = time.time()
        sol.solve(os.urandom(32), os.urandom(20), 0, max_seconds=secs, stats=st)
        dt = time.time() - t0
        say(f'{d}  {sol.dev.name.strip()}: {st.get("hashes", 0) / dt / 1e6:.1f} million hashes per second')
    if cpu:
        import msolver
        m = msolver.MultiSolver([('cpu', cpu)])
        try:
            st = {}
            t0 = time.time()
            m.solve(os.urandom(32), os.urandom(20), 0, max_seconds=secs, stats=st)
            dt = time.time() - t0
            say(f'{cpu} processor thread(s): {st.get("hashes", 0) / dt / 1e6:.3f} million hashes per second')
        finally:
            m.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('command', choices=['setup', 'list', 'bench', 'test', 'mine'])
    ap.add_argument('--data', default=os.environ.get('GOURDES_DATA') or os.path.dirname(APP),
                    help='folder for settings, config, key, STOP and status files')
    ap.add_argument('--rpc', default=os.environ.get('GOURDES_RPC'), help=f'Base JSON-RPC endpoint (default {DEFAULT_RPC})')
    ap.add_argument('--devices', default=os.environ.get('GOURDES_DEVICES'),
                    help="'gpus' (every OpenCL GPU), 'all', or PLATFORM:DEVICE pairs separated by commas")
    ap.add_argument('--cpu-threads', type=int, default=int(os.environ.get('GOURDES_CPU_THREADS') or 0))
    ap.add_argument('--seconds', type=float, default=10.0, help='bench length')
    ap.add_argument('extra', nargs='*', help='after --, more options passed to run.py')
    a = ap.parse_args()
    a.data = os.path.abspath(a.data)
    if a.command == 'list':
        print_devices(opencl_devices())
    elif a.command == 'setup':
        setup(a)
    elif a.command == 'bench':
        bench(a)
    else:
        run_client(a, send=a.command == 'mine')


if __name__ == '__main__':
    main()
