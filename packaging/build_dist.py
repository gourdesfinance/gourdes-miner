#!/usr/bin/env python3
"""Builds the one-download miner packages served under https://gourdes.finance/miner/:

  gourdes-miner-windows-x64.zip   Python 3.12 embeddable + every package preinstalled + .bat launchers
  gourdes-miner-docker.tar.gz     Docker build context (Dockerfile + the miner files)

The miner files inside both are the ones at the root of this repository; they are checked against the
repository's SHA256SUMS first (regenerate it with `sha256sum <files> > SHA256SUMS` after an intentional change).

  python3 packaging/build_dist.py [--work DIR]

Downloads: the Python embeddable zip from python.org (sha256 pinned below, GPG-verified when this pin was set)
and the win_amd64 wheels from PyPI. Output: packaging/out/.
"""
import argparse, hashlib, io, json, os, subprocess, sys, tarfile, tempfile, urllib.request, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PUBMINER = HERE.parent
OUT = HERE / "out"
MINER_FILES = ("run.py", "gminer.py", "msolver.py", "keccak.cl", "config.example.json", "GourdesMiner.abi.json",
               "requirements.txt")
PY_VER = "3.12.10"
PY_URL = f"https://www.python.org/ftp/python/{PY_VER}/python-{PY_VER}-embed-amd64.zip"
PY_SHA256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"  # gpg: Steve Dower, 7ED1..34E5
EXTRA_WIN = ("tzdata==2026.6",)  # zoneinfo has no time zone database on Windows
WIN_ZIP = "gourdes-miner-windows-x64.zip"
DOCKER_TGZ = "gourdes-miner-docker.tar.gz"
STAMP = (2026, 12, 2, 0, 0, 0)  # fixed timestamps: the same inputs give the same zip
PTH = "python312.zip\n.\nLib\\site-packages\n..\\app\nimport site\n"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def published():
    sums = {}
    for line in (PUBMINER / "SHA256SUMS").read_text().splitlines():
        h, n = line.split()
        sums[n] = h
    out = {}
    for n in MINER_FILES:
        b = (PUBMINER / n).read_bytes()
        if sums.get(n) != sha(b):
            sys.exit(f"{PUBMINER / n} does not match SHA256SUMS")
        out[n] = b
    return out


def crlf(b):
    return b.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def python_zip(work):
    p = work / f"python-{PY_VER}-embed-amd64.zip"
    if not p.exists() or sha(p.read_bytes()) != PY_SHA256:
        with urllib.request.urlopen(PY_URL, timeout=120) as r:
            p.write_bytes(r.read())
    if sha(p.read_bytes()) != PY_SHA256:
        sys.exit("python embeddable zip: sha256 mismatch")
    return p


def site_packages(work, reqs):
    tgt = work / "site-packages"
    if tgt.exists():
        subprocess.run(["rm", "-rf", "--", str(tgt)], check=True)
    pkgs = [l.strip() for l in reqs.decode().splitlines() if l.strip()] + list(EXTRA_WIN)
    subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--no-compile", "--target", str(tgt),
                    "--platform", "win_amd64", "--python-version", "3.12", "--implementation", "cp", "--abi", "cp312",
                    "--only-binary=:all:", *pkgs], check=True)
    for junk in ("bin",):
        if (tgt / junk).exists():
            subprocess.run(["rm", "-rf", "--", str(tgt / junk)], check=True)
    return tgt


def zinfo(name, mode=0o644):
    zi = zipfile.ZipInfo(name, STAMP)
    zi.external_attr = (0o100000 | mode) << 16
    zi.compress_type = zipfile.ZIP_DEFLATED
    return zi


def build_windows(work, files):
    root = "gourdes-miner/"
    entries = {}
    with zipfile.ZipFile(python_zip(work)) as pz:
        for n in pz.namelist():
            if n.endswith("/"):
                continue
            entries[root + "python/" + n] = pz.read(n)
    entries[root + "python/python312._pth"] = crlf(PTH.encode())
    sp = site_packages(work, files["requirements.txt"])
    dists = []
    for p in sorted(sp.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            entries[root + "python/Lib/site-packages/" + p.relative_to(sp).as_posix()] = p.read_bytes()
    for d in sorted(sp.glob("*.dist-info")):
        dists.append(d.name[:-len(".dist-info")])
    for n, b in files.items():
        entries[root + "app/" + n] = b
    entries[root + "app/gourdes_start.py"] = (HERE / "gourdes_start.py").read_bytes()
    entries[root + "app/SHA256SUMS"] = "".join(f"{sha(files[n])}  {n}\n" for n in MINER_FILES).encode()
    for p in sorted((HERE / "windows").iterdir()):
        b = p.read_bytes()
        entries[root + p.name] = crlf(b) if p.suffix in (".bat", ".txt") else b
    info = (f"$GOURDES miner for Windows x64\r\n\r\nPython {PY_VER} embeddable (python.org, sha256 {PY_SHA256})\r\n"
            "Packages (win_amd64 wheels from PyPI):\r\n" + "".join(f"  {d}\r\n" for d in dists) +
            "\r\nMiner files in app\\ are listed with their sha256 in app\\SHA256SUMS.\r\n")
    entries[root + "BUILDINFO.txt"] = info.encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(entries):
            z.writestr(zinfo(n), entries[n])
    return buf.getvalue()


def build_docker(files):
    members = dict(files)
    members["gourdes_start.py"] = (HERE / "gourdes_start.py").read_bytes()
    members["Dockerfile"] = (HERE / "docker" / "Dockerfile").read_bytes()
    members["README.txt"] = (HERE / "docker" / "README.txt").read_bytes()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for n in sorted(members):
            ti = tarfile.TarInfo(n)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(members[n]), 0o644, 1796256000, 0, 0, "", ""
            t.addfile(ti, io.BytesIO(members[n]))
    import gzip
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=1796256000, compresslevel=9) as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("GOURDES_DIST_WORK") or tempfile.mkdtemp(prefix="gourdes-dist-"))
    a = ap.parse_args()
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    files = published()
    OUT.mkdir(exist_ok=True)
    for name, data in ((DOCKER_TGZ, build_docker(files)), (WIN_ZIP, build_windows(work, files))):
        (OUT / (name + ".new")).write_bytes(data)
        os.replace(OUT / (name + ".new"), OUT / name)
        print(f"{name}  {len(data):,} bytes  sha256 {sha(data)}")


if __name__ == "__main__":
    main()
