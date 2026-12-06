# gourdes-miner

Open-source proof-of-work mining client for **$GOURDES**. It reads the current challenge and target from the
`GourdesMiner` contract on Base, searches for a nonce on OpenCL devices (NVIDIA, AMD, Intel, Apple, or the
processor through PoCL) and on CPU threads, and submits `mine(nonce)` from your own wallet.

Website: https://gourdes.finance · Mining guide: https://gourdes.finance/mining/ ·
Mining spec: https://gourdes.finance/mining/spec/ · Contracts: https://github.com/gourdesfinance/gourdes-contracts

> **No paid third-party audit** of this client or of the contracts. It is dry-run by default; read the code
> and the safety model below before you let it send transactions. Security reports: [SECURITY.md](SECURITY.md).

## Facts

- **No team allocation.** New coins come only from mining; the genesis supply was placed in the launch pools.
- The creator's launch buy was **capped at 5% at the opening price**.
- The miner contract has no owner. Every parameter is fixed at deploy.

## Addresses (Base, chain id 8453)

| | Address |
|---|---|
| Miner contract (`GourdesMiner`) | `0xdfaBce24c8C1fbEc42327fb336A229606810b497` |
| Token (`GOURDES`, same address on all 13 EVM chains) | `0xB614b287dA2BD9574181cF9CCA8D049d26AF22d0` |
| Solana mint | `AzVZRbvEziY8pkQfEBACnLvjgP65MnBXSTLR7CiBmjyw` |

Mining happens only on Base. Per-chain pool and staking addresses are listed in the
[contracts README](https://github.com/gourdesfinance/gourdes-contracts#deployed-addresses).

## The puzzle

A transaction `mine(nonce)` is accepted when

```
uint256(keccak256(abi.encodePacked(challenge, msg.sender, nonce))) <= effectiveTarget()
```

with a 32-byte challenge, the 20-byte sender address and a 32-byte big-endian nonce (84 bytes hashed with
Ethereum's keccak256, not SHA3-256). The sender is part of the hash, so a solution only works for the address
it was found for. At most one solution is accepted per block. Full rules: https://gourdes.finance/mining/spec/

The [GPU mining article](https://gourdes.finance/blog/gpu-mining-proof-of-work-token-on-an-l2/) explains how
the client searches for a nonce and how the Base contract verifies the result.

Test vector (solution 615, Base block 65,295,917):

```
challenge  f4c8a9c1bc41be098103aefba6824168d2ad956c58b8ec57d2a89704b877d7a6
sender     57bb6acece1c50cda20b7963399a44c741370d22
nonce      8dfd9ca4eeff2074f8de3b4ce798e84507000000881cb1377476944b34289e2a
digest     00000000051ab79e66dc5fd218c96970a4937f6ddb781c8c5f6f1ec24980b64d
target     0000000005253335afcc44578256ce9b45e339ae4e4a3873ecbfeb74537f6731
```

## Files

| Path | What it is |
|---|---|
| `run.py` | The mining client (safety model below). `python run.py --help` for every option. |
| `gminer.py` + `keccak.cl` | OpenCL solver. `python gminer.py --list` lists devices; `--bench 10` measures a hash rate. |
| `msolver.py` | Runs several devices and CPU threads on the same puzzle; first valid nonce wins. |
| `config.example.json` | Pinned-chain config template (chain id, contract, token, code hashes, gas and spend caps). |
| `GourdesMiner.abi.json` | ABI of the deployed miner contract. |
| `requirements.txt` | Exact Python package pins. |
| `packaging/` | Builders for the Windows x64 bundle and the Docker image, and `gourdes_start.py`, the guided setup used by both. |
| `deploy/gourdes-miner.service.example` | Example hardened systemd unit (edit paths, user and GPU uuids). |
| `tests/`, `e2e/` | Regression and end-to-end tests against a local anvil chain. |

## Install and run

Python 3.12 and an OpenCL driver for your device (the NVIDIA driver includes one; for processors,
`pip install pocl-binary-distribution`).

```sh
git clone https://github.com/gourdesfinance/gourdes-miner && cd gourdes-miner
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python gminer.py --list                       # find your device
python gminer.py --opencl-device 0:0 --bench 10

cp config.example.json config.json            # then fill in contract_code_hash and token_code_hash:
                                              # keccak256 of eth_getCode(address) from two independent RPCs
# dry run (default): prints solutions, sends nothing
python run.py --rpc https://mainnet.base.org --config config.json --opencl-device 0:0 --sender 0xYourAddress
```

Sending needs `--send --keyfile <file>` (the key file must be mode 600 in a directory only you can write),
plus a price source (`--price-wei-per-gourde` or `--price-hook`) or an explicit `--no-profit-gate`.
Use a dedicated hot wallet holding only gas money, and `--forward-to` to move mined coins elsewhere.

### Downloads and verification

The [GitHub releases](https://github.com/gourdesfinance/gourdes-miner/releases) package
`run.py` with `packaging/gourdes_start.py` (`setup`, `list`, `bench`, `test`, `mine`).
Download the Windows x64 ZIP or Docker build context with the `SHA256SUMS` file for the same release.
Compare the downloaded file's SHA-256 with the manifest before extracting it. On Windows, use
`Get-FileHash .\gourdes-miner-windows-x64.zip -Algorithm SHA256`.

With the GitHub CLI, verify the Windows archive's build provenance:

```sh
gh attestation verify gourdes-miner-windows-x64.zip --repo gourdesfinance/gourdes-miner --signer-workflow gourdesfinance/gourdes-miner/.github/workflows/release.yml
```

Use `gourdes-miner-docker.tar.gz` in the same command for Docker. The Windows launchers are unsigned,
so Windows may still show a SmartScreen warning.

### Safety model (summary)

- Dry-run by default.
- Pinned config: chain id, contract, token and both code hashes are checked against the RPC at startup;
  the chain id is re-checked before every send.
- Hard gas cap per transaction type, and native-coin spend caps per hour and per day measured from the real
  wallet balance.
- Circuit breaker after repeated reverts or unconfirmed sends; it writes the stop file and exits 3.
- Receipts are verified, never trusted; an optional second independent RPC (`rpc2`) must agree.
- RPC URLs are never logged beyond scheme://host.
- Exit codes: 0 clean stop, 1 crash, 2 bad config or input, 3 safety breaker.

## Tests

Quick check of your hashing against the test vector, with no chain and no wallet:

```sh
python -c "from Crypto.Hash import keccak; m=bytes.fromhex('f4c8a9c1bc41be098103aefba6824168d2ad956c58b8ec57d2a89704b877d7a6'+'57bb6acece1c50cda20b7963399a44c741370d22'+'8dfd9ca4eeff2074f8de3b4ce798e84507000000881cb1377476944b34289e2a'); print(keccak.new(digest_bits=256,data=m).hexdigest())"
# expect 00000000051ab79e66dc5fd218c96970a4937f6ddb781c8c5f6f1ec24980b64d
```

Full suite (Linux, Docker, one NVIDIA GPU; about 10 to 15 minutes). The tests start a local anvil in the
pinned Foundry image on loopback, use only anvil's public development keys, and deploy the contracts from a
`chain/` checkout of gourdes-contracts:

```sh
git clone https://github.com/gourdesfinance/gourdes-contracts chain
git -C chain submodule update --init --depth 1
docker run --rm -v "$PWD/chain:/w" -w /w --entrypoint forge \
  ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46 build
export GOURDES_TEST_GPU=GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx   # full uuid from nvidia-smi -L
tests/run_all.sh
```

Some regression tests exercise the systemd sandbox (`systemd-run`) and expect the host layout they were
written on; treat failures there as environment-specific until checked.

## Notes on `keccak.cl`

The lookup tables in `keccak.cl` are declared `__constant`. Earlier copies (including the downloads published
at https://gourdes.finance/miner/ before this repository) declared them `static const`, which NVIDIA's OpenCL
compiler accepts but standard OpenCL C 1.2 compilers reject ("program scope variable must reside in constant
address space"), so the kernel did not build on PoCL and other non-NVIDIA drivers. With `__constant` the kernel
finds the solution-615 test vector on both NVIDIA OpenCL and PoCL. Because of this change, `keccak.cl` here
differs from the older published file and its checksum in `SHA256SUMS` is different.

## License

MIT, see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Integrations into existing open-source miners are welcome.
