$GOURDES miner for Windows (64-bit)
===================================

This folder holds everything the miner needs: a private copy of Python 3.12 (python\), its packages,
and the miner program (app\), the same files served at https://gourdes.finance/miner/. Nothing is
installed on the computer and nothing outside this folder is changed.

Before you start
  - A NEW wallet used only for mining, with a little ETH on Base for gas. Its private key is stored
    in keys\hot.key inside this folder, readable only by your Windows account.
  - For graphics card mining: the card's normal driver from NVIDIA, AMD or Intel (it includes OpenCL).
    Without one, the miner can still use processor threads, which is much slower.

Start
  1. Unzip the whole folder somewhere in your user folder, for example Documents.
  2. Double-click test-miner.bat. The first time it asks for the wallet key (typing is hidden), the
     Base endpoint (press Enter for the default) and which devices to use. The test run sends nothing;
     it prints the solutions it finds. Close the window when you have seen it work.
  3. Double-click start-miner.bat to mine for real. Each solution is sent as a transaction from the
     mining wallet and pays a small gas fee in ETH on Base.

Other files
  list-devices.bat   lists the graphics cards and measures their speed
  setup-miner.bat    run the setup again (another key, endpoint or devices)
  stop-miner.bat     stops a running miner cleanly
  settings.json      your choices (devices, endpoint); written by the setup
  config.json        the pinned contract addresses and code hashes; written by the setup
  STOP               if the miner stops itself because a safety limit tripped, it writes the reason
                     here and will not start again until you delete this file

The miner client and its safety limits are described at https://gourdes.finance/mining/

Before running the launcher, compare the ZIP's SHA-256 hash with SHA256SUMS from
the same release at https://github.com/gourdesfinance/gourdes-miner/releases.
If you have the GitHub CLI, verify the build provenance with:

  gh attestation verify gourdes-miner-windows-x64.zip --repo gourdesfinance/gourdes-miner

The .bat launchers are unsigned. Windows may still show a SmartScreen warning.
