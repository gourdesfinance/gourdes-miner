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
Windows SmartScreen may warn the first time because the .bat files are not signed; choose
"More info" and "Run anyway" only if you downloaded this zip from gourdes.finance and its sha256
matches https://gourdes.finance/miner/SHA256SUMS.
