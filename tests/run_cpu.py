#!/usr/bin/env python3
"""Runs miner/run.py unchanged, with gminer replaced by the CPU stand-in (the GPU budget for the
regression suite is zero; the real kernel is exercised by the e2e). Same argv as run.py."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
MINER = os.path.dirname(HERE)
sys.path.insert(0, HERE); sys.path.insert(1, MINER)
import cpu_gminer
sys.modules['gminer'] = cpu_gminer
import run
sys.argv[0] = os.path.join(MINER, 'run.py')
run.main()
