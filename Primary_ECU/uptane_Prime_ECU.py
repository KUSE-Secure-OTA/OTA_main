#!/usr/bin/env python3
"""Stateless Uptane-based baseline entry point (manuscript III-A / VI-A).

R5: same client as Prime_ECU.py with the MUCA stages disabled. The pre-R5 version of
this file had its message handler commented out (on_message = pass).
Use ``--baseline-mode stateful`` for the stateful baseline (A1).
"""
import sys

from Prime_ECU import main

if __name__ == "__main__":
    sys.exit(main(defaults={"muca": False}))
