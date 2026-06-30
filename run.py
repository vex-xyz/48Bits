#!/usr/bin/env python3
"""
run.py - Run 48Bits directly without installing it as a package.

"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bits48.cli import main

if __name__ == "__main__":
    main()
