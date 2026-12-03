#!/usr/bin/env python3
"""Print one value of .github/xwing/lock.json:  xwing_lock.py libsodium.sha256"""
import json
import os
import sys

value = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "xwing", "lock.json")))
for part in sys.argv[1].split("."):
    value = value[part]
print(value)
