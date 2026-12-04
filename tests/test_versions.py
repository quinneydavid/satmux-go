import os
import re

import satmux

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


def test_versions_agree():
    version = read("VERSION").strip()
    assert satmux.__version__ == version
    assert f'string = "{version}"' in read("apple", "SatmuxKit", "Sources", "SatmuxTunnelCore", "CarrierPool.swift")
    assert re.search(rf"^MARKETING_VERSION = {re.escape(version)}$", read("apple", "App", "Config", "Base.xcconfig"), re.M)
