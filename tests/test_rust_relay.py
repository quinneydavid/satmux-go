"""The Rust relay (rust/satmux-relay) serves the same stats page as satmux.py."""
import os

import satmux

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_stats_page_matches_satmux_py():
    with open(os.path.join(ROOT, "rust", "satmux-relay", "src", "stats.html"), encoding="utf-8") as f:
        assert f.read() == satmux.STATS_HTML, "copy satmux.STATS_HTML to rust/satmux-relay/src/stats.html"


def test_swift_sees_the_same_c_interface():
    """apple/SatmuxKit/Linux/SatmuxRustCore carries a copy of the Rust core's header."""
    def read(*p):
        with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
            return f.read()
    assert read("apple", "SatmuxKit", "Linux", "SatmuxRustCore", "satmux_tunnel.h") == \
        read("rust", "satmux-tunnel", "include", "satmux_tunnel.h"), "copy the header to SatmuxRustCore"
