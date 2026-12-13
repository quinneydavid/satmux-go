#!/usr/bin/env python3
"""The relay install files for one release, in dist/ (the release workflow attaches them):

    satmux-relay-X.Y.Z.tar.gz   satmux.py, VERSION, deploy/ (+ the Rust relay with --relay-bin)
    relay.sh                    deploy/relay.sh with the version, the bundle's SHA-256 and the release address
    SHA256SUMS                  both files

    scripts/relay-release.py --repo owner/name [--ref v0.8.9] [--relay-bin PATH] [--out dist]

A new server then installs with
    curl -fsSL https://github.com/<repo>/releases/download/vX.Y.Z/relay.sh | sudo sh -s -- --pair ...
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def relay_userdata():
    spec = importlib.util.spec_from_file_location("relay_userdata", os.path.join(HERE, "relay-userdata.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def render_installer(template: str, version: str, sha256: str, releases: str) -> str:
    """deploy/relay.sh with its three placeholders filled in."""
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"not a release version: {version!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("not a SHA-256")
    if not re.fullmatch(r"https://[A-Za-z0-9./_-]+", releases):
        raise ValueError(f"not a release address: {releases!r}")
    out = template
    for key, value in (("@VERSION@", version), ("@SHA256@", sha256), ("@RELEASES@", releases)):
        if out.count(key) != 1:
            raise ValueError(f"deploy/relay.sh: expected {key} once")
        out = out.replace(key, value)
    return out


def build(ref: str, repo: str, out: str, relay_bin: str = "") -> dict[str, str]:
    """Writes the three files to out; returns {file name: SHA-256}."""
    if not REPO_RE.fullmatch(repo):
        raise ValueError(f"not owner/name: {repo!r}")
    ru = relay_userdata()
    tar, commit, version = ru.release_tarball(ref, relay_bin)
    template = ru.git("show", f"{commit}:deploy/relay.sh").decode()
    bundle = f"satmux-relay-{version}.tar.gz"
    digest = hashlib.sha256(tar).hexdigest()
    installer = render_installer(template, version, digest, f"https://github.com/{repo}/releases/download")
    os.makedirs(out, exist_ok=True)
    files = {bundle: tar, "relay.sh": installer.encode()}
    sums = {}
    for name, data in files.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)
        sums[name] = hashlib.sha256(data).hexdigest()
    os.chmod(os.path.join(out, "relay.sh"), 0o755)
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="ascii") as f:
        f.writelines(f"{h}  {n}\n" for n, h in sums.items())
    return sums


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, help="owner/name of the GitHub repository the release is in")
    ap.add_argument("--ref", default="HEAD", help="tag or commit (default HEAD)")
    ap.add_argument("--relay-bin", default="", help="the Rust relay (static x86_64) to put in the bundle")
    ap.add_argument("--out", default="dist")
    args = ap.parse_args(argv)
    try:
        sums = build(args.ref, args.repo, args.out, args.relay_bin)
    except ValueError as e:
        print(f"relay-release: {e}", file=sys.stderr)
        return 1
    for name, h in sums.items():
        print(f"{h}  {args.out}/{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
