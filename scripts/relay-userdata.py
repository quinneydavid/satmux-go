#!/usr/bin/env python3
"""Print the cloud-init user-data for a satmux relay VM, with one release of the code inside it.

Every upgrade is a rebuild: a new VM from a plain Debian cloud image plus this file. The VM never
downloads code (no repository credentials, no extra egress), and the keys live on a second disk
that outlives each VM, so devices keep their profiles across rebuilds.

    scripts/relay-userdata.py --ref v0.3.1 --host relay.example.com --public-port 8444 --alt-port 443 \\
        --keys phone,laptop --state-disk /dev/sdb --dns 192.0.2.53 --ntp 192.0.2.123 > user-data.yaml

The file holds no secrets (keys are made on the VM), but it does name your relay and resolvers.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import re
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile

FILES = ["satmux.py", "VERSION", "deploy/ground-relay.sh", "deploy/satmux.service", "deploy/relay-vm.sh",
         "deploy/relay-start"]
# Added when present: the Rust relay (static, x86_64). Relay VMs run it instead of satmux.py.
OPTIONAL = ["satmux-relay"]
RELEASE = "/opt/satmux-release"
NAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9-]{1,63}$")
DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9/_.:+-]+$")   # also /dev/disk/by-id/... names
KEYS_RE = re.compile(r"^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$")
RELAY_ARGS_RE = re.compile(r"^[a-z0-9 =.,/-]*$")


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def release_tarball(ref: str, relay_bin: str = "") -> tuple[bytes, str, str]:
    commit = git("rev-parse", "--verify", f"{ref}^{{commit}}").decode().strip()
    # gzip from git archive is deterministic for a given commit and git version
    tar = git("archive", "--format=tar.gz", "--prefix=satmux/", commit, *FILES)
    if relay_bin:
        tar = add_file(tar, relay_bin, "satmux/satmux-relay")
    return tar, commit, git("show", f"{commit}:VERSION").decode().strip()


def add_file(tar_gz: bytes, path: str, arcname: str) -> bytes:
    """The tarball with one more file (mode 0755, no owner or time), recompressed."""
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(tar_gz), mode="r:gz") as src, \
            tarfile.open(fileobj=out, mode="w:gz", compresslevel=9) as dst:
        for member in src.getmembers():
            dst.addfile(member, src.extractfile(member) if member.isfile() else None)
        info = dst.gettarinfo(path, arcname=arcname)
        info.mode, info.mtime, info.uid, info.gid, info.uname, info.gname = 0o755, 0, 0, 0, "", ""
        with open(path, "rb") as f:
            dst.addfile(info, f)
    return out.getvalue()


def release_from_dir(path: str, rust: bool = True) -> tuple[bytes, str, str]:
    """The same release tarball from a plain directory (the satmuxctl image carries one). With
    rust, the Rust relay goes in too when the directory has it."""
    buf = io.BytesIO()
    extra = [rel for rel in OPTIONAL if rust and os.path.exists(os.path.join(path, rel))]
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tar:
        for rel in FILES + extra:
            info = tar.gettarinfo(os.path.join(path, rel), arcname="satmux/" + rel)
            info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
            with open(os.path.join(path, rel), "rb") as f:
                tar.addfile(info, f)
    with open(os.path.join(path, "VERSION"), encoding="ascii") as f:
        version = f.read().strip()
    return buf.getvalue(), "release " + version, version


def ip_list(value: str, what: str) -> str:
    for part in filter(None, value.split(",")):
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise SystemExit(f"{what}: not an IP address or CIDR: {part}") from None
    return value


def check(args):
    if not NAME_RE.match(args.host):
        raise SystemExit(f"--host: not a host name or address: {args.host}")
    if not KEYS_RE.match(args.keys):
        raise SystemExit("--keys: comma list of device names (letters, digits, . _ -)")
    if args.state_disk and not DEVICE_RE.match(args.state_disk):
        raise SystemExit(f"--state-disk: not a device path: {args.state_disk}")
    for port in getattr(args, "redirect_port", None) or []:
        if not 0 < port < 65536 or port == 8444:
            raise SystemExit(f"--redirect-port: not a port to forward: {port}")
    if not RELAY_ARGS_RE.match(args.relay_args):
        raise SystemExit("--relay-args may hold only plain flags such as --no-v4")
    for value, what in ((args.dns, "--dns"), (args.ntp, "--ntp"), (args.ssh_from, "--ssh-from")):
        ip_list(value, what)


def render(args, tar: bytes, commit: str, version: str, bundle: str = "") -> str:
    """The cloud-init file. `bundle` (JSON from satmux.py region-bundle) makes it a cloud relay
    with that region's certificate and keyring; it is a secret, so such a file is one too."""
    check(args)
    if bundle:
        b = json.loads(bundle)
        if not all(k in b for k in ("name", "cert", "key", "keyring")):
            raise SystemExit("bundle: need name, cert, key and keyring (satmux.py region-bundle)")
    digest = hashlib.sha256(tar).hexdigest()
    cmd = ["bash", f"{RELEASE}/satmux/deploy/relay-vm.sh", "--no-print", "--src", f"{RELEASE}/satmux",
           "--host", args.host, "--public-port", str(args.public_port), "--keys", args.keys]
    for port in args.alt_port:
        cmd += ["--alt-port", str(port)]
    for flag, value in (("--state-disk", args.state_disk), ("--dns", args.dns), ("--ntp", args.ntp),
                        ("--ssh-from", args.ssh_from), ("--relay-args", args.relay_args)):
        if value:
            cmd += [flag, value]
    if bundle:
        cmd += ["--bundle", f"{RELEASE}/bundle.json"]
    for port in sorted(set(getattr(args, "redirect_port", None) or []) | ({443} if getattr(args, "redirect_443", False) else set())):
        cmd += ["--redirect-port", str(port)]
    admin_pem = getattr(args, "admin_pubkey_pem", "")
    if admin_pem:
        if "BEGIN PUBLIC KEY" not in admin_pem or "PRIVATE" in admin_pem:
            raise SystemExit("--admin-pubkey: not a PEM public key")
        cmd += ["--admin-pubkey", f"{RELEASE}/admin.pub", "--admin-from", ip_list(args.admin_from, "--admin-from")]
    run = " ".join(shlex.quote(c) for c in cmd)

    def b64_block(data: bytes) -> str:
        b64 = base64.b64encode(data).decode()
        return "\n".join("      " + b64[i:i + 76] for i in range(0, len(b64), 76))
    admin_entry = f"""  - path: {RELEASE}/admin.pub
    permissions: "0644"
    encoding: b64
    content: |
{b64_block(admin_pem.encode())}
""" if admin_pem else ""
    bundle_entry = f"""  - path: {RELEASE}/bundle.json
    permissions: "0600"
    encoding: b64
    content: |
{b64_block(bundle.encode())}
""" if bundle else ""
    return f"""#cloud-config
# satmux relay {version} ({commit}), made by scripts/relay-userdata.py.
# Boot a fresh Debian 13 genericcloud VM with this file. Upgrading = a new VM with a newer file;
# the keys stay on the state disk. Profiles are not printed: on the console, sudo /opt/satmux/show-profiles
package_update: true
package_upgrade: true
ssh_pwauth: false
write_files:
  - path: {RELEASE}/release.tar.gz
    permissions: "0600"
    encoding: b64
    content: |
{b64_block(tar)}
{bundle_entry}{admin_entry}runcmd:
  # one chained command: cloud-init carries on after a failing runcmd line, so the checksum gates here
  - >-
    cd {RELEASE}
    && echo "{digest}  release.tar.gz" | sha256sum -c --quiet
    && tar -xzf release.tar.gz
    && {run} > /root/relay-vm.log 2>&1
    || {{ echo "satmux relay-vm FAILED; last lines of /root/relay-vm.log:"; tail -n 25 /root/relay-vm.log; }};
    chmod 600 /root/relay-vm.log
"""


def build(args) -> str:
    check(args)
    if args.from_dir:
        tar, commit, version = release_from_dir(args.from_dir)
    else:
        tar, commit, version = release_tarball(args.ref, args.relay_bin)
        commit = "commit " + commit
    if args.admin_pubkey:
        if not args.admin_from:
            raise SystemExit("--admin-pubkey needs --admin-from (the network satmuxctl connects from)")
        with open(args.admin_pubkey, encoding="ascii") as f:
            args.admin_pubkey_pem = f.read()
    bundle = ""
    if args.bundle:
        with open(args.bundle, encoding="utf-8") as f:
            bundle = f.read()
    return render(args, tar, commit, version, bundle)


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--ref", help="release tag (or commit) to embed, e.g. v0.3.1")
    src.add_argument("--from-dir", help="embed the release files from this directory instead of git")
    ap.add_argument("--relay-bin", default="", help="with --ref: also embed this Rust relay binary (make rust-relay)")
    ap.add_argument("--host", required=True, help="the name devices dial")
    ap.add_argument("--public-port", type=int, default=443)
    ap.add_argument("--alt-port", type=int, action="append", default=[])
    ap.add_argument("--keys", default="phone", help="comma list of device names (one key each)")
    ap.add_argument("--state-disk", default="", help="second disk for keys: /dev/disk/by-id/... or /dev/sdb (blank disks are formatted)")
    ap.add_argument("--dns", default="", help="resolver IPs the VM may use (comma list)")
    ap.add_argument("--ntp", default="", help="time server IPs the VM may use (comma list)")
    ap.add_argument("--ssh-from", default="", help="admin addresses allowed to SSH (default: none, SSH off)")
    ap.add_argument("--relay-args", default="", help="extra satmux server flags, written --relay-args=--no-v4")
    ap.add_argument("--bundle", default="", help="cloud relay: JSON from satmux.py region-bundle (makes the file secret)")
    ap.add_argument("--redirect-port", type=int, action="append", default=[],
                    help="cloud relay: forward this TCP port to the relay on the VM (repeat: 993, 443)")
    ap.add_argument("--redirect-443", action="store_true", help="same as --redirect-port 443")
    ap.add_argument("--admin-pubkey", default="", help="satmuxctl's public key (satmuxctl admin-pubkey): keyrings come from satmuxctl")
    ap.add_argument("--admin-from", default="", help="network(s) satmuxctl pushes from, e.g. 192.0.2.0/24")
    return ap


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    out = build(args)
    sys.stdout.write(out)
    print(f"relay-userdata: {len(out.encode()) / 1024:.1f} KiB", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
