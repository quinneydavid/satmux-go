#!/usr/bin/env python3
"""dist/satmux-windows-<version>.zip: satmux.exe, satmux-cli.exe, wintun.dll (checked against its
published SHA-256), the manifest that asks for administrator rights, and the licences.
Run by `make windows` after the cross-build."""
import hashlib
import os
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINTUN = "wintun-0.14.1.zip"
WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
BUILD = os.path.join(ROOT, "rust/target/x86_64-pc-windows-gnu/release")


def wintun_zip():
    cache = os.path.join(os.path.expanduser("~"), ".cache", "satmux-windows")
    os.makedirs(cache, exist_ok=True)
    path = os.path.join(cache, WINTUN)
    if not os.path.exists(path):
        with urllib.request.urlopen(f"https://www.wintun.net/builds/{WINTUN}", timeout=60) as r:
            data = r.read()
        with open(path + ".part", "wb") as f:
            f.write(data)
        os.replace(path + ".part", path)
    with open(path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    if digest != WINTUN_SHA256:
        sys.exit(f"{WINTUN}: sha256 {digest}, expected {WINTUN_SHA256}")
    return path


def main():
    version = open(os.path.join(ROOT, "VERSION")).read().strip()
    out = os.path.join(ROOT, "dist", f"satmux-windows-{version}.zip")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with zipfile.ZipFile(wintun_zip()) as wz, zipfile.ZipFile(out + ".part", "w", zipfile.ZIP_DEFLATED) as z:
        for exe in ("satmux.exe", "satmux-cli.exe"):
            z.write(os.path.join(BUILD, exe), f"Satmux/{exe}")
        z.write(os.path.join(ROOT, "windows/satmux.exe.manifest"), "Satmux/satmux.exe.manifest")
        z.write(os.path.join(ROOT, "LICENSE"), "Satmux/LICENSE.txt")
        z.write(os.path.join(ROOT, "windows/BORINGTUN-LICENSE.txt"), "Satmux/BORINGTUN-LICENSE.txt")
        z.writestr("Satmux/wintun.dll", wz.read("wintun/bin/amd64/wintun.dll"))
        z.writestr("Satmux/WINTUN-LICENSE.txt", wz.read("wintun/LICENSE.txt"))
    os.replace(out + ".part", out)
    print(out, os.path.getsize(out), "bytes")


if __name__ == "__main__":
    main()
