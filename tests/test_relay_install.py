"""deploy/relay.sh (the one-command server install) and scripts/relay-release.py (the release files)."""
import hashlib
import importlib.util
import io
import os
import shutil
import subprocess
import tarfile

import pytest

from conftest import ROOT

TEMPLATE = os.path.join(ROOT, "deploy", "relay.sh")


def load_release():
    spec = importlib.util.spec_from_file_location("relay_release", os.path.join(ROOT, "scripts", "relay-release.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


relay_release = load_release()

FAKE_GROUND_RELAY = """#!/bin/bash
here="$(cd "$(dirname "$0")" && pwd)"
{ echo "args: $*"; [ -e "$here/../satmux-relay" ] && echo "rust: yes" || echo "rust: no"; } > "$SATMUX_TEST_OUT"
"""


def fake_bundle(path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data, mode in (("satmux/deploy/ground-relay.sh", FAKE_GROUND_RELAY.encode(), 0o755),
                                 ("satmux/satmux-relay", b"\x7fELF", 0o755),
                                 ("satmux/VERSION", b"0.8.9\n", 0o644)):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
    path.write_bytes(buf.getvalue())
    return hashlib.sha256(buf.getvalue()).hexdigest()


@pytest.fixture
def env(tmp_path):
    """A release directory with a fake bundle, a Debian os-release and stand-ins for id, apt-get, systemctl."""
    rel = tmp_path / "release"
    rel.mkdir()
    sha = fake_bundle(rel / "satmux-relay-0.8.9.tar.gz")
    osr = tmp_path / "os-release"
    osr.write_text('ID=debian\nVERSION_ID="13"\n')
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    for name, body in (("id", "echo 0"), ("apt-get", "exit 0"), ("systemctl", "exit 0")):
        (fakebin / name).write_text(f"#!/bin/sh\n{body}\n")
        (fakebin / name).chmod(0o755)
    work = tmp_path / "tmp"
    work.mkdir()
    e = dict(os.environ, PATH=f"{fakebin}:{os.environ['PATH']}", SATMUX_OS_RELEASE=str(osr),
             SATMUX_RELEASE_URL=f"file://{rel}", SATMUX_TEST_OUT=str(tmp_path / "out"), TMPDIR=str(work))
    return {"env": e, "sha": sha, "tmp": tmp_path, "fakebin": fakebin, "osr": osr, "work": work}


def installer(sha):
    with open(TEMPLATE) as f:
        return relay_release.render_installer(f.read(), "0.8.9", sha, "https://github.com/example/satmux/releases/download")


def run(script, env, *args):
    """As `curl ... | sudo sh -s -- ARGS` runs it: the script on stdin."""
    return subprocess.run(["sh", "-s", "--", *args], input=script, env=env, capture_output=True, text=True, timeout=30)


ARGS = ("--pair", "K7XQ@vpn.example.com", "--relay-name", "cabin.vpn.example.com", "--admin-key", "KEY")


@pytest.mark.skipif(not shutil.which("curl"), reason="needs curl")
def test_installs_a_verified_bundle_with_the_given_arguments(env):
    r = run(installer(env["sha"]), env["env"], *ARGS)
    assert r.returncode == 0, r.stderr
    out = (env["tmp"] / "out").read_text()
    assert f"args: install {' '.join(ARGS)}\n" in out
    assert ("rust: yes" in out) == (os.uname().machine == "x86_64")
    assert os.listdir(env["work"]) == [], "the download is cleaned up"


@pytest.mark.skipif(not shutil.which("curl"), reason="needs curl")
def test_rust_relay_dropped_off_x86_64(env):
    (env["fakebin"] / "uname").write_text("#!/bin/sh\necho aarch64\n")
    (env["fakebin"] / "uname").chmod(0o755)
    r = run(installer(env["sha"]), env["env"], *ARGS)
    assert r.returncode == 0, r.stderr
    assert "rust: no" in (env["tmp"] / "out").read_text()


@pytest.mark.skipif(not shutil.which("curl"), reason="needs curl")
def test_bad_checksum_installs_nothing(env):
    r = run(installer("0" * 64), env["env"], *ARGS)
    assert r.returncode != 0
    assert "checksum mismatch for satmux-relay-0.8.9.tar.gz" in r.stderr and "nothing installed" in r.stderr
    assert not (env["tmp"] / "out").exists(), "ground-relay.sh never ran"
    assert os.listdir(env["work"]) == []


@pytest.mark.skipif(not shutil.which("curl"), reason="needs curl")
def test_missing_bundle_fails_clearly(env):
    (env["tmp"] / "release" / "satmux-relay-0.8.9.tar.gz").unlink()
    r = run(installer(env["sha"]), env["env"], *ARGS)
    assert r.returncode != 0 and "cannot download" in r.stderr
    assert not (env["tmp"] / "out").exists()


def test_refuses_other_systems_and_non_root(env):
    env["osr"].write_text("ID=fedora\nID_LIKE=\"rhel centos\"\n")
    r = run(installer(env["sha"]), env["env"], *ARGS)
    assert r.returncode != 0 and "Debian or Ubuntu needed (this is fedora rhel centos)" in r.stderr
    env["osr"].write_text("ID=ubuntu\nID_LIKE=debian\n")
    (env["fakebin"] / "id").write_text("#!/bin/sh\necho 1000\n")
    r = run(installer(env["sha"]), env["env"], *ARGS)
    assert r.returncode != 0 and "run as root" in r.stderr
    assert not (env["tmp"] / "out").exists()


def test_the_template_itself_refuses_to_run(env):
    with open(TEMPLATE) as f:
        r = run(f.read(), env["env"], *ARGS)
    assert r.returncode != 0 and "this is the template" in r.stderr


def test_render_checks_its_inputs():
    with open(TEMPLATE) as f:
        template = f.read()
    for bad in (("0.8", "a" * 64, "https://github.com/x/y/releases/download"),
                ("0.8.9", "nope", "https://github.com/x/y/releases/download"),
                ("0.8.9", "a" * 64, "http://example.com/$(reboot)")):
        with pytest.raises(ValueError):
            relay_release.render_installer(template, *bad)
    out = relay_release.render_installer(template, "0.8.9", "a" * 64, "https://github.com/x/y/releases/download")
    assert "@" not in out.split("die()")[0].split("set -eu")[1]


def test_release_files_from_this_checkout(tmp_path):
    if not os.path.isdir(os.path.join(ROOT, ".git")) and not os.path.isfile(os.path.join(ROOT, ".git")):
        pytest.skip("not a git checkout")
    out = tmp_path / "dist"
    cwd = os.getcwd()
    os.chdir(ROOT)
    try:
        sums = relay_release.build("HEAD", "quinneydavid/satmux-go", str(out))
    finally:
        os.chdir(cwd)
    with open(os.path.join(ROOT, "VERSION")) as f:
        version = f.read().strip()
    bundle = f"satmux-relay-{version}.tar.gz"
    assert sorted(os.listdir(out)) == sorted([bundle, "relay.sh", "SHA256SUMS"])
    with tarfile.open(out / bundle) as tar:
        names = tar.getnames()
    assert {"satmux/satmux.py", "satmux/VERSION", "satmux/deploy/ground-relay.sh", "satmux/deploy/relay-start",
            "satmux/deploy/satmux.service"} <= set(names)
    script = (out / "relay.sh").read_text()
    assert f'SHA256="{hashlib.sha256((out / bundle).read_bytes()).hexdigest()}"' in script
    assert f'VERSION="{version}"' in script
    assert 'RELEASES="https://github.com/quinneydavid/satmux-go/releases/download"' in script
    assert (out / "SHA256SUMS").read_text() == "".join(f"{h}  {n}\n" for n, h in sums.items())
    assert sums["relay.sh"] == hashlib.sha256(script.encode()).hexdigest()


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck not installed")
def test_shellcheck():
    scripts = [os.path.join(ROOT, "deploy", n) for n in ("relay.sh", "ground-relay.sh", "relay-start", "relay-vm.sh")]
    r = subprocess.run(["shellcheck", *scripts], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
