"""scripts/relay-userdata.py: the cloud-init file for a relay VM rebuild."""

import base64
import hashlib
import io
import os
import re
import subprocess
import sys
import tarfile

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "relay-userdata.py")


def run(*args):
    return subprocess.run([sys.executable, SCRIPT, "--ref", "HEAD", *args], cwd=ROOT,
                          capture_output=True, text=True)


def test_embeds_the_release_and_gates_on_its_checksum():
    r = run("--host", "relay.example.com", "--alt-port", "8444", "--keys", "phone,laptop",
            "--state-disk", "/dev/sdb", "--dns", "192.0.2.53", "--relay-args=--no-v4")
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("#cloud-config\n")
    doc = yaml.safe_load(r.stdout)
    assert doc["ssh_pwauth"] is False
    (f,) = doc["write_files"]
    tar = base64.b64decode(f["content"])
    names = tarfile.open(fileobj=io.BytesIO(tar)).getnames()
    for want in ("satmux/satmux.py", "satmux/VERSION", "satmux/deploy/relay-vm.sh",
                 "satmux/deploy/ground-relay.sh", "satmux/deploy/satmux.service"):
        assert want in names
    (cmd,) = doc["runcmd"]
    digest = re.search(r'echo "([0-9a-f]{64})  release.tar.gz" \| sha256sum -c', cmd).group(1)
    assert digest == hashlib.sha256(tar).hexdigest()
    # every step is chained behind the checksum
    assert re.search(r"sha256sum -c --quiet && tar -xzf release.tar.gz && bash ", cmd)
    for part in ("--no-print", "--host relay.example.com", "--public-port 443", "--alt-port 8444",
                 "--keys phone,laptop", "--state-disk /dev/sdb", "--dns 192.0.2.53", "--relay-args --no-v4"):
        assert part in cmd
    assert len(r.stdout) < 128 * 1024


def test_same_ref_same_file():
    a = run("--host", "relay.example.com").stdout
    assert a == run("--host", "relay.example.com").stdout


@pytest.mark.parametrize("args", [
    ["--host", "relay.example.com; rm -rf /"],
    ["--host", "relay.example.com", "--keys", "phone;reboot"],
    ["--host", "relay.example.com", "--state-disk", "/dev/sdb && reboot"],
    ["--host", "relay.example.com", "--dns", "not-an-ip"],
    ["--host", "relay.example.com", "--relay-args", "--x $(reboot)"],
])
def test_refuses_unsafe_values(args):
    r = run(*args)
    assert r.returncode != 0 and not r.stdout


def test_redirect_ports_reach_relay_vm_and_its_firewall(tmp_path):
    cmd = yaml.safe_load(run("--host", "relay.example.com", "--redirect-port", "993", "--redirect-443").stdout)["runcmd"][0]
    assert "--redirect-port 443 --redirect-port 993" in cmd
    assert run("--host", "x", "--redirect-port", "8444").returncode != 0
    fw = subprocess.run(["bash", os.path.join(ROOT, "deploy", "relay-vm.sh"), "--host", "relay.example.com",
                         "--print-firewall", "--redirect-port", "443", "--redirect-port", "993"],
                        capture_output=True, text=True, check=True).stdout
    assert "tcp dport { 443, 993 } redirect to :8444" in fw
    plain = subprocess.run(["bash", os.path.join(ROOT, "deploy", "relay-vm.sh"), "--host", "relay.example.com",
                            "--print-firewall"], capture_output=True, text=True, check=True).stdout
    assert "prerouting" not in plain, "home relay: the router forwards, the VM redirects nothing"


def test_a_failed_first_boot_shows_its_log_on_the_console():
    cmd = yaml.safe_load(run("--host", "relay.example.com").stdout)["runcmd"][0]
    assert "> /root/relay-vm.log 2>&1 || {" in cmd and "tail -n 25 /root/relay-vm.log" in cmd
    assert cmd.rstrip().endswith("chmod 600 /root/relay-vm.log")


def test_rebuilds_keep_keys_that_only_devices_txt_still_names():
    # after satmuxctl's first push the first-boot key is in devices.txt but not in the keyring
    for script in ("deploy/relay-vm.sh", "deploy/ground-relay.sh"):
        src = open(os.path.join(ROOT, script)).read()
        assert '"$STATE/keyring.txt" "$STATE/devices.txt"' in src, script


def test_relay_bin_adds_the_rust_relay(tmp_path):
    binary = tmp_path / "satmux-relay"
    binary.write_bytes(b"\x7fELF" + os.urandom(1000))
    r = run("--host", "relay.example.com", "--keys", "phone", "--relay-bin", str(binary))
    assert r.returncode == 0, r.stderr
    (f,) = yaml.safe_load(r.stdout)["write_files"]
    tar = tarfile.open(fileobj=io.BytesIO(base64.b64decode(f["content"])))
    member = tar.getmember("satmux/satmux-relay")
    assert member.mode == 0o755 and tar.extractfile(member).read() == binary.read_bytes()
    assert "satmux/deploy/relay-start" in tar.getnames()
