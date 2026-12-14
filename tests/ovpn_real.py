"""Runs in a throwaway container (tests/test_openvpn.py, SATMUX_OVPN_TEST=1): an OpenVPN server on
127.0.0.1 with a CA made here, then the relay's OpenVpnLink against it (satmux.py, and the Rust relay's
when SATMUX_RUST_TESTS names its test binary). Needs root, NET_ADMIN and /dev/net/tun."""
import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, "/src")
import satmux  # noqa: E402
import satmuxctl  # noqa: E402

USER, PASSWORD = "alice", 'pa ss"w0rd\\x'
work = tempfile.mkdtemp(prefix="pki-")


def sh(*cmd):
    subprocess.run(cmd, cwd=work, check=True, capture_output=True)


def read(name):
    with open(os.path.join(work, name)) as f:
        return f.read().strip()


sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key",
   "-out", "ca.crt", "-days", "2", "-subj", "/CN=Test CA")
for name, eku in (("server", "serverAuth"), ("client", "clientAuth")):
    sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{name}.key",
       "-out", f"{name}.csr", "-subj", f"/CN={name}")
    with open(os.path.join(work, f"{name}.ext"), "w") as f:
        f.write(f"extendedKeyUsage={eku}\nkeyUsage=digitalSignature,keyAgreement\n")
    sh("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
       "-out", f"{name}.crt", "-days", "2", "-extfile", f"{name}.ext")
sh("openvpn", "--genkey", "secret", "tc.key")
with open(os.path.join(work, "check.py"), "w") as f:
    f.write(f"import sys\nu, p = open(sys.argv[1]).read().split('\\n')[:2]\nsys.exit(0 if (u, p) == {(USER, PASSWORD)!r} else 1)\n")
with open(os.path.join(work, "check.sh"), "w") as f:
    f.write(f"#!/bin/sh\nexec python3 {work}/check.py \"$1\"\n")
os.chmod(os.path.join(work, "check.sh"), 0o755)

server = subprocess.Popen(
    ["openvpn", "--dev", "smxsrv", "--dev-type", "tun", "--server", "198.51.100.0", "255.255.255.0", "--topology", "subnet",
     "--proto", "udp", "--port", "11940", "--local", "127.0.0.1", "--ca", "ca.crt", "--cert", "server.crt",
     "--key", "server.key", "--dh", "none", "--tls-crypt", "tc.key", "--push", "route 203.0.113.0 255.255.255.128",
     "--push", "redirect-gateway def1", "--push", "dhcp-option DNS 198.51.100.1", "--push", "dhcp-option DOMAIN corp.example.com",
     "--script-security", "2", "--auth-user-pass-verify", f"{work}/check.sh", "via-file", "--verb", "3"],
    cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)

profile = f"""client
dev tun
proto udp
remote 127.0.0.1 11940
nobind
remote-cert-tls server
auth-user-pass
route 203.0.113.128 255.255.255.128
script-security 2
up /bin/false
<ca>
{read("ca.crt")}
</ca>
<cert>
{read("client.crt")}
</cert>
<key>
{read("client.key")}
</key>
<tls-crypt>
{read("tc.key")}
</tls-crypt>
"""
conf = satmuxctl.parse_ovpn(profile)
assert conf["removed"] == ["script-security", "up"], conf["removed"]
entry = {"id": "real", "label": "Real", "type": "openvpn", "devices": ["phone"], "interface": conf["interface"],
         "peer": conf["peer"], "openvpn": {"config": conf["openvpn"]["config"], "username": USER, "password": PASSWORD}}
main_before = subprocess.run(["ip", "-4", "route", "show", "table", "main"], capture_output=True, text=True).stdout
main_before = "\n".join(line for line in main_before.splitlines() if "smxsrv" not in line)


def files_holding(secret: str) -> list:
    out = []
    for top in ("/tmp", "/run", "/var", "/root", "/etc"):
        for root, _, files in os.walk(top):
            for name in files:
                path = os.path.join(root, name)
                try:
                    with open(path, "rb") as f:
                        if secret.encode() in f.read(1 << 20):
                            out.append(path)
                except OSError:
                    continue
    return [p for p in out if not p.startswith(work)]


def check_python():
    v = satmux.parse_vpn(entry)
    link = satmux.OpenVpnLink(v, "smxvreal")
    link.up()
    st = {}
    for _ in range(100):
        st = link.status()
        if st.get("state") == "up" and st.get("ready"):
            break
        time.sleep(0.2)
    assert st.get("state") == "up", (st, list(link.tail)[-10:])
    assert st["pushed"] == {"routes": ["203.0.113.128/25", "203.0.113.0/25", "0.0.0.0/0"], "dns": ["198.51.100.1"],
                            "domains": ["corp.example.com"]}, st["pushed"]
    addr = subprocess.run(["ip", "-4", "addr", "show", "dev", "smxvreal"], capture_output=True, text=True).stdout
    assert "inet 198.51.100." in addr, addr
    main = subprocess.run(["ip", "-4", "route", "show", "table", "main"], capture_output=True, text=True).stdout
    main = "\n".join(line for line in main.splitlines() if "smxsrv" not in line and "smxvreal" not in line)
    assert main == main_before, f"routes were added:\n{main}"
    assert not files_holding(PASSWORD), files_holding(PASSWORD)
    assert not files_holding(read("client.key").splitlines()[1])
    time.sleep(5.5)
    assert link.status()["tx"] > 0
    link.down()
    assert not os.path.exists("/sys/class/net/smxvreal"), "the interface goes with the process"
    bad = satmux.OpenVpnLink(satmux.parse_vpn(dict(entry, openvpn=dict(entry["openvpn"], password="wrong"))), "smxvbad")
    bad.up()
    for _ in range(100):
        if bad.status()["state"] == "error":
            break
        time.sleep(0.2)
    assert bad.status() == {"state": "error", "error": "Username or password not accepted."}, bad.status()
    bad.down()
    print("python: ok")


check_python()
rust = os.environ.get("SATMUX_RUST_TESTS")
if rust:
    path = os.path.join(work, "client.ovpn")   # a test file in the container, for the Rust test to read
    with open(path, "w") as f:
        f.write(entry["openvpn"]["config"])
    env = dict(os.environ, SATMUX_OVPN_TEST="1", SATMUX_OVPN_CONFIG=path, SATMUX_OVPN_USER=USER,
               SATMUX_OVPN_PASSWORD=PASSWORD)
    r = subprocess.run([rust, "--exact", "vpn::tests::real_openvpn", "--nocapture", "--test-threads", "1"], env=env,
                       capture_output=True, text=True, timeout=120)
    print(r.stdout[-3000:], r.stderr[-3000:])
    assert r.returncode == 0 and "1 passed" in r.stdout, "the Rust test failed"
    assert not files_holding(PASSWORD)
    print("rust: ok")
server.terminate()
