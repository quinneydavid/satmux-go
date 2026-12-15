#!/usr/bin/env python3
"""satmuxctl: the home-side controller for satmux relays.

It keeps DNS right: one name (e.g. relay.example.com) points at the home connection's public IPv4,
and it is moved when that address changes (dynamic DNS). It also starts and stops relays on cloud
VMs per region (``relay up nl``): a fresh VM from a plain Debian image with the release and that
region's bundle (certificate + derived keyring, from ``satmux.py region-bundle``) inside its
cloud-init, a provider firewall that lets in only the carrier ports, and the DNS name
``<region>.<base>`` while it runs. Every VM has an expiry and a reaper destroys it then; at most
SATMUX_MAX_RELAYS run at once.

Safety rules, enforced in code:
  * it only ever touches A records at the base name or below it (``*.base``); anything else in
    the zone is refused, whatever the caller asks;
  * records are DNS-only (never proxied: the Cloudflare proxy cannot carry the carrier protocol)
    with a short TTL, and carry a comment marking them as managed;
  * the API token comes from the environment and is never logged.

Standard library only. Configuration (environment):
  CF_API_TOKEN          Cloudflare token: Zone.DNS edit on the one zone (required)
  SATMUX_DNS_ZONE       the zone, e.g. example.com (required)
  SATMUX_DNS_NAME       the home relay's name, e.g. relay.example.com (required)
  SATMUX_DNS_TTL        record TTL in seconds (default 60)
  SATMUX_DNS_INTERVAL   seconds between checks (default 300)
  SATMUX_IP_URLS        comma list of URLs answering the caller's IPv4 (default: Cloudflare's trace
                        on 1.1.1.1 and 1.0.0.1; both must agree)
  SATMUX_HEALTH_PORT    port for /healthz and /status (default 8080; 0 = off)
Cloud relays (optional):
  VULTR_API_KEY         Vultr API key (enables cloud relays and the reaper)
  SATMUX_BUNDLE_<REGION>  region bundle JSON (satmux.py region-bundle), e.g. SATMUX_BUNDLE_NL
  SATMUX_RELEASE_DIR    the relay release files to embed (default: /app/release)
  SATMUX_MAX_RELAYS     cloud relays allowed at once (default 2)
  SATMUX_MAX_HOURS      longest lifetime a relay may be given (default 48)
  SATMUX_VULTR_PLAN     instance plan (default vc2-1c-1gb)
Automation (optional):
  SATMUX_AUTOMATION_TOKEN  bearer token for /api/automation/ (pair, approve, check and remove servers
                        without the login proxy); unset = off. At least 32 characters; never logged.
  SATMUX_TRUSTED_PROXIES  comma list of proxy networks (CIDR) whose X-Forwarded-For names the caller,
                        e.g. the ingress pod network; unset = the TCP peer is the caller
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import starlink

VERSION = (Path(__file__).with_name("VERSION").read_text().strip()
           if Path(__file__).with_name("VERSION").exists() else "dev")
CF_API = "https://api.cloudflare.com/client/v4"
DEFAULT_IP_URLS = ("https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace")
MANAGED_COMMENT = "managed by satmuxctl"
USER_AGENT = f"satmuxctl/{VERSION}"
NAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

log = logging.getLogger("satmuxctl")


class DNSError(Exception):
    pass


def normalise(name: str) -> str:
    name = name.strip().lower().rstrip(".")
    if not NAME_RE.match(name):
        raise DNSError(f"not a DNS name: {name!r}")
    return name


def under(name: str, base: str) -> bool:
    return name == base or name.endswith("." + base)


def public_ipv4(text: str) -> str:
    """The address in an IP-echo answer (plain text or Cloudflare trace's ``ip=...`` line)."""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("ip="):
            line = line[3:]
        try:
            ip = ipaddress.ip_address(line)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_global:
            return str(ip)
    raise DNSError("no public IPv4 address in the answer")


def http(method: str, url: str, token: str | None = None, body: dict | None = None,
         timeout: float = 15.0) -> tuple[int, bytes]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError) as e:
        raise DNSError(f"{method} {urllib.parse.urlsplit(url).netloc}: {e}") from None


def detect_ip(urls) -> str:
    """Ask every URL; they must agree (one lying or broken source cannot move the record)."""
    seen = set()
    for url in urls:
        status, body = http("GET", url, timeout=10)
        if status != 200:
            raise DNSError(f"{urllib.parse.urlsplit(url).netloc} answered {status}")
        seen.add(public_ipv4(body.decode(errors="replace")))
    if len(seen) != 1:
        raise DNSError(f"IP sources disagree: {sorted(seen)}")
    return seen.pop()


class Cloudflare:
    """The few DNS calls satmuxctl needs, fenced to A records at or under ``base``."""

    def __init__(self, token: str, zone: str, base: str, ttl: int = 60, api: str = CF_API):
        if not token:
            raise DNSError("CF_API_TOKEN is empty")
        self.token, self.api, self.ttl = token, api.rstrip("/"), ttl
        self.zone, self.base = normalise(zone), normalise(base)
        if not under(self.base, self.zone) or self.base == self.zone:
            raise DNSError(f"{self.base} is not a name inside the zone {self.zone}")
        self._zone_id: str | None = None

    def _call(self, method: str, path: str, body: dict | None = None):
        status, raw = http(method, self.api + path, self.token, body)
        try:
            doc = json.loads(raw or b"{}")
        except ValueError:
            doc = {}
        if status >= 300 or not doc.get("success", False):
            errors = "; ".join(f"{e.get('code')} {e.get('message')}" for e in doc.get("errors", []) or [])
            raise DNSError(f"Cloudflare {method} {path.split('?')[0]}: HTTP {status} {errors}".strip())
        return doc.get("result")

    def zone_id(self) -> str:
        if self._zone_id is None:
            zones = self._call("GET", "/zones?" + urllib.parse.urlencode({"name": self.zone}))
            if not zones:
                raise DNSError(f"zone {self.zone} not found (or the token cannot see it)")
            self._zone_id = zones[0]["id"]
        return self._zone_id

    def _check(self, name: str) -> str:
        name = normalise(name)
        if not under(name, self.base):
            raise DNSError(f"refusing to touch {name}: only {self.base} and names under it are managed")
        return name

    def records(self, name: str) -> list[dict]:
        name = self._check(name)
        q = urllib.parse.urlencode({"type": "A", "name": name})
        return self._call("GET", f"/zones/{self.zone_id()}/dns_records?{q}") or []

    def ensure(self, name: str, ip: str) -> str:
        """Make ``name`` a single DNS-only A record for ``ip``. Returns created/updated/unchanged."""
        name = self._check(name)
        if ipaddress.ip_address(ip).version != 4:
            raise DNSError(f"not an IPv4 address: {ip}")
        want = {"type": "A", "name": name, "content": ip, "ttl": self.ttl, "proxied": False,
                "comment": MANAGED_COMMENT}
        found = self.records(name)
        zid = self.zone_id()
        if not found:
            self._call("POST", f"/zones/{zid}/dns_records", want)
            return "created"
        first, extra = found[0], found[1:]
        for rec in extra:   # round-robin leftovers would send some clients elsewhere
            self._call("DELETE", f"/zones/{zid}/dns_records/{rec['id']}")
        same = (first.get("content") == ip and not first.get("proxied")
                and first.get("ttl") == self.ttl)
        if same and not extra:
            return "unchanged"
        if not same:
            self._call("PATCH", f"/zones/{zid}/dns_records/{first['id']}", want)
        return "updated"

    def remove(self, name: str) -> int:
        """Delete the A records at ``name`` (a stopped cloud relay). Returns how many."""
        zid = self.zone_id()
        found = self.records(name)
        for rec in found:
            self._call("DELETE", f"/zones/{zid}/dns_records/{rec['id']}")
        return len(found)


# ======================== cloud relays (Vultr) ========================

VULTR_API = "https://api.vultr.com/v2"
TAG = "satmux"
# Regions come from Vultr's own list (refreshed daily, see RegionCatalog), so a location Vultr adds
# shows up without a code change. A region's key is its DNS label (<key>.<base>): the Vultr id, except
# for the first regions, which keep the short names their certificates and DNS records already use.
LEGACY_KEYS = {"ams": "nl", "fra": "de", "lhr": "gb", "cdg": "fr", "ewr": "us", "lax": "usw", "sgp": "sg",
               "nrt": "jp", "syd": "au", "bom": "in"}
# Vultr's list has no coordinates; these are for distance estimates and automatic regions. A new
# location without an entry here can still be chosen, it just gets no estimate.
VULTR_LOC = {"ams": (52.37, 4.90), "atl": (33.75, -84.39), "blr": (12.97, 77.59), "bom": (19.08, 72.88),
             "cdg": (48.86, 2.35), "del": (28.61, 77.21), "dfw": (32.78, -96.80), "ewr": (40.74, -74.17),
             "fra": (50.11, 8.68), "hnl": (21.31, -157.86), "icn": (37.57, 126.98), "itm": (34.69, 135.50),
             "jnb": (-26.20, 28.05), "lax": (34.05, -118.24), "lhr": (51.51, -0.13), "mad": (40.42, -3.70),
             "man": (53.48, -2.24), "mel": (-37.81, 144.96), "mex": (19.43, -99.13), "mia": (25.76, -80.19),
             "mxp": (45.46, 9.19), "nrt": (35.68, 139.69), "ord": (41.88, -87.63), "sao": (-23.55, -46.63),
             "scl": (-33.45, -70.67), "sea": (47.61, -122.33), "sgp": (1.35, 103.82), "sjc": (37.34, -121.89),
             "sto": (59.33, 18.07), "syd": (-33.87, 151.21), "tlv": (32.09, 34.78), "waw": (52.23, 21.01),
             "yto": (43.65, -79.38)}
# Vultr's names, where people know the place by another one.
CITY_NAMES = {"ewr": "New York", "del": "Delhi", "yto": "Toronto"}
# Built in, used until Vultr's list has been fetched once (and if it never can be).
BUILTIN_REGIONS = [
    ("ams", "Amsterdam", "NL", "Europe"), ("atl", "Atlanta", "US", "North America"), ("blr", "Bangalore", "IN", "Asia"),
    ("bom", "Mumbai", "IN", "Asia"), ("cdg", "Paris", "FR", "Europe"), ("del", "Delhi NCR", "IN", "Asia"),
    ("dfw", "Dallas", "US", "North America"), ("ewr", "New Jersey", "US", "North America"),
    ("fra", "Frankfurt", "DE", "Europe"), ("hnl", "Honolulu", "US", "North America"), ("icn", "Seoul", "KR", "Asia"),
    ("itm", "Osaka", "JP", "Asia"), ("jnb", "Johannesburg", "ZA", "Africa"), ("lax", "Los Angeles", "US", "North America"),
    ("lhr", "London", "GB", "Europe"), ("mad", "Madrid", "ES", "Europe"), ("man", "Manchester", "GB", "Europe"),
    ("mel", "Melbourne", "AU", "Australia"), ("mex", "Mexico City", "MX", "North America"),
    ("mia", "Miami", "US", "North America"), ("mxp", "Milan", "IT", "Europe"), ("nrt", "Tokyo", "JP", "Asia"),
    ("ord", "Chicago", "US", "North America"), ("sao", "São Paulo", "BR", "South America"),
    ("scl", "Santiago", "CL", "South America"), ("sea", "Seattle", "US", "North America"),
    ("sgp", "Singapore", "SG", "Asia"), ("sjc", "Silicon Valley", "US", "North America"),
    ("sto", "Stockholm", "SE", "Europe"), ("syd", "Sydney", "AU", "Australia"), ("tlv", "Tel Aviv", "IL", "Asia"),
    ("waw", "Warsaw", "PL", "Europe"), ("yto", "Toronto", "CA", "North America")]
# The regions offered when nothing has been chosen yet, where most in-flight Wi-Fi reaches the
# internet: New Jersey, Frankfurt, Los Angeles, Singapore, Tokyo, Sydney, Dallas, London.
# None in India (VPN providers there must keep user logs); none in the Middle East for now.
DEFAULT_REGIONS = ["us", "de", "usw", "sg", "jp", "au", "dfw", "gb"]
# key -> Vultr id, key -> (lat, lon), key -> description. Filled from the catalogue (built in first).
REGIONS: dict = {}
REGION_LOC: dict = {}
REGION_INFO: dict = {}


def region_key(vultr_id: str) -> str:
    return LEGACY_KEYS.get(vultr_id, vultr_id)


def apply_catalog(rows) -> None:
    """Replaces the region tables in place with `rows` ((vultr id, city, country, continent), ...)."""
    regions, locs, info = {}, {}, {}
    for vid, city, country, continent in rows:
        if not re.fullmatch(r"[a-z]{3}", vid or ""):
            continue
        key = region_key(vid)
        regions[key] = vid
        if vid in VULTR_LOC:
            locs[key] = VULTR_LOC[vid]
        info[key] = {"key": key, "vultr": vid, "city": CITY_NAMES.get(vid, city), "country": country,
                     "continent": continent, "loc": list(VULTR_LOC[vid]) if vid in VULTR_LOC else None}
    if regions:
        for table, new in ((REGIONS, regions), (REGION_LOC, locs), (REGION_INFO, info)):
            table.clear()
            table.update(new)


apply_catalog(BUILTIN_REGIONS)


class RegionCatalog:
    """Vultr's list of locations (public API, no key), fetched at start and then daily, cached in
    the data directory so a restart without internet still knows the last list."""

    def __init__(self, api: str = "https://api.vultr.com/v2", cache: str = "", every: float = 86400,
                 fetch=None, clock=time.time):
        self.api, self.cache, self.every, self.clock = api.rstrip("/"), cache, every, clock
        self.fetch = fetch or self._get
        self.fetched: float | None = None
        if cache and os.path.exists(cache):
            try:
                with open(cache, encoding="utf-8") as f:
                    apply_catalog([tuple(r) for r in json.load(f)])
            except (OSError, ValueError, TypeError):
                pass

    @staticmethod
    def _get(url: str) -> dict:
        status, body = http("GET", url)
        if status != 200:
            raise CloudError(f"vultr answered {status}")
        return json.loads(body)

    def refresh(self) -> bool:
        if self.fetched is not None and self.clock() - self.fetched < self.every:
            return False
        try:
            doc = self.fetch(f"{self.api}/regions?per_page=500")
            rows = [(r.get("id"), r.get("city"), r.get("country"), r.get("continent"))
                    for r in (doc or {}).get("regions", [])]
        except Exception as e:   # network, JSON: keep what we have
            log.warning("vultr region list not refreshed: %s", e)
            return False
        rows = [r for r in rows if r[0]]
        if not rows:
            return False
        before = set(REGIONS)
        apply_catalog(rows)
        self.fetched = self.clock()
        if self.cache:
            try:
                fd = os.open(self.cache + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump(rows, f)
                os.replace(self.cache + ".new", self.cache)
            except OSError:
                pass
        added = sorted(set(REGIONS) - before)
        if added:
            log.info("vultr regions: %d, new: %s", len(REGIONS), ", ".join(added))
        return True


REGION_RE = re.compile(r"^[a-z]{2,4}$")
# Ports devices dial, in order. 8444 first: GEO cabins run a split-TCP proxy on 443 that accepts
# connections and drops them later under load, so a working 443 is no sign of a good one. 993 (mail
# over TLS) next: business tiers keep it open, it is TLS from the first byte like a carrier, and cabin
# web proxies leave it alone. 443 last, for networks that allow nothing else (hotels, offices).
# The relay listens on 8444; the others are forwarded to it (router at home, nftables on cloud VMs).
CARRIER_PORTS = (8444, 993, 443)


class CloudError(Exception):
    pass


class Vultr:
    def __init__(self, token: str, api: str = VULTR_API):
        if not token:
            raise CloudError("VULTR_API_KEY is empty")
        self.token, self.api = token, api.rstrip("/")

    def _call(self, method: str, path: str, body: dict | None = None):
        try:
            status, raw = http(method, self.api + path, self.token, body, timeout=30)
        except DNSError as e:
            raise CloudError(str(e)) from None
        if status >= 300:
            try:
                why = json.loads(raw).get("error", "")
            except ValueError:
                why = ""
            raise CloudError(f"Vultr {method} {path.split('?')[0]}: HTTP {status} {why}".strip())
        return json.loads(raw) if raw else {}

    def instances(self) -> list[dict]:
        return self._call("GET", f"/instances?tag={TAG}&per_page=100").get("instances", [])

    def instance(self, iid: str) -> dict:
        return self._call("GET", f"/instances/{iid}")["instance"]

    def create(self, **body) -> dict:
        return self._call("POST", "/instances", body)["instance"]

    def set_tags(self, iid: str, tags: list[str]):
        self._call("PATCH", f"/instances/{iid}", {"tags": tags})

    def delete(self, iid: str):
        self._call("DELETE", f"/instances/{iid}")

    def os_id(self, prefix: str = "Debian 13 x64") -> int:
        for item in self._call("GET", "/os?per_page=500").get("os", []):
            if item.get("name", "").startswith(prefix):
                return item["id"]
        raise CloudError(f"no Vultr image named {prefix!r}")

    def firewall_group(self) -> str:
        """The satmux firewall group: inbound TCP on the carrier ports only (CARRIER_PORTS). Made once;
        a port added in a later release is added to the existing group."""
        gid = next((g["id"] for g in self._call("GET", "/firewalls?per_page=100").get("firewall_groups", [])
                    if g.get("description") == TAG), None)
        if gid is None:
            gid = self._call("POST", "/firewalls", {"description": TAG})["firewall_group"]["id"]
            have = set()
        else:
            have = {str(r.get("port")) for r in self._call("GET", f"/firewalls/{gid}/rules?per_page=100")
                    .get("firewall_rules", []) if r.get("protocol") == "tcp"}
        for port in CARRIER_PORTS:
            if str(port) not in have:
                self._call("POST", f"/firewalls/{gid}/rules", {"ip_type": "v4", "protocol": "tcp", "port": str(port),
                                                              "subnet": "0.0.0.0", "subnet_size": 0, "notes": "satmux carrier"})
        return gid


def tag_value(tags, prefix: str) -> str | None:
    for t in tags or []:
        if t.startswith(prefix):
            return t[len(prefix):]
    return None


def load_userdata_module():
    """scripts/relay-userdata.py (in the image: relay_userdata.py next to this file)."""
    import importlib.util
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "relay_userdata.py"), os.path.join(here, "scripts", "relay-userdata.py")):
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location("relay_userdata", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise CloudError("relay_userdata.py not found next to satmuxctl.py")


class CloudRelays:
    """Region relays on Vultr, each with a DNS name under the base, an expiry and a reaper."""

    def __init__(self, vultr: Vultr, dns: "Cloudflare", bundles: dict, release_dir: str, max_relays: int = 2,
                 max_hours: float = 48, plan: str = "vc2-1c-1gb", userdata=None, clock=time.time, sleep=time.sleep,
                 authority: "Authority | None" = None, admin_from=None):
        self.vultr, self.dns, self.bundles, self.authority = vultr, dns, dict(bundles), authority
        # () -> "a.b.c.d/32": where satmuxctl's pushes come from, so region relays accept them
        self.admin_from = admin_from
        self.release_dir, self.max_relays, self.max_hours, self.plan = release_dir, max_relays, max_hours, plan
        self.userdata = userdata or self._userdata
        self.clock, self.sleep = clock, sleep

    def name(self, region: str) -> str:
        return f"{region}.{self.dns.base}"

    def running(self) -> dict:
        """region -> instance, for satmux instances only."""
        out = {}
        for inst in self.vultr.instances():
            region = tag_value(inst.get("tags"), "satmux-region-")
            if region:
                out[region] = inst
        return out

    def _userdata(self, region: str, rust: bool = True) -> str:
        relay_userdata = load_userdata_module()
        if region not in self.bundles and self.authority is not None:
            self.bundles[region] = self.authority.region_bundle(region)
        bundle = self.bundles[region]
        keys = ",".join(line.split()[0] for line in json.loads(bundle)["keyring"].splitlines() if line.strip())
        args = relay_userdata.parser().parse_args(
            ["--from-dir", self.release_dir, "--host", self.name(region), "--public-port", "8444",
             "--alt-port", "993", "--alt-port", "443", "--keys", keys, "--redirect-port", "993", "--redirect-port", "443"])
        if self.authority is not None and self.admin_from is not None:
            try:
                args.admin_pubkey_pem, args.admin_from = self.authority.public_key_pem(), self.admin_from()
            except Exception as e:   # no address known: the region still works, it just is not watched
                log.warning("cloud relay %s: keyring pushes off (%s)", region, e)
        tar, commit, version = relay_userdata.release_from_dir(self.release_dir, rust=rust)
        return relay_userdata.render(args, tar, commit, version, bundle)

    def up(self, region: str, hours: float = 12) -> dict:
        if not REGION_RE.match(region) or region not in REGIONS:
            raise CloudError(f"unknown region {region!r} (have: {', '.join(sorted(REGIONS))})")
        if region not in self.bundles and self.authority is not None:
            self.bundles[region] = self.authority.region_bundle(region)   # made here, no copying
        if region not in self.bundles:
            raise CloudError(f"no bundle for {region}: set SATMUX_BUNDLE_{region.upper()} (satmux.py region-bundle)")
        if not 0 < hours <= self.max_hours:
            raise CloudError(f"hours must be between 0 and {self.max_hours:g}")
        expires = int(self.clock() + hours * 3600)
        tags = [TAG, f"satmux-region-{region}", f"satmux-expires-{expires}"]
        running = self.running()
        if region in running:   # already up: give it the new expiry
            inst = running[region]
            self.vultr.set_tags(inst["id"], tags)
        else:
            if len(running) >= self.max_relays:
                raise CloudError(f"{len(running)} cloud relays already run (limit {self.max_relays}): "
                                 f"stop one first ({', '.join(sorted(running))})")
            def create(user_data: str) -> dict:
                return self.vultr.create(region=REGIONS[region], plan=self.plan, os_id=self.vultr.os_id(),
                                         label=f"satmux-{region}", hostname=f"satmux-{region}", tags=tags,
                                         user_data=base64.b64encode(user_data.encode()).decode(),
                                         backups="disabled", enable_ipv6=False,
                                         firewall_group_id=self.vultr.firewall_group())
            try:
                inst = create(self.userdata(region))
            except CloudError as e:
                # The Rust relay makes the startup file about 2 MB: if Vultr refuses that, the region
                # starts with satmux.py instead
                if self.userdata != self._userdata or "HTTP 4" not in str(e):
                    raise
                log.warning("cloud relay %s: Vultr refused the release with the Rust relay (%s); using satmux.py",
                            region, e)
                inst = create(self._userdata(region, rust=False))
            log.info("cloud relay %s: instance %s created in %s, expires %s", region, inst["id"], REGIONS[region],
                     time.strftime("%Y-%m-%d %H:%M", time.gmtime(expires)))
        ip = inst.get("main_ip", "0.0.0.0")
        deadline = self.clock() + 300
        while ip in ("", "0.0.0.0") and self.clock() < deadline:
            self.sleep(5)
            inst = self.vultr.instance(inst["id"])
            ip = inst.get("main_ip", "0.0.0.0")
        if ip in ("", "0.0.0.0"):
            raise CloudError(f"instance {inst['id']} got no address in 5 minutes (the reaper removes it at expiry)")
        self.dns.ensure(self.name(region), ip)
        return {"region": region, "name": self.name(region), "ip": ip, "id": inst["id"], "expires": expires}

    def down(self, region: str) -> bool:
        inst = self.running().get(region)
        if inst:
            self.vultr.delete(inst["id"])
            log.info("cloud relay %s: instance %s destroyed", region, inst["id"])
        if REGION_RE.match(region):
            self.dns.remove(self.name(region))
        return inst is not None

    def status(self) -> list[dict]:
        out = []
        for region, inst in sorted(self.running().items()):
            out.append({"region": region, "name": self.name(region), "ip": inst.get("main_ip"),
                        "id": inst["id"], "expires": int(tag_value(inst.get("tags"), "satmux-expires-") or 0),
                        "status": inst.get("status")})
        return out

    def reap(self) -> list[str]:
        """Destroy relays past their expiry (or with none), and drop their DNS names."""
        gone = []
        now = self.clock()
        for region, inst in self.running().items():
            expires = tag_value(inst.get("tags"), "satmux-expires-")
            if not (expires and expires.isdigit()) or int(expires) <= now:
                self.down(region)
                gone.append(region)
        return gone


def great_circle_km(a, b) -> float:
    import math
    (la1, lo1), (la2, lo2) = [(math.radians(x), math.radians(y)) for x, y in (a, b)]
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(h)))


class AutoRegions:
    """Starts a cloud relay on the fly when a device's traffic reaches the internet far from home.

    On a flight the plane's traffic enters the internet at the satellite operator's ground station,
    which can be a continent away from the home relay. The home relay reports those exit points (city
    level) on every keyring push; when one was active in the last `active_s` seconds and a configured
    region is at least `saving_km` closer to it than home, that region is started for `hours` (and
    extended while the exit stays active). The app already moves to the faster relay by itself; the
    region ends `hours` after the exit was last seen, through the usual expiry and reaper. The limits of
    CloudRelays (relays at once, hours each) apply to these starts too.

    With Starlink's geofeed (`starlink`), an exit in Starlink's ranges is placed at its point of
    presence (the city the feed names, at that city's coordinates) instead of the IP-location guess.
    The PoP changes a few times per flight; the newest one comes first, so its region starts as soon
    as the relay reports it, and the region of the PoP left behind ends by itself."""

    def __init__(self, cloud: "CloudRelays", regions, hours: float = 3, saving_km: float = 2000,
                 active_s: int = 900, home_loc=None, clock=time.time, starlink: "starlink.StarlinkFeed | None" = None):
        self.cloud, self.regions = cloud, [r for r in regions if r in REGION_LOC]
        self.hours, self.saving_km, self.active_s, self.home_loc, self.clock = hours, saving_km, active_s, home_loc, clock
        self.starlink = starlink
        self.pop: str | None = None   # the Starlink PoP of the newest exit, "City, CC"
        self.events: list[dict] = []   # newest last, for the page
        self._said: dict = {}
        self.suppress: dict = {}   # region -> until: stopped for being unused, do not start it again yet

    def place(self, ex: dict) -> tuple:
        """(loc, "City, CC", on Starlink) for an exit: Starlink's PoP when the feed knows its network."""
        hit = self.starlink.lookup(ex["net"]) if self.starlink is not None and ex.get("net") else None
        src = hit or ex
        where = ", ".join(x for x in (src.get("city"), src.get("country")) if x) or "unknown place"
        loc = (hit or {}).get("loc") or ex.get("loc")
        return (loc if isinstance(loc, list) and len(loc) == 2 else None), where, hit is not None

    def active(self, report: dict) -> list:
        """Exits seen in the last `active_s`, newest first, as (exit, loc, where, on Starlink)."""
        now = self.clock()
        exits = sorted(report.get("exits") or [], key=lambda e: e.get("last_seen") or 0, reverse=True)
        return [(ex, *self.place(ex)) for ex in exits if now - (ex.get("last_seen") or 0) <= self.active_s]

    def wanted(self, report: dict) -> list[dict]:
        """Regions to run for this report, most recently active exit first."""
        home = (report.get("relay") or {}).get("loc") or self.home_loc
        if not home or not self.regions:
            return []
        out, seen = [], set()
        for ex, loc, where, on_starlink in self.active(report):
            if loc is None:
                continue
            region = min(self.regions, key=lambda r: great_circle_km(REGION_LOC[r], loc))
            saving = great_circle_km(home, loc) - great_circle_km(REGION_LOC[region], loc)
            if saving >= self.saving_km and region not in seen:
                seen.add(region)
                out.append({"region": region, "exit": where + (" (Starlink)" if on_starlink else ""),
                            "org": ex.get("org"), "saving_km": round(saving)})
        return out

    def pop_moved(self, report: dict) -> str | None:
        """'Starlink moved from A to B' when the newest exit is at another Starlink PoP than before."""
        newest = self.active(report)[:1]
        if not newest or not newest[0][3]:
            return None
        pop, before = newest[0][2], self.pop
        self.pop = pop
        return f"Starlink moved from {before} to {pop}" if before and before != pop else None

    def consider(self, report: dict | None) -> list[str]:
        """Starts or extends what the report calls for; returns what it did, for the log."""
        if not report:
            return []
        done = []
        moved = self.pop_moved(report)
        if moved:
            self.events = (self.events + [{"t": int(self.clock()), "region": None, "what": "moved", "exit": self.pop,
                                           "org": None, "msg": moved}])[-20:]
            done.append(moved)
        wanted = self.wanted(report)
        if not wanted:
            return done
        running = {r["region"]: r for r in self.cloud.status()}
        for w in wanted:
            region, now = w["region"], self.clock()
            if self.suppress.get(region, 0) > now and region not in running:
                continue   # nobody used it last time (the app stays on another relay)
            if region in running and running[region]["expires"] - now > self.hours * 3600 / 2:
                continue   # runs long enough already (also one started by hand for longer)
            what = "extended" if region in running else "started"
            try:
                self.cloud.up(region, self.hours)
            except (CloudError, DNSError) as e:
                what = f"not started ({e})"
            msg = f"{region} {what}: traffic exits in {w['exit']}, {w['saving_km']} km closer than home"
            if what.startswith("not started") and self._said.get(region, ("", 0))[0] == msg \
                    and now - self._said[region][1] < 1800:
                continue   # the same refusal (a limit, say) at most every 30 minutes
            self._said[region] = (msg, now)
            self.events = (self.events + [{"t": int(now), "region": region, "what": what.split(" (")[0],
                                           "exit": w["exit"], "org": w["org"], "msg": msg}])[-20:]
            done.append(msg)
        return done


class RegionControl:
    """Regions start automatically (AutoRegions) or from the page; devices never pick one (the exit is
    Automatic or Home). Wishes devices send through the home relay are ignored, except turning a region
    off. Running regions get keyring pushes too:
    their answer says whether anyone is connected, and a region nobody used for `idle_s` is stopped,
    whoever started it, so an unused region costs nothing."""

    def __init__(self, auth: "Authority", cloud: "CloudRelays", idle_s: float = 900, clock=time.time,
                 runner=None, auto: "AutoRegions | None" = None):
        self.auth, self.cloud, self.idle_s, self.clock, self.auto = auth, cloud, idle_s, clock, auto
        self.runner = runner or (lambda fn: threading.Thread(target=fn, daemon=True).start())
        self.starting: dict = {}    # region -> when asked
        self.ready: set = set()     # regions whose relay answered a push
        self.seen: dict = {}        # region -> first seen running (by this process)
        self.last_used: dict = {}   # region -> last push answer with a device connected
        self.carriers: dict = {}    # region -> carriers at the last push
        self.events: list = []      # newest last, for the page
        self.last_ok: dict = {}     # region -> last push its relay answered (this VM)
        self.fails: dict = {}       # region -> pushes missed in a row
        self.replaced: dict = {}    # region -> times its VM was replaced (the last hour counts)
        self.replacing: set = set()
        self.failing: set = set()   # replaced too often: left alone and shown on the page
        self._pins: dict = {}
        self._running = (0.0, {})
        self.lock = threading.Lock()
        auth.regions_doc, auth.on_wants = self.doc, self.wants

    def _event(self, region: str, what: str):
        self.events = (self.events + [{"t": int(self.clock()), "region": region, "what": what}])[-20:]
        log.info("region %s: %s", region, what)

    def pin(self, region: str) -> str:
        if region not in self._pins:
            self._pins[region] = pem_pin(self.auth.region_cert(region)[0])
        return self._pins[region]

    def running(self, fresh: bool = False) -> dict:
        at, cached = self._running
        if fresh or self.clock() - at > 10:
            try:
                cached = {r["region"]: r for r in self.cloud.status()}
                self._running = (self.clock(), cached)
            except (CloudError, DNSError) as e:
                log.warning("cloud relays not listed: %s", e)
        return cached

    # A relay VM that stops answering pushes is replaced by a new one in the same region; a brake stops
    # a VM that fails over and over (a bad image, a Vultr outage) from being replaced forever.
    REPLACE_AFTER_S = 180     # missed pushes this long (and 3 in a row) after the last answer
    BOOT_LIMIT_S = 600        # a new VM that never answered by then
    REPLACE_MAX = 3           # per region per hour

    def _should_replace(self, region: str, now: float) -> bool:
        if region in self.replacing or self.fails.get(region, 0) < 3:
            return False
        ok = self.last_ok.get(region)
        if not (ok is not None and now - ok >= self.REPLACE_AFTER_S
                or ok is None and now - self.seen.get(region, now) >= self.BOOT_LIMIT_S):
            return False
        recent = [t for t in self.replaced.get(region, []) if now - t < 3600]
        self.replaced[region] = recent
        if len(recent) >= self.REPLACE_MAX:
            if region not in self.failing:
                self.failing.add(region)
                self._event(region, f"not responding; replaced {len(recent)} times this hour, left off")
                log.error("region %s keeps failing: not replaced again until an hour after the first", region)
            return False
        return True

    def replace(self, region: str, now: float):
        """A new VM for the region: the old one is destroyed, the new one gets the same name and pin."""
        self.replacing.add(region)
        self.replaced.setdefault(region, []).append(now)
        self.starting[region] = now
        for table in (self.seen, self.last_ok, self.fails, self.carriers):
            table.pop(region, None)
        self.ready.discard(region)

        def swap():
            try:
                self.cloud.down(region)
                self._running = (0.0, {})
                self.cloud.up(region, self.cloud.max_hours)
                self._event(region, "not responding; replaced")
            except (CloudError, DNSError) as e:
                self._event(region, f"not responding; not replaced ({e})")
                self.starting.pop(region, None)
            finally:
                self.replacing.discard(region)
                self._running = (0.0, self._running[1])
        self.runner(swap)

    def state(self, region: str, running: dict) -> str:
        if region in self.failing:
            return "failing"
        if region in running:
            return "on" if region in self.ready else "starting"
        return "starting" if region in self.starting else "off"

    def doc(self) -> dict:
        """What devices see (signed, through the home relay): the offered regions with their state and
        certificate pin, and each device's default (auto or home). No catalogue and no starters: a device
        cannot choose or start a region."""
        running = self.running()
        offered = []
        for key in self.auth.regions:
            info = REGION_INFO.get(key, {})
            offered.append({"key": key, "city": info.get("city", key), "country": info.get("country"),
                            "continent": info.get("continent"), "loc": info.get("loc"),
                            "host": self.auth.region_name(key), "port": CARRIER_PORTS[0], "pin": self.pin(key),
                            "state": self.state(key, running),
                            # dialled directly by the app: a just-created DNS name can be cached as
                            # "does not exist" for a while on the device's network
                            "ip": (running.get(key) or {}).get("ip")})
        lists = {n: self.auth.device_regions(n) for n in self.auth.devices()}
        defaults = {n: self.auth.default_location(n) for n in self.auth.devices()}
        return {"regions": offered, "catalog": [], "starters": [], "idle_minutes": round(self.idle_s / 60),
                "devices": lists, "defaults": defaults, "recommended": self.auth.recommended, "max": 0}

    def wants(self, wants: list):
        """Wishes from devices, as the home relay collected them (older apps and relays). Only "stop" is
        honoured: a device may turn a region off, never start or choose one."""
        for w in wants[:20]:
            if not isinstance(w, dict):
                continue
            device, action, region = str(w.get("device", "")), w.get("action"), str(w.get("region", ""))
            if action == "stop" and device in self.auth.devices() and region in self.auth.regions:
                self.stop(region, device)
            else:
                log.info("region request from %s ignored: %s", device or "?", action)

    def start(self, region: str, by: str = "page"):
        with self.lock:
            if region not in self.auth.regions or region in self.starting or region in self.running():
                return
            self.starting[region] = self.clock()

        def up():
            try:
                self.cloud.up(region, self.cloud.max_hours)
                self._event(region, f"started by {by}")
            except (CloudError, DNSError) as e:
                self._event(region, f"not started ({e})")
                with self.lock:
                    self.starting.pop(region, None)
            self._running = (0.0, self._running[1])   # list again on the next look
        self.runner(up)

    def stop(self, region: str, by: str = "page"):
        """Turned off from an app (or the page): now, not after the idle time."""
        try:
            if self.cloud.down(region):
                self._event(region, f"turned off by {by}")
        except (CloudError, DNSError) as e:
            log.warning("region %s not stopped: %s", region, e)
            return
        self.starting.pop(region, None)
        self.ready.discard(region)
        self.failing.discard(region)
        for table in (self.seen, self.last_used, self.carriers, self.last_ok, self.fails, self._running[1]):
            table.pop(region, None)

    def tick(self):
        """Pushes keys to running regions, notes which are ready and in use, stops unused ones."""
        now, running = self.clock(), self.running(fresh=True)
        for region, inst in list(running.items()):
            self.seen.setdefault(region, now)
            ip = inst.get("ip")
            try:
                report, _ = self.auth.push_to(ip, CARRIER_PORTS[0], self.auth.region_name(region), self.pin(region))
                if region not in self.ready:
                    self._event(region, "ready")
                self.ready.add(region)
                self.last_ok[region], self.fails[region] = now, 0
                self.failing.discard(region)
                self.starting.pop(region, None)
                carriers = int(((report or {}).get("health") or {}).get("carriers") or 0)
                self.carriers[region] = carriers
                if carriers:
                    self.last_used[region] = now
            except CloudError:
                self.ready.discard(region)   # still booting, or not reachable
                self.fails[region] = self.fails.get(region, 0) + 1
                if self._should_replace(region, now):
                    self.replace(region, now)
                    continue
            since = max(self.last_used.get(region, 0), self.seen[region], self.starting.get(region, 0))
            if now - since > self.idle_s:
                try:
                    self.cloud.down(region)
                    self._event(region, "turned off, unused,")
                    if self.auto is not None:
                        self.auto.suppress[region] = now + self.auto.hours * 3600
                except (CloudError, DNSError) as e:
                    log.warning("region %s not stopped: %s", region, e)
                for table in (self.seen, self.last_used, self.carriers, self.last_ok, self.fails, self._running[1]):
                    table.pop(region, None)
                self.ready.discard(region)
                self.failing.discard(region)
        for region in list(self.ready - set(running)):
            self.ready.discard(region)
        for region, at in list(self.starting.items()):
            if region not in running and now - at > 900:   # never came up
                self.starting.pop(region, None)


# ======================== key authority ========================

RELAY_KEY_LABEL = b"satmux/relay-key|"
ADMIN_LABEL = b"satmux/keyring/1\n"
ADMIN_PATH = "/.well-known/satmux/keyring"
REGIONS_LABEL = b"satmux/regions/1\n"
DEVICE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
DEVICE_KINDS = ("iphone", "android", "mac", "windows", "router")


def relay_key(device_key: bytes, relay_name: str) -> bytes:
    """Same as satmux.py relay_key."""
    import hmac as _hmac
    name = relay_name.strip().lower().rstrip(".").encode()
    return _hmac.new(device_key, RELAY_KEY_LABEL + name, hashlib.sha256).digest()


def openssl(*args: str, data: bytes | None = None) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise CloudError(f"openssl {args[0]} failed: {r.stderr.decode(errors='replace').strip()[:200]}")
    return r.stdout


def pem_pin(cert_pem: str) -> str:
    der = openssl("x509", "-outform", "DER", data=cert_pem.encode())
    return hashlib.sha256(der).hexdigest()


def profile_uri(host: str, port: int, key_hex: str, pin_hex: str, name: str, alt_ports=(), relays=(),
                servers=(), vpns=()) -> str:
    """Same format as satmux.py make_profile_uri(..., proto=5, kd=True), plus one `srv` parameter per
    extra server you run (name:port~pin~label, the label percent-encoded) and one `vpn` parameter per
    VPN the device may use (vpn_param). Apps that do not know them ignore them."""
    h = f"[{host}]" if ":" in host else host
    q = [("pin", pin_hex), ("name", name), ("proto", "5")]
    alt = [p for p in alt_ports if p != port]
    if alt:
        q.append(("alt", ",".join(str(p) for p in alt)))
    q.append(("kd", "1"))
    for r_host, r_port, r_pin in relays:
        q.append(("relay", f"{r_host}:{r_port}~{r_pin}"))
    query = urllib.parse.urlencode(q, safe=':[]~,')
    for s_name, s_port, s_pin, s_label in servers:
        query += f"&srv={s_name}:{s_port}~{s_pin}~{urllib.parse.quote(s_label, safe='')}"
    for v in vpns:
        query += f"&vpn={v}"
    return f"satmux://{key_hex}@{h}:{port}?{query}"


def parse_servers(uri: str) -> list[dict]:
    """The `srv` parameters of a profile: [{name, port, pin, label}]."""
    out = []
    for k, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(uri).query):
        if k == "srv":
            hostport, pin, label = v.split("~", 2)
            host, _, port = hostport.rpartition(":")
            out.append({"name": host, "port": int(port), "pin": pin, "label": label})
    return out


LABEL_MAX = 40
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
SERVER_PORT = 8444   # where satmuxctl pushes to a server when its address names no port


def clean_label(label) -> str:
    """A name people see ("Parents’ House", "Work Laptop"): 1 to 40 characters."""
    label = " ".join(str(label or "").split())
    if not label:
        raise CloudError("Enter a name.")
    if len(label) > LABEL_MAX:
        raise CloudError("Name is too long.")
    if any(ord(c) < 32 or ord(c) == 127 for c in label):
        raise CloudError("Name not valid.")
    return label


def slug(label: str) -> str:
    """"Parents’ House" -> "parents-house"."""
    s = re.sub(r"[’'`]", "", label.lower())
    return re.sub(r"[^a-z0-9]+", "-", s).strip("-")[:40].strip("-")


def parse_addr(addr) -> tuple[str, int]:
    """"203.0.113.7", "203.0.113.7:8444", "[2001:db8::1]:993" or "relay.example.com" -> (host, port)."""
    addr = str(addr or "").strip()
    host, port = addr, SERVER_PORT
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise CloudError("Address not valid.")
            port = int(rest[1:])
    elif addr.count(":") == 1:
        host, _, p = addr.partition(":")
        if not p.isdigit():
            raise CloudError("Address not valid.")
        port = int(p)
    if not 0 < port < 65536 or not host:
        raise CloudError("Address not valid.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.match(host):
            raise CloudError("Address not valid.") from None
    return host.lower(), port


def public_ip(ip) -> bool:
    return ip.is_global


# Pairing a new server: the page makes a one-time code; the server's install command carries it
# (`--pair CODE@<home relay>`), the new relay posts it to the home relay, and the home relay hands it
# back with its next push report. Approving on the page adds the server with the pin from the request.
PAIR_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"   # same as satmux.py: no 0/O, 1/I
PAIR_TTL = 900
PAIR_FILE = "pairing.json"
SETUP_REPO = "https://github.com/quinneydavid/satmux-go"
RELEASE_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
FRESH_REPORT_S = 120   # a server's report older than this says nothing about who is connected now


def relay_installer_url(version: str) -> str:
    """relay.sh of the release satmuxctl runs (the release workflow attaches it); the latest release
    when this is not a release build."""
    if RELEASE_VERSION_RE.fullmatch(version):
        return f"{SETUP_REPO}/releases/download/v{version}/relay.sh"
    return f"{SETUP_REPO}/releases/latest/download/relay.sh"


def join_addr(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


# --- VPNs on your servers: WireGuard or AmneziaWG profiles you import. Each runs on one of your servers
# (never on a region), which gets it, keys included, in its signed push and keeps it in memory only.
VPNS_LABEL = b"satmux/vpns/1\n"
VPN_FILE = "vpns.json"
VPN_MAX = 16
VPN_CONF_MAX = 8192
VPN_AWG_KEYS = {"jc": "jc", "jmin": "jmin", "jmax": "jmax", "s1": "s1", "s2": "s2", "s3": "s3", "s4": "s4",
                "h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4"}
VPN_TYPE_NAMES = {"wireguard": "WireGuard", "amneziawg": "AmneziaWG", "openvpn": "OpenVPN"}
# OpenVPN profiles (.ovpn) run as an `openvpn` process on the server, never inside the apps (GPL).
# Only these options go to the server (satmux.py OVPN_OPTIONS, the relay checks the same list); the
# relay sets the interface, the routes and the management socket itself. Certificates must be inline.
OVPN_CONF_MAX = 32768
OVPN_CRED_MAX = 256
OVPN_OPTIONS = frozenset("""
client tls-client pull nobind float remote proto port rport lport bind resolv-retry remote-random
remote-random-hostname connect-retry connect-retry-max connect-timeout server-poll-timeout persist-key
persist-tun persist-remote-ip remote-cert-tls remote-cert-ku remote-cert-eku ns-cert-type verify-x509-name
peer-fingerprint cipher data-ciphers data-ciphers-fallback ncp-ciphers ncp-disable auth tls-version-min
tls-version-max tls-cipher tls-ciphersuites tls-groups ecdh-curve key-direction tls-timeout hand-window
reneg-sec reneg-bytes reneg-pkts tran-window replay-window mute-replay-warnings tls-exit comp-lzo compress
allow-compression comp-noadapt tun-mtu tun-mtu-extra link-mtu mssfix fragment mtu-disc sndbuf rcvbuf
txqueuelen fast-io ping ping-restart ping-exit ping-timer-rem keepalive inactive explicit-exit-notify
single-session auth-nocache auth-retry auth-user-pass push-peer-info route route-ipv6 route-gateway
route-metric route-nopull redirect-gateway redirect-private dhcp-option pull-filter topology ifconfig-nowarn
""".split())
OVPN_INLINE = frozenset({"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12"})
# Meaningless on a server (Windows-only, logging, privileges, files): left out without a word.
OVPN_QUIET = frozenset("""
dev dev-type dev-node block-outside-dns register-dns ip-win32 route-method route-delay win-sys dhcp-renew
dhcp-release verb mute status status-version log log-append writepid daemon user group chroot cd
persist-local-ip machine-readable-output suppress-timestamps tun-ipv6 ignore-unknown-option key-method
""".split())
OVPN_PROTOS = {"udp": "udp", "udp4": "udp", "udp6": "udp", "tcp": "tcp", "tcp-client": "tcp", "tcp4": "tcp",
               "tcp6": "tcp", "tcp4-client": "tcp", "tcp6-client": "tcp"}


def _wg_key(value: str, error: str) -> str:
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except ValueError:
        raise CloudError(error) from None
    if len(raw) != 32:
        raise CloudError(error)
    return base64.b64encode(raw).decode()


def parse_wg_conf(text: str) -> dict:
    """A WireGuard or AmneziaWG client profile (.conf) -> {type, interface, peer}. One peer only.
    PostUp and the like are ignored (never run). DNS entries that are not addresses are the VPN's
    domains (as wg-quick reads them)."""
    text = str(text or "")
    if len(text) > VPN_CONF_MAX:
        raise CloudError("File is too large.")
    sections, cur = [], None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()   # keys and values never hold # or ;
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = (line[1:-1].strip().lower(), {})
            sections.append(cur)
            continue
        key, eq, value = line.partition("=")
        if not eq or cur is None:
            raise CloudError("Not a WireGuard profile.")
        cur[1].setdefault(key.strip().lower(), []).append(value.strip())
    ifaces = [d for n, d in sections if n == "interface"]
    peers = [d for n, d in sections if n == "peer"]
    if len(ifaces) != 1 or not peers:
        raise CloudError("Not a WireGuard profile.")
    if len(peers) > 1:
        raise CloudError("Only one peer is supported.")
    i, p = ifaces[0], peers[0]

    def one(d, k):
        return d[k][-1] if k in d else ""

    def many(d, k):
        return [x.strip() for v in d.get(k, []) for x in v.split(",") if x.strip()]

    if "privatekey" not in i:
        raise CloudError("Profile has no private key.")
    private = _wg_key(one(i, "privatekey"), "Private key not valid.")
    if "publickey" not in p:
        raise CloudError("Profile has no public key.")
    public = _wg_key(one(p, "publickey"), "Public key not valid.")
    psk = _wg_key(one(p, "presharedkey"), "Preshared key not valid.") if "presharedkey" in p else None
    try:
        addresses = [str(ipaddress.ip_interface(a)) for a in many(i, "address")]
    except ValueError:
        raise CloudError("Address not valid.") from None
    if not any(ipaddress.ip_interface(a).version == 4 for a in addresses):
        raise CloudError("Profile needs an IPv4 address.")
    try:
        allowed = [str(ipaddress.ip_network(c, strict=False)) for c in many(p, "allowedips")]
    except ValueError:
        raise CloudError("Allowed IPs not valid.") from None
    if not allowed:
        raise CloudError("Profile has no allowed IPs.")
    dns, domains = [], []
    for d in many(i, "dns"):
        try:
            dns.append(str(ipaddress.ip_address(d)))
        except ValueError:
            if not HOST_RE.match(d.strip(".")):
                raise CloudError("DNS not valid.") from None
            domains.append(d.strip(".").lower())
    endpoint = one(p, "endpoint")
    try:
        host, port = parse_addr(endpoint) if endpoint else ("", 0)
    except CloudError:
        raise CloudError("Endpoint not valid.") from None
    if not host or not ((endpoint.startswith("[") and "]:" in endpoint) or endpoint.count(":") == 1):
        raise CloudError("Endpoint not valid.")   # a port is required

    def num(d, k, lo, hi, error):
        if k not in d:
            return None
        v = one(d, k)
        if not v.isdigit() or not lo <= int(v) <= hi:
            raise CloudError(error)
        return int(v)

    awg = {}
    for k in VPN_AWG_KEYS:
        n = num(i, k, 0, 2**32 - 1, "AmneziaWG settings not valid.")
        if n is not None:
            awg[k] = n
    mtu = num(i, "mtu", 1280, 9000, "MTU not valid.")
    keepalive = num(p, "persistentkeepalive", 0, 65535, "Keepalive not valid.")
    return {"type": "amneziawg" if awg else "wireguard",
            "interface": {"private_key": private, "addresses": addresses, "dns": dns, "domains": domains,
                          "mtu": mtu, "awg": awg},
            "peer": {"public_key": public, "preshared_key": psk, "endpoint": join_addr(host, port),
                     "allowed_ips": allowed, "keepalive": 25 if keepalive is None else keepalive}}


def ovpn_words(line: str) -> list:
    """One OpenVPN config line as OpenVPN splits it: whitespace, "double quotes" with backslash escapes,
    'single quotes' as they are."""
    words, cur, quote, esc, has = [], [], None, False, False
    for ch in line:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\" and quote != "'":
            esc, has = True, True
        elif quote:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
        elif ch in "\"'":
            quote, has = ch, True
        elif ch.isspace():
            if cur or has:
                words.append("".join(cur))
            cur, has = [], False
        else:
            cur.append(ch)
    if quote or esc:
        raise CloudError("Profile not valid.")
    if cur or has:
        words.append("".join(cur))
    return words


def ovpn_quote(word: str) -> str:
    if word and re.fullmatch(r"[A-Za-z0-9_.:/@+=,\[\]-]+", word):
        return word
    return '"' + word.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ovpn_cred(value, error: str) -> str:
    value = str(value or "")
    if not value or len(value) > OVPN_CRED_MAX or any(c in value for c in "\r\n\0"):
        raise CloudError(error)
    return value


def parse_ovpn(text: str) -> dict:
    """An OpenVPN client profile (.ovpn) -> {type, interface, peer, openvpn, removed}. TUN only, every
    certificate inline. Options that run scripts or are not on the list (OVPN_OPTIONS) are removed and
    named in `removed`. `route` lines and redirect-gateway give what it reaches; the rest is pushed by
    the server when it connects. A username and password inside the profile are kept apart from it."""
    text = str(text or "")
    if len(text) > OVPN_CONF_MAX:
        raise CloudError("File is too large.")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out, blocks, removed = [], {}, []
    remotes, routes, dns, domains = [], [], [], []
    exit_ = login = client = False
    proto, port, i = "udp", 1194, 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line[0] in "#;":
            continue
        tag = re.fullmatch(r"<([A-Za-z0-9-]+)>", line)
        if tag:
            name, body = tag.group(1).lower(), []
            while i < len(lines) and lines[i].strip().lower() != f"</{name}>":
                body.append(lines[i].strip())
                i += 1
            if i >= len(lines):
                raise CloudError("Profile not valid.")
            i += 1
            if name == "connection":
                raise CloudError("Connection blocks are not supported.")
            if name not in OVPN_INLINE and name != "auth-user-pass":
                removed.append(name)
                continue
            if name in blocks:
                raise CloudError("Profile not valid.")
            blocks[name] = "\n".join(b for b in body if b)
            continue
        if line.startswith("<"):
            raise CloudError("Profile not valid.")
        words = ovpn_words(line)
        name, args = words[0].lower().lstrip("-"), words[1:]
        if name in ("dev", "dev-type") and args and args[0].lower().startswith("tap"):
            raise CloudError("TAP profiles are not supported.")
        if name == "secret":
            raise CloudError("Static key profiles are not supported.")
        if name in OVPN_INLINE:
            if args and args[0] != "[inline]":
                raise CloudError("Certificates must be inside the profile.")
            if name == "tls-auth" and len(args) > 1 and args[1] in ("0", "1"):
                out.append(f"key-direction {args[1]}")
            continue
        if name in OVPN_QUIET:
            continue
        if name not in OVPN_OPTIONS:
            removed.append(name)
            continue
        if name == "auth-user-pass":
            login = True
            out.append("auth-user-pass")   # a file named here is not sent; the sheet asks instead
            continue
        if name in ("client", "tls-client"):
            client = True
        elif name == "remote":
            if not args:
                raise CloudError("Server not valid.")
            host = args[0].strip("[]")
            try:
                host = str(ipaddress.ip_address(host))
            except ValueError:
                if not HOST_RE.match(host.rstrip(".")):
                    raise CloudError("Server not valid.") from None
            if len(args) > 1 and not (args[1].isdigit() and 0 < int(args[1]) < 65536):
                raise CloudError("Server not valid.")
            remotes.append((host, int(args[1]) if len(args) > 1 else None,
                            OVPN_PROTOS.get(args[2].lower()) if len(args) > 2 else None))
        elif name in ("port", "rport") and args and args[0].isdigit() and 0 < int(args[0]) < 65536:
            port = int(args[0])
        elif name == "proto" and args:
            if args[0].lower() not in OVPN_PROTOS:
                raise CloudError("Protocol not valid.")
            proto = OVPN_PROTOS[args[0].lower()]
        elif name == "route" and args:
            try:
                net = ipaddress.ip_network(f"{args[0]}/{args[1] if len(args) > 1 and args[1] != 'default' else '255.255.255.255'}",
                                           strict=False)
            except ValueError:
                net = None   # a host name: the server's report names it once connected
            if net is not None and not (len(args) > 2 and args[2] == "net_gateway"):
                routes.append(str(net))
        elif name == "redirect-gateway":
            exit_ = True
        elif name == "dhcp-option" and len(args) > 1:
            kind = args[0].upper()
            if kind == "DNS":
                try:
                    dns.append(str(ipaddress.ip_address(args[1])))
                except ValueError:
                    raise CloudError("DNS not valid.") from None
            elif kind in ("DOMAIN", "DOMAIN-SEARCH", "ADAPTER_DOMAIN_SUFFIX") and HOST_RE.match(args[1].strip(".")):
                domains.append(args[1].strip(".").lower())
        out.append(" ".join([name] + [ovpn_quote(a) for a in args]))
    if not client:
        raise CloudError("Not an OpenVPN client profile.")
    if not remotes:
        raise CloudError("Profile has no server.")
    if "ca" not in blocks and "pkcs12" not in blocks:
        raise CloudError("Profile has no CA certificate.")
    if "ENCRYPTED" in blocks.get("key", "") or "ENCRYPTED" in blocks.get("pkcs12", ""):
        raise CloudError("Encrypted keys are not supported.")
    username = password = None
    creds = blocks.pop("auth-user-pass", None)
    if creds is not None:
        parts = creds.split("\n")
        if len(parts) >= 2:
            username = ovpn_cred(parts[0], "Username not valid.")
            password = ovpn_cred(parts[1], "Password not valid.")
            login = True
    for name in ("ca", "cert", "key", "extra-certs", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2"):
        if name in blocks:
            out += [f"<{name}>", blocks[name], f"</{name}>"]
    host, rport, rproto = remotes[0]
    allowed = list(dict.fromkeys(routes + (["0.0.0.0/0"] if exit_ else [])))
    return {"type": "openvpn", "interface": {"dns": list(dict.fromkeys(dns)), "domains": list(dict.fromkeys(domains))},
            "peer": {"endpoint": join_addr(host, rport or port), "proto": rproto or proto, "allowed_ips": allowed},
            "openvpn": {"config": "\n".join(out) + "\n", "login": login, "username": username, "password": password},
            "removed": list(dict.fromkeys(removed))}


def looks_like_wg(text: str) -> bool:
    return bool(re.search(r"^\s*\[(interface|peer)\]", str(text or ""), re.I | re.M))


def looks_like_ovpn(text: str) -> bool:
    return bool(re.search(r"^\s*(client|remote\s|<ca>)", str(text or ""), re.I | re.M))


def parse_vpn_conf(text: str) -> dict:
    """A WireGuard, AmneziaWG or OpenVPN profile, by what it holds."""
    if not looks_like_wg(text) and looks_like_ovpn(text):
        return parse_ovpn(text)
    return parse_wg_conf(text)


def vpn_is_exit(v: dict) -> bool:
    """Reaches everything (0.0.0.0/0 or ::/0): offered as an exit. Any other VPN never is."""
    return any(ipaddress.ip_network(c).prefixlen == 0 for c in v["peer"]["allowed_ips"])


def vpn_overlaps(vpns) -> list:
    """Same as satmux.py vpn_overlaps: [(id a, id b, range a, range b)], exits left out."""
    items = [(v["id"], n) for v in vpns for n in (ipaddress.ip_network(c) for c in v["peer"]["allowed_ips"])
             if n.prefixlen]
    out = []
    for x, (a, na) in enumerate(items):
        for b, nb in items[x + 1:]:
            if a != b and na.version == nb.version and na.overlaps(nb):
                out.append((a, b, str(na), str(nb)))
    return out


def vpn_preview(conf: dict) -> dict:
    """What the page shows of a profile: never a key, a username or a password. For OpenVPN also
    whether the server sets what it reaches, whether it needs a username and password (and has them),
    and the options that were removed."""
    out = {"type": conf["type"], "type_name": VPN_TYPE_NAMES[conf["type"]], "endpoint": conf["peer"]["endpoint"],
           "addresses": conf["peer"]["allowed_ips"], "dns": conf["interface"]["dns"],
           "domains": conf["interface"]["domains"], "exit": vpn_is_exit(conf)}
    if conf["type"] == "openvpn":
        o = conf["openvpn"]
        out.update(proto=conf["peer"].get("proto", "udp"), set_by_server=not conf["peer"]["allowed_ips"],
                   login=bool(o.get("login")), has_login=bool(o.get("username") and o.get("password")),
                   removed=conf.get("removed", []))
    return out


def endpoint_host(endpoint: str) -> str:
    """"vpn.example.com" from "vpn.example.com:51820" or "[2001:db8::1]:51820"."""
    endpoint = str(endpoint or "").strip()
    if endpoint.startswith("[") and "]" in endpoint:
        return endpoint[1:endpoint.index("]")]
    return endpoint.rsplit(":", 1)[0] if endpoint.count(":") == 1 else endpoint


def vpn_suggested_name(host: str, file_name: str = "") -> str:
    """Add VPN's name: the file's name without its extension, else the server's first label
    ("office.example.com" is Office), or its domain's when the first looks random
    ("k7xq2m9p4v.d.firewalla.example" is Firewalla). Never Home."""
    stem = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", os.path.basename(str(file_name or "").replace("\\", "/")))
    name = " ".join(re.sub(r"[-_]+", " ", stem).split())[:LABEL_MAX]
    host = str(host or "").strip().rstrip(".")
    if not name and host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            labels = [x for x in host.split(".") if x]
            first = labels[0] if labels else ""
            looks_random = len(first) > 8 or (any(c.isdigit() for c in first) and any(c.isalpha() for c in first))
            if looks_random and len(labels) >= 3:
                first = labels[-2]
            words = [w for w in re.split(r"[-_]+", first) if w]
            name = " ".join("VPN" if w.lower() == "vpn" else w[:1].upper() + w[1:] for w in words)[:LABEL_MAX]
    name = name or "VPN"
    return f"{name} VPN" if name.lower() == "home" else name


def free_name(name: str, taken) -> str:
    """`name`, or "<name> VPN", "<name> VPN 2"... when an exit or another VPN already uses it."""
    used = {str(t).casefold() for t in taken}
    if name.casefold() not in used:
        return name
    base = name if name.casefold().endswith(" vpn") else f"{name[:LABEL_MAX - 4]} VPN"
    out, n = base, 2
    while out.casefold() in used:
        out = f"{base[:LABEL_MAX - 1 - len(str(n))]} {n}"
        n += 1
    return out


def vpn_learned(conf: dict, report) -> dict:
    """The profile with what the server reported once connected (OpenVPN: routes and DNS it pushed)
    added to what it reaches. What is pushed to the server stays the profile alone."""
    if conf.get("type") != "openvpn" or not isinstance(report, dict):
        return conf
    def valid(items, check, cap=64):
        out = []
        for x in (items if isinstance(items, list) else [])[:cap]:
            try:
                out.append(check(x))
            except (TypeError, ValueError):
                continue
        return out
    routes = valid(report.get("routes"), lambda c: str(ipaddress.ip_network(c, strict=False)))
    dns = valid(report.get("dns"), lambda d: str(ipaddress.ip_address(d)), 8)
    def domain(d):
        if not isinstance(d, str) or not HOST_RE.match(d.strip(".")):
            raise ValueError(d)
        return d.strip(".").lower()
    domains = valid(report.get("domains"), domain, 8)
    if not (routes or dns or domains):
        return conf
    peer = dict(conf["peer"], allowed_ips=list(dict.fromkeys(conf["peer"]["allowed_ips"] + routes)))
    iface = dict(conf["interface"], dns=list(dict.fromkeys(conf["interface"]["dns"] + dns)),
                 domains=list(dict.fromkeys(conf["interface"]["domains"] + domains)))
    return dict(conf, peer=peer, interface=iface)


def vpn_param(server: str, vid: str, label: str, exit_: bool, cidrs) -> str:
    """The profile's `vpn` parameter value: server~id~label~exit~cidrs (label percent-encoded, `~` too)."""
    lab = urllib.parse.quote(label, safe="").replace("~", "%7E")
    return f"{server}~{vid}~{lab}~{1 if exit_ else 0}~{','.join(cidrs)}"


def parse_vpn_params(uri: str) -> list[dict]:
    """The `vpn` parameters of a profile: [{server, id, label, exit, cidrs}]. Two fields are taken from
    the left and two from the right: the label in the middle may hold a `~` once decoded."""
    out = []
    for k, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(uri).query):
        if k == "vpn":
            server, vid, rest = v.split("~", 2)
            label, ex, cidrs = rest.rsplit("~", 2)
            out.append({"server": server, "id": vid, "label": label, "exit": ex == "1",
                        "cidrs": [c for c in cidrs.split(",") if c]})
    return out


class Authority:
    """Device keys, the push signing key and region certificates, in one private directory.
    Relays only ever get keys derived for their own name."""

    def __init__(self, data_dir: str, base: str, regions=(), home_addr: str = "", clock=time.time):
        self.dir, self.base, self.clock = data_dir, base.lower().rstrip("."), clock
        self._env_regions = [r for r in regions if r]
        self.home_addr = home_addr   # host:port the controller reaches the home relay on (on your network)
        self.version = VERSION   # new servers install this release (pair_command)
        self.last_push: float | None = None
        self.last_error: str | None = None
        self.last_report: dict | None = None   # what the home relay answered to the last push (exit points)
        self.server_status: dict = {}   # extra server name -> {last_push, last_error, last_report}, in memory
        self.dns: Cloudflare | None = None   # set when Cloudflare is configured: A records for your servers
        self._dns_done: dict = {}   # server name -> the address its A record was last set to
        self._servers_lock = threading.RLock()   # servers.json: the page and the push loop both write it
        self._push_lock = threading.Lock()   # one round of server pushes at a time
        self.pair_requests: dict = {}   # request id -> pairing request the home relay passed on (in memory)
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.signing_key = os.path.join(self.dir, "admin.key")
        if not os.path.exists(self.signing_key):
            openssl("genpkey", "-algorithm", "ed25519", "-out", self.signing_key)
            os.chmod(self.signing_key, 0o600)
        self._rename_clashing_vpns()

    # --- storage
    def _load(self, name: str, default):
        try:
            with open(os.path.join(self.dir, name), encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return default

    def _save(self, name: str, doc):
        path = os.path.join(self.dir, name)
        fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f, indent=1)
        os.replace(path + ".new", path)

    def devices(self) -> dict:
        return self._load("devices.json", {})

    def public_key_pem(self) -> str:
        return openssl("pkey", "-in", self.signing_key, "-pubout").decode()

    # --- regions
    def device_regions(self, name: str) -> list:
        """The regions in every device's profile: the recommended ones, the same for all. Devices never
        choose (no region picker: satmux is not a way to change country); a list stored by an older
        version is ignored."""
        return self.recommended

    def default_location(self, name: str) -> str:
        """How the device exits: "auto" (nearest relay, regions started automatically) or "home"."""
        loc = self.devices().get(name, {}).get("default", "auto")
        return loc if loc in ("auto", "home") else "auto"

    def set_default_location(self, name: str, loc: str) -> str:
        devs = self.devices()
        if name not in devs:
            raise CloudError(f"no device {name}")
        if loc not in ("auto", "home"):
            raise CloudError("Choose Automatic or Home.")
        devs[name]["default"] = loc
        self._save("devices.json", devs)
        return loc

    @property
    def recommended(self) -> list:
        """Near where satellite Wi-Fi reaches the internet (see DEFAULT_REGIONS)."""
        return [r for r in (self._env_regions or DEFAULT_REGIONS) if r in REGIONS]

    @property
    def regions(self) -> list:
        """What may run, and what automatic starts pick from: the recommended regions."""
        return self.recommended

    def region_name(self, region: str) -> str:
        return f"{region}.{self.base}"

    def region_cert(self, region: str) -> tuple[str, str]:
        """The region's certificate and key, made once: its pin never changes across VMs."""
        d = os.path.join(self.dir, "regions", region)
        cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
        if not os.path.exists(cert):
            os.makedirs(d, mode=0o700, exist_ok=True)
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "3650", "-subj", "/CN=localhost")
            os.chmod(key, 0o600)
        with open(cert, encoding="ascii") as f, open(key, encoding="ascii") as g:
            return f.read(), g.read()

    def keyring_for(self, relay_name: str) -> str:
        return "".join(f"{n} {relay_key(bytes.fromhex(d['key']), relay_name).hex()}\n"
                       for n, d in sorted(self.devices().items()))

    def region_bundle(self, region: str) -> str:
        cert, key = self.region_cert(region)
        name = self.region_name(region)
        return json.dumps({"name": name, "pin": pem_pin(cert), "cert": cert, "key": key, "keyring": self.keyring_for(name)})

    # --- devices
    def add_device(self, name: str = "", kind: str = "", label: str = "") -> str:
        """Adds a device and returns its id. `name` is the id itself (old callers, the command line);
        with only `label` ("Work Laptop") the id is made from it ("work-laptop", unique)."""
        devs = self.devices()
        if label:
            label = clean_label(label)
        if not name:
            if not label:
                raise CloudError("Enter a name.")
            base = slug(label) or "device"
            name, n = base, 2
            while name in devs:
                name = f"{base[:36]}-{n}"
                n += 1
        if not DEVICE_RE.match(name):
            raise CloudError("Device names can use letters, numbers, dots, dashes and underscores (no spaces), up to 40.")
        if name in devs:
            raise CloudError(f"device {name} exists (remove it first to issue a new key)")
        devs[name] = {"key": os.urandom(32).hex(), "created": int(self.clock())}
        if label and label != name:
            devs[name]["label"] = label
        if kind in DEVICE_KINDS:   # only for the page: which set-up steps to show
            devs[name]["kind"] = kind
        self._save("devices.json", devs)
        return name

    def device_label(self, name: str) -> str:
        return self.devices().get(name, {}).get("label") or name

    def rename_device(self, name: str, label: str) -> str:
        devs = self.devices()
        if name not in devs:
            raise CloudError(f"no device {name}")
        devs[name]["label"] = clean_label(label)
        self._save("devices.json", devs)
        return devs[name]["label"]

    # --- your servers: the home relay first, then the ones in servers.json
    def _servers_doc(self) -> dict:
        doc = self._load("servers.json", {})
        return doc if isinstance(doc, dict) else {}

    def extra_servers(self) -> list:
        return [s for s in self._servers_doc().get("servers", []) if isinstance(s, dict) and s.get("name")]

    def home_label(self) -> str:
        return self._servers_doc().get("home_label") or "Home"

    def servers(self) -> list:
        """Every server as {label, name, addr, home, pin}; the home relay first."""
        home = {"label": self.home_label(), "name": self.base, "addr": self.home_addr, "home": True,
                "pin": self._load("home.json", {}).get("pin")}
        return [home] + [dict(s, home=False) for s in self.extra_servers()]

    def _server_name(self, label: str, name: str | None) -> str:
        if name:
            try:
                name = normalise(name)
            except DNSError:
                raise CloudError("Server name not valid.") from None
        else:
            name = f"{slug(label) or 'server'}.{self.base}"
            if not NAME_RE.match(name):
                raise CloudError("Server name not valid.")
        if under(name, self.base) and name != self.base and name[:-len(self.base) - 1] in REGIONS:
            raise CloudError("That name is reserved for a region.")
        if name == self.base or any(s.get("name") == name for s in self.extra_servers()):
            raise CloudError("A server with that name exists.")
        return name

    def add_server(self, label: str, addr: str, name: str | None = None, pin: str | None = None) -> dict:
        """Adds a server. `pin` (from a pairing request) must match on the first push, which then
        pins it; without it the certificate is learned on first contact. Profiles list a server
        only once a push has reached it."""
        label = clean_label(label)
        host, port = parse_addr(addr)
        name = self._server_name(label, name)
        with self._servers_lock:
            doc = self._servers_doc()
            servers = [s for s in doc.get("servers", []) if isinstance(s, dict)]
            if name == self.base or any(s.get("name") == name for s in servers):
                raise CloudError("A server with that name exists.")
            addr = join_addr(host, port)
            if addr == self.home_addr or any(s.get("addr") == addr for s in servers):
                raise CloudError("A server with that address exists.")
            entry = {"label": label, "name": name, "addr": addr, "pin": None, "created": int(self.clock())}
            if pin:
                entry["pair_pin"] = pin
            doc["servers"] = servers + [entry]
            self._save("servers.json", doc)
        return dict(entry)

    def remove_server(self, name: str) -> bool:
        if name == self.base:
            raise CloudError("The home server can't be removed.")
        if any(v.get("server") == name for v in self.vpns()):
            raise CloudError("Remove this server’s VPNs first.")
        with self._servers_lock:
            doc = self._servers_doc()
            servers = [s for s in doc.get("servers", []) if isinstance(s, dict)]
            keep = [s for s in servers if s.get("name") != name]
            if len(keep) == len(servers):
                return False
            doc["servers"] = keep
            self._save("servers.json", doc)
        self.server_status.pop(name, None)
        if self.dns is not None and self._dns_done.pop(name, None):
            try:
                self.dns.remove(name)
            except DNSError as e:
                log.warning("server %s: DNS name not removed: %s", name, e)
        return True

    def rename_server(self, name: str, label: str) -> str:
        label = clean_label(label)
        with self._servers_lock:
            doc = self._servers_doc()
            if name == self.base:
                doc["home_label"] = label
            else:
                found = [s for s in doc.get("servers", []) if isinstance(s, dict) and s.get("name") == name]
                if not found:
                    raise CloudError(f"no server {name}")
                found[0]["label"] = label
            self._save("servers.json", doc)
        return label

    def _learn_pin(self, name: str, pin: str):
        with self._servers_lock:
            doc = self._servers_doc()
            for s in doc.get("servers", []):
                if isinstance(s, dict) and s.get("name") == name and not s.get("pin"):
                    s["pin"] = pin
                    self._save("servers.json", doc)

    def push_server(self, server: dict) -> str:
        """Sends one extra server the keyring for its name; its certificate is pinned on first contact.
        Outcome kept in server_status (a failure there never stops the others)."""
        name = server["name"]
        st = self.server_status.setdefault(name, {"last_push": None, "last_error": None, "last_report": None})
        try:
            self._server_dns(server)
            if not self.devices():
                return "no devices yet"
            host, port = parse_addr(server["addr"])
            report, pin = self.push_to(host, port, name, server.get("pin") or server.get("pair_pin"),
                                       hint="if its certificate was replaced, remove the server and add it again",
                                       vpns=self.vpns_for(name))
        except CloudError as e:
            st["last_error"] = str(e)
            raise
        if not server.get("pin"):
            self._learn_pin(name, pin)
        st.update(last_push=self.clock(), last_error=None, last_report=report)
        return f"pushed {len(self.devices())} device key(s) to {name}"

    def push_servers(self) -> dict:
        """Pushes every extra server; returns name -> message or error."""
        out = {}
        with self._push_lock:
            for server in self.extra_servers():
                try:
                    out[server["name"]] = self.push_server(server)
                except CloudError as e:
                    out[server["name"]] = f"failed: {e}"
        return out

    # --- pairing new servers
    def open_pairings(self) -> dict:
        """code -> {label, name, expires} for the codes not used or expired yet."""
        with self._servers_lock:
            doc = self._load(PAIR_FILE, {})
            doc = doc if isinstance(doc, dict) else {}
            now = self.clock()
            live = {c: p for c, p in doc.items() if isinstance(p, dict) and p.get("expires", 0) > now}
            if live != doc:
                self._save(PAIR_FILE, live)
        return live

    def new_pairing(self, label: str) -> dict:
        """A one-time code for a new server and the command that installs it."""
        label = clean_label(label)
        name = self._server_name(label, None)
        with self._servers_lock:
            codes = self.open_pairings()
            if any(p.get("name") == name for p in codes.values()):
                codes = {c: p for c, p in codes.items() if p.get("name") != name}   # the newest code wins
            if len(codes) >= 16:
                raise CloudError("Too many open codes. Try again later.")
            code = "".join(secrets.choice(PAIR_ALPHABET) for _ in range(4))
            while code in codes:
                code = "".join(secrets.choice(PAIR_ALPHABET) for _ in range(4))
            expires = int(self.clock()) + PAIR_TTL
            codes[code] = {"label": label, "name": name, "expires": expires}
            self._save(PAIR_FILE, codes)
        return {"code": code, "label": label, "name": name, "expires": expires, "command": self.pair_command(code, name)}

    def pair_command(self, code: str, name: str) -> str:
        """The server's install command: the relay key it trusts, its name and the pairing code."""
        key = "".join(self.public_key_pem().strip().splitlines()[1:-1])
        home_pin = self._load("home.json", {}).get("pin")
        return (f"curl -fsSL {relay_installer_url(self.version)} | sudo sh -s --"
                f" --pair {code}@{self.base} --relay-name {name} --admin-key {key}"
                + (f" --pair-pin {home_pin}" if home_pin else ""))

    def take_pairing(self, requests) -> None:
        """Keeps the pairing requests (from the home relay's report) whose code this page issued."""
        if not isinstance(requests, list):
            return
        codes = self.open_pairings()
        with self._servers_lock:
            self.pair_requests = {i: r for i, r in self.pair_requests.items() if r["code"] in codes}
            for r in requests[:64]:
                if not isinstance(r, dict):
                    continue
                p = codes.get(str(r.get("code", "")))
                if p is None or (r.get("name") and r.get("name") != p["name"]):
                    continue
                pin = str(r.get("pin", ""))
                if not re.fullmatch(r"[0-9a-f]{64}", pin):
                    continue
                port = r.get("port") if isinstance(r.get("port"), int) else SERVER_PORT
                try:   # the host the server named, else the address the home relay saw it come from
                    host, port = parse_addr(join_addr(str(r.get("addr") or r.get("seen") or ""), port))
                except CloudError:
                    continue
                rid = hashlib.sha256(f"{r['code']}|{host}|{port}|{pin}".encode()).hexdigest()[:12]
                self.pair_requests.setdefault(rid, {"id": rid, "code": r["code"], "label": p["label"], "name": p["name"],
                                                    "addr": join_addr(host, port), "pin": pin,
                                                    "t": int(r.get("t") or self.clock())})

    def pending_pairings(self) -> list:
        codes = self.open_pairings()
        return sorted((dict(r) for r in self.pair_requests.values() if r["code"] in codes), key=lambda r: r["t"])

    def _end_pairing(self, code: str):
        with self._servers_lock:
            codes = self.open_pairings()
            if codes.pop(code, None) is not None:
                self._save(PAIR_FILE, codes)
            self.pair_requests = {i: r for i, r in self.pair_requests.items() if r["code"] != code}

    def approve_pairing(self, rid: str) -> dict:
        """Adds the server a pairing request names; its code is used up."""
        r = self.pair_requests.get(rid)
        if r is None or r["code"] not in self.open_pairings():
            raise CloudError("Request expired.")
        entry = self.add_server(r["label"], r["addr"], r["name"], pin=r["pin"])
        self._end_pairing(r["code"])
        return entry

    def decline_pairing(self, rid: str) -> bool:
        """Drops a request and its code (a code is good for one try)."""
        r = self.pair_requests.get(rid)
        if r is None:
            return False
        self._end_pairing(r["code"])
        return True

    def _server_dns(self, server: dict):
        """Keeps an A record for a server named under the base whose address is a public IPv4."""
        name = server["name"]
        if self.dns is None or not under(name, self.base) or name == self.base:
            return
        host, _ = parse_addr(server["addr"])
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return
        if ip.version != 4 or not public_ip(ip) or self._dns_done.get(name) == host:
            return
        try:
            self.dns.ensure(name, host)
            self._dns_done[name] = host
        except DNSError as e:
            log.warning("server %s: DNS not updated: %s", name, e)

    def remove_device(self, name: str) -> bool:
        devs = self.devices()
        if devs.pop(name, None) is None:
            return False
        self._save("devices.json", devs)
        return True

    def profile(self, name: str) -> str:
        dev = self.devices().get(name)
        if dev is None:
            raise CloudError(f"no device {name}")
        home = self._load("home.json", {})
        if not home.get("pin"):
            raise CloudError("the home relay's pin is not known yet (no keyring push has reached it)")
        port, *alt = CARRIER_PORTS
        relays = [(self.region_name(r), port, pem_pin(self.region_cert(r)[0])) for r in self.device_regions(name)]
        servers = [(s["name"], port, s["pin"], s.get("label") or s["name"]) for s in self.extra_servers() if s.get("pin")]
        return profile_uri(self.base, port, dev["key"], home["pin"], name, alt_ports=alt, relays=relays, servers=servers,
                           vpns=self.device_vpns(name))

    # --- VPNs on your servers (vpns.json; keys included, like devices.json)
    def vpns(self) -> list:
        doc = self._load(VPN_FILE, {})
        return [v for v in (doc.get("vpns", []) if isinstance(doc, dict) else []) if isinstance(v, dict) and v.get("id")]

    def _save_vpns(self, vpns: list):
        self._save(VPN_FILE, {"vpns": vpns})

    def _vpn_server(self, name) -> str:
        name = str(name or "")
        if not any(s["name"] == name for s in self.servers()):
            raise CloudError("Choose a server.")
        return name

    def _vpn_devices(self, devices) -> list:
        if not isinstance(devices, list):
            raise CloudError("Choose devices.")
        known = self.devices()
        if any(not isinstance(d, str) or d not in known for d in devices):
            raise CloudError("Device not found.")
        return sorted(set(devices))

    def _edit_vpn(self, vid: str, change) -> dict:
        with self._servers_lock:
            vpns = self.vpns()
            found = [v for v in vpns if v["id"] == vid]
            if not found:
                raise CloudError("VPN not found.")
            change(found[0])
            self._save_vpns(vpns)
            return found[0]

    def exit_names(self) -> list:
        """What devices list as exits: Automatic, Home, the regions and your servers."""
        return (["Automatic", "Home", self.home_label()] + [s.get("label") or s["name"] for s in self.extra_servers()]
                + sorted({str(r.get("city")) for r in REGION_INFO.values() if r.get("city")}))

    def vpn_names_taken(self, vid: str | None = None) -> list:
        """Names a VPN may not take (any case): the exits' and the other VPNs'."""
        return self.exit_names() + [v.get("label", "") for v in self.vpns() if v["id"] != vid]

    def _vpn_label(self, label, vid: str | None = None) -> str:
        label = clean_label(label)
        if label.casefold() in {t.casefold() for t in self.vpn_names_taken(vid)}:
            raise CloudError("Name already used.")
        return label

    def suggest_vpn_name(self, conf: dict, file_name: str = "") -> str:
        return free_name(vpn_suggested_name(endpoint_host(conf["peer"]["endpoint"]), file_name), self.vpn_names_taken())

    def _rename_clashing_vpns(self):
        """Once: a VPN named like an exit or an earlier VPN becomes "<name> VPN"."""
        with self._servers_lock:
            vpns, taken, changed = self.vpns(), self.exit_names(), False
            for v in vpns:
                label = free_name(str(v.get("label") or "VPN"), taken)
                changed |= label != v.get("label")
                v["label"] = label
                taken.append(label)
            if changed:
                self._save_vpns(vpns)

    def add_vpn(self, label: str, conf: str, server: str, devices=(), username=None, password=None) -> dict:
        """Imports a profile to run on one of your servers. Returns the stored entry. An OpenVPN profile
        that needs a username and password takes them here unless it holds them itself."""
        label = self._vpn_label(label)
        parsed = parse_vpn_conf(conf)
        if parsed["type"] == "openvpn" and parsed["openvpn"]["login"] and (username or password or not parsed["openvpn"]["username"]):
            parsed["openvpn"].update(self._vpn_login(username, password))
        server = self._vpn_server(server)
        devices = self._vpn_devices(list(devices))
        with self._servers_lock:
            vpns = self.vpns()
            if len(vpns) >= VPN_MAX:
                raise CloudError("Too many VPNs.")
            vid = secrets.token_hex(4)
            while any(v["id"] == vid for v in vpns):
                vid = secrets.token_hex(4)
            entry = {"id": vid, "label": label, "server": server, "devices": devices, "on": True,
                     "created": int(self.clock()), "conf": parsed}
            self._save_vpns(vpns + [entry])
        return entry

    def rename_vpn(self, vid: str, label: str) -> str:
        label = self._vpn_label(label, vid)
        self._edit_vpn(vid, lambda v: v.update(label=label))
        return label

    def set_vpn_server(self, vid: str, server: str) -> str:
        server = self._vpn_server(server)
        self._edit_vpn(vid, lambda v: v.update(server=server))
        return server

    def set_vpn_devices(self, vid: str, devices) -> list:
        devices = self._vpn_devices(devices)
        self._edit_vpn(vid, lambda v: v.update(devices=devices))
        return devices

    def set_vpn_on(self, vid: str, on) -> bool:
        if not isinstance(on, bool):
            raise CloudError("Choose On or Off.")
        self._edit_vpn(vid, lambda v: v.update(on=on))
        return on

    @staticmethod
    def _vpn_login(username, password) -> dict:
        if not username or not password:
            raise CloudError("Enter a username and password.")
        return {"username": ovpn_cred(username, "Username not valid."), "password": ovpn_cred(password, "Password not valid.")}

    def set_vpn_login(self, vid: str, login) -> bool:
        """A new username and password for an OpenVPN profile that needs them."""
        login = login if isinstance(login, dict) else {}
        creds = self._vpn_login(login.get("username"), login.get("password"))

        def change(v):
            if v["conf"]["type"] != "openvpn" or not v["conf"]["openvpn"].get("login"):
                raise CloudError("This VPN has no sign-in.")
            v["conf"]["openvpn"].update(creds)
        self._edit_vpn(vid, change)
        return True

    def remove_vpn(self, vid: str) -> bool:
        with self._servers_lock:
            vpns = self.vpns()
            keep = [v for v in vpns if v["id"] != vid]
            if len(keep) == len(vpns):
                return False
            self._save_vpns(keep)
        return True

    def vpns_for(self, relay_name: str) -> list:
        """What the push to one server carries: the VPNs that are on and run there, keys included,
        with the devices that may use them. Never another server's."""
        known = self.devices()
        out = []
        for v in self.vpns():
            if not v.get("on", True) or v.get("server") != relay_name:
                continue
            c = v["conf"]
            entry = {"id": v["id"], "label": v["label"], "type": c["type"],
                     "devices": [d for d in v.get("devices", []) if d in known],
                     "interface": {k: x for k, x in c["interface"].items() if x is not None},
                     "peer": {k: x for k, x in c["peer"].items() if x is not None}}
            if c["type"] == "openvpn":   # the config and its sign-in, for this server only
                entry["openvpn"] = {k: c["openvpn"][k] for k in ("config", "username", "password") if c["openvpn"].get(k)}
            out.append(entry)
        return out

    def vpn_report(self, v: dict):
        """What the server a VPN runs on said about it in its last report (or None)."""
        if v.get("server") == self.base:
            report = self.last_report
        else:
            report = self.server_status.get(v.get("server"), {}).get("last_report")
        vpns = (report or {}).get("vpns")
        return vpns.get(v["id"]) if isinstance(vpns, dict) else None

    def vpn_conf(self, v: dict) -> dict:
        """The profile with what its server learned when it connected (OpenVPN pushes)."""
        return vpn_learned(v["conf"], self.vpn_report(v))

    def device_vpns(self, name: str) -> list:
        """The `vpn` profile parameters for a device: the VPNs it may use on servers its profile lists."""
        listed = {self.base} | {s["name"] for s in self.extra_servers() if s.get("pin")}
        return [vpn_param(v["server"], v["id"], v["label"], vpn_is_exit(c), c["peer"]["allowed_ips"])
                for v in self.vpns() if v.get("on", True) and name in v.get("devices", []) and v.get("server") in listed
                for c in [self.vpn_conf(v)]]

    def vpn_overlaps(self) -> dict:
        """id -> the labels of the other VPNs on the same server whose ranges overlap it."""
        vpns = [dict(self.vpn_conf(v), id=v["id"], server=v["server"], label=v["label"]) for v in self.vpns() if v.get("on", True)]
        by_id = {v["id"]: v for v in vpns}
        out: dict = {}
        for a, b, _, _ in vpn_overlaps(vpns):
            if by_id[a]["server"] == by_id[b]["server"]:
                out.setdefault(a, []).append(by_id[b]["label"])
                out.setdefault(b, []).append(by_id[a]["label"])
        return {k: sorted(set(v)) for k, v in out.items()}

    # --- pushing the home relay's keyring
    def _sign(self, msg: bytes) -> str:
        import tempfile
        with tempfile.NamedTemporaryFile(dir=self.dir) as m:
            m.write(msg)
            m.flush()
            return openssl("pkeyutl", "-sign", "-inkey", self.signing_key, "-rawin", "-in", m.name).hex()

    def signed_push(self, relay_name: str, keyring: str, regions: dict | None = None, vpns: list | None = None) -> dict:
        serial = int(self.clock() * 1000)   # milliseconds: always newer, even after losing this directory
        doc = {"relay": relay_name, "serial": serial, "issued": int(self.clock()), "keyring": keyring}
        body = {k: doc[k] for k in ("relay", "serial", "issued", "keyring")}
        doc["sig"] = self._sign(ADMIN_LABEL + json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
        if regions is not None:   # relays from 0.6 hand it to devices; older ones ignore it
            doc["regions"] = regions
            doc["regions_sig"] = self._sign(REGIONS_LABEL + json.dumps(
                {"relay": relay_name, "serial": serial, "regions": regions}, sort_keys=True, separators=(",", ":")).encode())
        if vpns is not None:   # relays that run VPNs use them; older ones ignore them
            doc["vpns"] = vpns
            doc["vpns_sig"] = self._sign(VPNS_LABEL + json.dumps(
                {"relay": relay_name, "serial": serial, "vpns": vpns}, sort_keys=True, separators=(",", ":")).encode())
        return doc

    def push_home(self) -> str:
        try:
            msg = self._push_home()
        except CloudError as e:
            self.last_error = str(e)
            raise
        self.last_push, self.last_error = self.clock(), None
        return msg

    def _push_home(self) -> str:
        """Sends the home relay its keyring (keys derived for the base name) and the regions document.
        The relay's certificate is learned on first contact on your network and pinned from then on."""
        if not self.home_addr:
            raise CloudError("SATMUX_HOME_RELAY (host:port on your network) is not set")
        if not self.devices():
            return "no devices yet"
        host, _, port = self.home_addr.rpartition(":")
        home = self._load("home.json", {})
        regions = self.regions_doc() if self.regions_doc else None
        report, pin = self.push_to(host, int(port), self.base, home.get("pin"), regions,
                                   extra={"pair_codes": sorted(self.open_pairings())}, vpns=self.vpns_for(self.base))
        self.last_report = report
        if report is not None and isinstance(report.get("wants"), list) and self.on_wants:
            self.on_wants(report["wants"])
        if report is not None:
            self.take_pairing(report.get("pairing"))
        if not home.get("pin"):
            home["pin"] = pin
            self._save("home.json", home)
        return f"pushed {len(self.devices())} device key(s) to {self.base}"

    # set by the region controller: () -> the regions document, and wants -> None
    regions_doc = None
    on_wants = None

    def push_to(self, host: str, port: int, relay_name: str, pin: str | None, regions: dict | None = None,
                hint: str = "if the relay's certificate was rotated, clear home.json", extra: dict | None = None,
                vpns: list | None = None):
        """One signed keyring push. Returns (the relay's report or None, its certificate pin). Refuses
        a relay whose certificate does not match `pin` (when given). `extra` rides along unsigned
        (the open pairing codes: only a filter, and only an admin network may push)."""
        doc = json.dumps(dict(self.signed_push(relay_name, self.keyring_for(relay_name), regions, vpns), **(extra or {}))).encode()
        import socket
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["http/1.1"])
        try:
            with socket.create_connection((host, port), timeout=10) as raw, ctx.wrap_socket(raw) as tls:
                seen = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                if pin and pin != seen:
                    raise CloudError(f"{relay_name} presented another certificate ({seen[:12]}…, pinned {pin[:12]}…): "
                                     f"refusing to push; {hint}")
                tls.sendall(f"POST {ADMIN_PATH} HTTP/1.1\r\nHost: relay\r\nAccept: application/json\r\n"
                            f"Content-Length: {len(doc)}\r\nConnection: close\r\n\r\n".encode() + doc)
                answer = b""
                while len(answer) < 262144:   # read to the end (Connection: close); the report is small
                    chunk = tls.recv(16384)
                    if not chunk:
                        break
                    answer += chunk
        except OSError as e:
            raise CloudError(f"{relay_name} at {host}:{port}: {e}") from None
        status = answer.split(b"\r\n", 1)[0].decode(errors="replace")
        report = None
        if status.startswith("HTTP/1.1 200"):   # relays from 0.5 answer with where their clients exit
            try:
                parsed = json.loads(answer.split(b"\r\n\r\n", 1)[1])
                report = parsed if isinstance(parsed, dict) else None
            except (IndexError, ValueError):
                report = None
        elif not status.startswith("HTTP/1.1 204"):
            raise CloudError(f"{relay_name} refused the keyring push ({status or 'no answer'}): "
                             "check its --admin-pubkey, --admin-from and --relay-name")
        return report, seen


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.ip: str | None = None
        self.last_ok: float | None = None
        self.last_change: float | None = None
        self.last_error: str | None = None
        self.checks = self.failures = self.changes = 0

    def snapshot(self, name: str) -> dict:
        with self.lock:
            return {"version": VERSION, "name": name, "ip": self.ip, "last_ok": self.last_ok,
                    "last_change": self.last_change, "last_error": self.last_error,
                    "checks": self.checks, "failures": self.failures, "changes": self.changes}


def sync_once(cf: Cloudflare, name: str, ip_urls, state: State) -> str:
    try:
        ip = detect_ip(ip_urls)
        result = cf.ensure(name, ip)
    except DNSError as e:
        with state.lock:
            state.checks += 1
            state.failures += 1
            state.last_error = str(e)
        log.warning("dns sync failed: %s", e)
        return "failed"
    now = time.time()
    with state.lock:
        state.checks += 1
        state.ip, state.last_ok, state.last_error = ip, now, None
        if result != "unchanged":
            state.changes += 1
            state.last_change = now
    if result != "unchanged":
        log.info("%s -> %s (%s)", name, ip, result)
    return result


def console_html() -> str:
    """The page (satmuxctl.html next to this file)."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "satmuxctl.html"), encoding="utf-8") as f:
        return f.read()


def qr_svg(text: str) -> str:
    """QR code as SVG via qrencode (text on stdin, not in argv: it holds a device key)."""
    try:
        r = subprocess.run(["qrencode", "-t", "SVG", "-o", "-", "-l", "M"], input=text.encode(), capture_output=True)
    except OSError:
        raise CloudError("qrencode is not installed") from None
    if r.returncode != 0:
        raise CloudError("qrencode failed")
    svg = r.stdout.decode()
    return svg[svg.index("<svg"):]


class Console:
    """The internal page: devices, profiles (QR), cloud relays. Only behind your login proxy:
    every request must carry the user header the proxy sets (and the route strips from clients)."""

    def __init__(self, authority: "Authority", cloud: "CloudRelays | None", user_header: str = "Remote-User",
                 auto: "AutoRegions | None" = None, control: "RegionControl | None" = None,
                 automation_token: str = ""):
        self.auth, self.cloud, self.user_header, self.auto, self.control = authority, cloud, user_header, auto, control
        self.automation_token = automation_token   # "" = /api/automation/ is off
        self.keys = ApiKeys(authority.dir) if authority is not None else None   # /api/v1/ and /mcp
        self.lock = threading.Lock()

    def state(self) -> dict:
        running = {r["region"]: r for r in self.cloud.status()} if self.cloud else {}
        regions = [{"region": r, "name": self.auth.region_name(r), "running": r in running,
                    "ip": running.get(r, {}).get("ip"), "expires": running.get(r, {}).get("expires"),
                    "city": REGION_INFO.get(r, {}).get("city"), "country": REGION_INFO.get(r, {}).get("country"),
                    "state": self.control.state(r, running) if self.control else ("on" if r in running else "off"),
                    "carriers": self.control.carriers.get(r) if self.control else None}
                   for r in self.auth.regions]
        status = self.device_status()
        return {"devices": [{"name": n, "label": d.get("label") or n, "created": d["created"],
                             "default": self.auth.default_location(n), "kind": d.get("kind", ""),
                             **status.get(n, {"connected": False, "last_seen": None, "via": None})}
                            for n, d in sorted(self.auth.devices().items())],
                "servers": self.servers(),
                "vpns": self.vpns(),
                "pairing": [{k: r[k] for k in ("id", "code", "label", "name", "addr")}
                            for r in self.auth.pending_pairings()],
                "region_events": (self.control.events[-5:][::-1] if self.control else []),
                "home": {"name": self.auth.base, "last_push": self.auth.last_push, "error": self.auth.last_error,
                         "admin_pubkey": self.auth.public_key_pem()},
                "regions": regions, "cloud": self.cloud is not None,
                "auto": {"on": True, "hours": self.auto.hours, "saving_km": self.auto.saving_km,
                         "events": self.auto.events[-5:][::-1]} if self.auto else {"on": False},
                "relay_health": self._health(),
                "exits": [{k: e.get(k) for k in ("city", "country", "org", "last_seen")}
                          for e in ((self.auth.last_report or {}).get("exits") or [])[:5]],
                "max_hours": self.cloud.max_hours if self.cloud else 0}

    def servers(self) -> list:
        out = []
        for s in self.auth.servers():
            if s["home"]:
                st = {"last_push": self.auth.last_push, "last_error": self.auth.last_error,
                      "last_report": self.auth.last_report}
            else:
                st = self.auth.server_status.get(s["name"], {})
            health = (st.get("last_report") or {}).get("health") or {}
            err = st.get("last_error")
            out.append({"label": s["label"], "name": s["name"], "addr": s["addr"], "home": s["home"],
                        "state": "failing" if err else "running" if st.get("last_push") else "waiting",
                        "error": err, "last_push": st.get("last_push"),
                        "connected": health.get("tun_sessions"), "version": health.get("version")})
        return out

    def vpns(self) -> list:
        """Each VPN for the page (never a key) and its state from the last report of the server it runs on."""
        servers = {s["name"]: s for s in self.auth.servers()}
        overlaps = self.auth.vpn_overlaps()
        out = []
        for v in self.auth.vpns():
            srv = servers.get(v.get("server"), {})
            if srv.get("home"):
                st = {"last_push": self.auth.last_push, "last_error": self.auth.last_error, "last_report": self.auth.last_report}
            else:
                st = self.auth.server_status.get(v.get("server"), {})
            report, err = st.get("last_report"), None
            mine = ((report or {}).get("vpns") or {}).get(v["id"]) if isinstance((report or {}).get("vpns"), dict) else None
            if not v.get("on", True):
                state = "off"
            elif st.get("last_error"):
                state = "unreachable"
            elif report is None:
                state = "waiting"
            elif "vpns" not in report:
                state = "unsupported"   # an older relay: it ignores VPNs
            elif not isinstance(mine, dict):
                state = "waiting"
            else:
                state = {"up": "connected", "connecting": "connecting"}.get(mine.get("state"), "failing")
                err = mine.get("error") if state == "failing" else None
            out.append({"id": v["id"], "label": v["label"], "server": v.get("server"),
                        "server_label": srv.get("label") or v.get("server"), "devices": v.get("devices", []),
                        "on": v.get("on", True), **vpn_preview(vpn_learned(v["conf"], mine)), "state": state, "error": err,
                        "handshake_age": (mine or {}).get("handshake_age"), "rx": (mine or {}).get("rx"),
                        "tx": (mine or {}).get("tx"), "overlaps": overlaps.get(v["id"], [])})
        return out

    def device_status(self) -> dict:
        """device -> {connected, last_seen, via (server label)}, from every server's last report.
        Only a recent report counts for "connected"; the first server (home first) a device is
        connected to names it."""
        now = self.auth.clock()
        sources = [(self.auth.home_label(), self.auth.last_report, self.auth.last_push)]
        sources += [(s.get("label") or s["name"], st.get("last_report"), st.get("last_push"))
                    for s in self.auth.extra_servers() for st in [self.auth.server_status.get(s["name"], {})]]
        out = {}
        for label, report, pushed in sources:
            devices = (report or {}).get("devices")
            if not isinstance(devices, dict):
                continue
            fresh = bool(pushed) and now - pushed <= FRESH_REPORT_S
            for name, d in devices.items():
                if not isinstance(d, dict):
                    continue
                o = out.setdefault(name, {"connected": False, "last_seen": None, "via": None})
                seen = d.get("last_seen") if isinstance(d.get("last_seen"), (int, float)) else None
                if seen and (o["last_seen"] is None or seen > o["last_seen"]):
                    o["last_seen"] = int(seen)
                if fresh and d.get("connected") and not o["connected"]:
                    o["connected"], o["via"] = True, label
        return out

    def _health(self) -> dict | None:
        h = (self.auth.last_report or {}).get("health")
        if not h:
            return None
        return {"problems": relay_problems(h), "version": h.get("version"), "uptime_s": h.get("uptime_s"),
                "carriers": h.get("carriers"), "tun_sessions": h.get("tun_sessions"), "counters": h.get("counters"),
                "tun": h.get("tun")}

    def handle(self, method: str, path: str, body: dict) -> tuple[int, dict]:
        parts = path.strip("/").split("/")
        with self.lock:
            if method == "GET" and parts == ["api", "state"]:
                return 200, self.state()
            if method == "GET" and parts == ["api", "settings"]:
                return 200, settings_view()
            if method == "POST" and parts == ["api", "settings"]:
                changed = save_settings(body)
                if changed:   # the new keys take effect on a fresh start (the service restarts it)
                    log.info("settings changed on the page: %s; restarting", ", ".join(changed))
                    threading.Timer(1.0, lambda: os._exit(0)).start()
                return 200, {"changed": changed, "restarting": bool(changed)}
            if parts[:2] == ["api", "keys"] and self.keys is not None:   # the page only, never an API key
                if method == "GET" and len(parts) == 2:
                    return 200, {"keys": self.keys.list()}
                if method == "POST" and len(parts) == 2:
                    entry, key = self.keys.create(body.get("name"), body.get("scopes"), body.get("expires"))
                    log.info("API key \"%s\" created on the page", entry["name"])
                    return 200, dict(entry, key=key)
                if method == "POST" and len(parts) == 4 and parts[3] == "revoke":
                    if not self.keys.revoke(parts[2]):
                        return 404, {"error": "Key not found."}
                    log.info("API key %s revoked on the page", parts[2])
                    return 200, {"revoked": parts[2]}
            if method == "POST" and parts == ["api", "devices"]:
                name = self.auth.add_device(str(body.get("name") or ""), str(body.get("kind") or ""),
                                            str(body.get("label") or ""))
                return 200, {"name": name, "push": push_quietly(self.auth)}
            if method == "POST" and parts == ["api", "servers"]:
                entry = self.auth.add_server(str(body.get("label") or ""), str(body.get("addr") or ""),
                                             str(body.get("name") or "") or None)
                try:
                    msg = self.auth.push_server(entry)
                except CloudError as e:
                    msg = f"not reached yet ({e})"
                return 200, {"name": entry["name"], "push": msg}
            if method == "POST" and parts == ["api", "vpns", "parse"]:
                conf = parse_vpn_conf(body.get("conf"))
                return 200, dict(vpn_preview(conf), name=self.auth.suggest_vpn_name(conf, str(body.get("file") or "")))
            if method == "POST" and parts == ["api", "vpns"]:
                entry = self.auth.add_vpn(str(body.get("label") or ""), body.get("conf"), body.get("server"),
                                          body.get("devices") if isinstance(body.get("devices"), list) else [],
                                          body.get("username"), body.get("password"))
                return 200, {"id": entry["id"], "overlaps": self.auth.vpn_overlaps().get(entry["id"], []),
                             "push": push_quietly(self.auth)}
            if len(parts) == 4 and parts[:2] == ["api", "vpns"] and method == "POST":
                vid, what = parts[2], parts[3]
                if what == "remove":
                    if not self.auth.remove_vpn(vid):
                        return 404, {"error": "VPN not found."}
                    return 200, {"removed": vid, "push": push_quietly(self.auth)}
                setters = {"rename": ("label", self.auth.rename_vpn), "server": ("server", self.auth.set_vpn_server),
                           "devices": ("devices", self.auth.set_vpn_devices), "on": ("on", self.auth.set_vpn_on),
                           "login": ("login", self.auth.set_vpn_login)}
                if what in setters:
                    key, setter = setters[what]
                    value = setter(vid, body.get(key))
                    return 200, {key: value, "push": push_quietly(self.auth)}
            if method == "POST" and parts == ["api", "servers", "pair"]:
                return 200, self.auth.new_pairing(str(body.get("label") or ""))
            if len(parts) == 4 and parts[:2] == ["api", "pairing"] and method == "POST":
                if parts[3] == "approve":
                    entry = self.auth.approve_pairing(parts[2])
                    try:
                        msg = self.auth.push_server(entry)
                    except CloudError as e:
                        msg = f"not reached yet ({e})"
                    return 200, {"name": entry["name"], "push": msg}
                if parts[3] == "decline":
                    if not self.auth.decline_pairing(parts[2]):
                        return 404, {"error": "Request expired."}
                    return 200, {"declined": parts[2]}
            if len(parts) == 4 and parts[:2] == ["api", "servers"] and method == "POST":
                name = parts[2]
                if parts[3] == "remove":
                    if not self.auth.remove_server(name):
                        return 404, {"error": f"no server {name}"}
                    return 200, {"removed": name}
                if parts[3] == "rename":
                    return 200, {"label": self.auth.rename_server(name, str(body.get("label") or ""))}
            if len(parts) == 4 and parts[:2] == ["api", "devices"]:
                name = parts[2]
                if method == "GET" and parts[3] == "profile":
                    uri = self.auth.profile(name)
                    return 200, {"uri": uri, "svg": qr_svg(uri)}
                if method == "POST" and parts[3] == "remove":
                    if not self.auth.remove_device(name):
                        return 404, {"error": f"no device {name}"}
                    return 200, {"push": push_quietly(self.auth)}
                if method == "POST" and parts[3] == "rename":
                    return 200, {"label": self.auth.rename_device(name, str(body.get("label") or ""))}
                if method == "POST" and parts[3] == "default":
                    return 200, {"default": self.auth.set_default_location(name, str(body.get("location", "")))}
            if len(parts) == 4 and parts[:2] == ["api", "regions"] and method == "POST" and self.cloud:
                region = parts[2]
                if region not in self.auth.regions:
                    return 404, {"error": f"region {region} is not offered"}
                if parts[3] == "up":
                    if self.control is not None:   # in the background; the page shows "starting"
                        self.control.start(region, "page")
                        return 200, {"region": region, "state": "starting"}
                    return 200, self.cloud.up(region, float(body.get("hours", 12)))
                if parts[3] == "down":
                    return 200, {"destroyed": self.cloud.down(region)}
        return 404, {"error": "not found"}


AUTOMATION_MIN_TOKEN = 32
AUTOMATION_MAX_FAILS = 10       # failed tries per source address per minute...
AUTOMATION_LOCKOUT_S = 600      # ...then 429 for ten minutes


def automation_token_from_env() -> str:
    """SATMUX_AUTOMATION_TOKEN, or "" (automation off). A short token is refused, never logged."""
    token = os.environ.get("SATMUX_AUTOMATION_TOKEN", "").strip()
    if token and len(token) < AUTOMATION_MIN_TOKEN:
        log.warning("SATMUX_AUTOMATION_TOKEN is shorter than %d characters: automation stays off", AUTOMATION_MIN_TOKEN)
        return ""
    return token


def trusted_proxies_from_env() -> list:
    """SATMUX_TRUSTED_PROXIES as networks; a bad entry is logged and skipped."""
    nets = []
    for item in os.environ.get("SATMUX_TRUSTED_PROXIES", "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            log.warning("SATMUX_TRUSTED_PROXIES: %r is not a network, skipped", item)
    return nets


def _ip(text: str):
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def client_address(peer: str, forwarded: list, trusted: list) -> str:
    """The caller's address: the TCP peer, or behind a trusted proxy the right-most entry of
    X-Forwarded-For that is not a trusted proxy (the proxy appends the caller). From any other peer
    X-Forwarded-For is ignored, so it can't be spoofed."""
    ip = _ip(peer)
    if ip is None or not any(ip in n for n in trusted):
        return peer
    entries = [e.strip() for h in forwarded for e in (h or "").split(",") if e.strip()]
    for entry in reversed(entries):
        hop = _ip(entry)
        if hop is None:
            return peer          # unreadable: count it against the proxy
        ip = hop
        if not any(hop in n for n in trusted):
            return str(hop)
    return str(ip)               # only proxies: the farthest one


class AutomationGate:
    """Bearer-token check for /api/automation/ and the per-address limit on failed tries."""

    def __init__(self, token: str, clock=time.monotonic):
        self.token, self.clock = token.encode(), clock
        self.fails: dict = {}      # address -> times of recent failures
        self.blocked: dict = {}    # address -> blocked until
        self.lock = threading.Lock()

    def is_blocked(self, addr: str) -> bool:
        with self.lock:
            until = self.blocked.get(addr)
            if until is None:
                return False
            if self.clock() < until:
                return True
            del self.blocked[addr]
            return False

    def check(self, header: str) -> bool:
        scheme, _, given = (header or "").strip().partition(" ")
        if scheme.lower() != "bearer" or not given.strip():
            return False
        return hmac.compare_digest(given.strip().encode(), self.token)

    def failed(self, addr: str) -> None:
        with self.lock:
            now = self.clock()
            recent = [t for t in self.fails.get(addr, []) if now - t < 60] + [now]
            if len(recent) >= AUTOMATION_MAX_FAILS:
                self.blocked[addr] = now + AUTOMATION_LOCKOUT_S
                self.fails.pop(addr, None)
            else:
                self.fails[addr] = recent
            if len(self.fails) > 4096:   # many addresses: forget the oldest
                for k in sorted(self.fails, key=lambda k: self.fails[k][-1])[:1024]:
                    del self.fails[k]


def automation_route(console: "Console", method: str, path: str, body: dict) -> tuple[int, dict]:
    """The automation API: server pairing, approval, state and removal only. Each call goes to the
    page's own handler, so both follow the same rules."""
    parts = path.strip("/").split("/")[2:]   # after api/automation
    if method == "GET" and parts == ["state"]:
        with console.lock:
            return 200, {"servers": console.servers(),
                         "pairing": [{k: r[k] for k in ("id", "code", "label", "name", "addr")}
                                     for r in console.auth.pending_pairings()]}
    if method == "POST" and parts == ["servers", "pair"]:
        return console.handle("POST", "/api/servers/pair", {"label": body.get("label")})
    if method == "POST" and len(parts) == 3 and parts[1] and (
            (parts[0] == "pairing" and parts[2] in ("approve", "decline"))
            or (parts[0] == "servers" and parts[2] == "remove")):
        return console.handle("POST", "/api/" + "/".join(parts), {})
    return 404, {"error": "not found"}


def serve_health(port: int, name: str, state: State, interval: int, console: "Console | None" = None) -> ThreadingHTTPServer:
    token = getattr(console, "automation_token", "") if console is not None else ""
    gate = AutomationGate(token) if token else None
    keys = getattr(console, "keys", None)   # API keys (not before setup)
    lockout = gate or AutomationGate("")    # one limit on failed tries for the token and the keys
    trusted = trusted_proxies_from_env()   # caller address behind a proxy (token and keys)

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, doc: dict):
            self._send(code, json.dumps(doc).encode(), "application/json")

        def _console_allowed(self) -> bool:
            if console is None:
                return False
            if not self.headers.get(console.user_header, "").strip():
                self._json(403, {"error": "only through the login proxy"})
                return False
            return True

        def _automation(self, method: str, path: str):
            """/api/automation/: the bearer token only, never the login header."""
            addr = client_address(self.client_address[0], self.headers.get_all("X-Forwarded-For") or [], trusted)
            if gate is None:
                return self._send(404, b"not found\n", "text/plain")
            code, doc = 0, {}
            if gate.is_blocked(addr):
                code, doc = 429, {"error": "Too many tries. Try again later."}
            elif self.headers.get(console.user_header) is not None or self.headers.get("Remote-User") is not None:
                code, doc = 403, {"error": "Not with the login header."}
            elif not gate.check(self.headers.get("Authorization", "")):
                gate.failed(addr)
                code, doc = 401, {"error": "Wrong token."}
            body: dict = {}
            if not code and method == "POST":
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = -1
                if n < 0 or n > 16384:
                    code, doc = 413, {"error": "too large"}
                else:
                    try:
                        raw = json.loads(self.rfile.read(n) or b"{}")
                        body = raw if isinstance(raw, dict) else {}
                    except ValueError:
                        code, doc = 400, {"error": "bad JSON"}
            if not code:
                try:
                    code, doc = automation_route(console, method, path, body)
                except (CloudError, DNSError, ValueError) as e:
                    code, doc = 400, {"error": str(e)}
            log.info("automation %s %s -> %d from %s", method, path, code, addr)
            extra = {"WWW-Authenticate": "Bearer"} if code == 401 else None
            return self._send(code, json.dumps(doc).encode(), "application/json", extra)

        def _read_json(self, limit: int):
            """(code, error, body) for the request body; code 0 when it is fine."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > limit:
                return 413, {"error": "too large"}, None
            try:
                raw = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return 400, {"error": "bad JSON"}, None
            return 0, {}, raw

        def _keyed(self, method: str, path: str):
            """/api/v1/ and /mcp: an API key only (Authorization: Bearer smx_…), never the login header."""
            if keys is None:
                return self._send(404, b"not found\n", "text/plain")
            if method == "GET" and path in ("/api/v1", "/api/v1/"):
                nonce = base64.b64encode(os.urandom(12)).decode()
                return self._send(200, api_reference_html().replace("__NONCE__", nonce).encode(), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": f"default-src 'none'; style-src 'nonce-{nonce}'; frame-ancestors 'none'",
                                   "X-Frame-Options": "DENY"})
            if method == "GET" and path == "/api/v1/openapi.json":
                return self._json(200, openapi_doc())
            addr, key, what = client_address(self.client_address[0], self.headers.get_all("X-Forwarded-For") or [], trusted), None, path
            code, doc, raw = 0, {}, None
            if lockout.is_blocked(addr):
                code, doc = 429, {"error": "Too many tries. Try again later."}
            elif self.headers.get(console.user_header) is not None or self.headers.get("Remote-User") is not None:
                code, doc = 403, {"error": "Not with the login header."}
            else:
                key = keys.verify(self.headers.get("Authorization", ""))
                if key is None:
                    lockout.failed(addr)
                    code, doc = 401, {"error": "Key not valid."}
            if not code and method in ("POST", "DELETE") and (path == "/mcp" or self.headers.get("Content-Length")):
                code, doc, raw = self._read_json(API_BODY_MAX)
            if not code and path == "/mcp":
                if method != "POST":
                    code, doc = 405, {"error": "Use POST."}
                else:
                    keys.touch(key["id"])
                    answer, what = mcp_handle(console, key, raw)
                    what = f"/mcp {what}"
                    log.info("API key \"%s\": POST %s -> %d from %s", key["name"], what, 200 if answer else 202, addr)
                    if answer is None:
                        return self._send(202, b"", "application/json")
                    return self._json(200, answer)
            if not code:
                keys.touch(key["id"])
                try:
                    code, doc = api_call(console, key, method, path[len("/api/v1"):], raw if isinstance(raw, dict) else {})
                except (CloudError, DNSError, ValueError) as e:
                    code, doc = 400, {"error": str(e)}
            log.info("API key %s: %s %s -> %d from %s", f'"{key["name"]}"' if key else "(none)", method, what, code, addr)
            extra = {"WWW-Authenticate": "Bearer"} if code == 401 else {"Allow": "POST"} if code == 405 else None
            return self._send(code, json.dumps(doc).encode(), "application/json", extra)

        def _is_keyed(self, path: str) -> bool:
            return path in ("/api/v1", "/mcp") or path.startswith("/api/v1/")

        def do_DELETE(self):
            path = self.path.split("?")[0]
            if self._is_keyed(path):
                return self._keyed("DELETE", path)
            return self._send(404, b"not found\n", "text/plain")

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/api/automation" or path.startswith("/api/automation/"):
                return self._automation("GET", path)
            if self._is_keyed(path):
                return self._keyed("GET", path)
            if path == "/healthz":
                snap = state.snapshot(name)
                fresh = snap["last_ok"] is not None and time.time() - snap["last_ok"] < 3 * interval + 60
                return self._send(200 if fresh else 503, (f"{'ok' if fresh else 'stale'} {VERSION}\n").encode(), "text/plain")
            if path == "/status":
                return self._json(200, state.snapshot(name))
            if console is None or not (path == "/" or path.startswith("/api/")):
                return self._send(404, b"not found\n", "text/plain")
            if not self._console_allowed():
                return None
            if path.startswith("/api/"):
                return self._api("GET", path, {})
            nonce = base64.b64encode(os.urandom(12)).decode()
            csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src data:; "
                   "connect-src 'self'; frame-ancestors 'none'")
            return self._send(200, console_html().replace("__NONCE__", nonce).encode(), "text/html; charset=utf-8",
                              {"Content-Security-Policy": csp, "X-Frame-Options": "DENY"})

        def do_POST(self):
            path = self.path.split("?")[0]
            if path == "/api/automation" or path.startswith("/api/automation/"):
                return self._automation("POST", path)
            if self._is_keyed(path):
                return self._keyed("POST", path)
            if not path.startswith("/api/"):
                return self._send(404, b"not found\n", "text/plain")
            if not self._console_allowed():
                return None
            if self.headers.get("X-Satmux") != "1":   # cross-site forms cannot set it
                return self._json(403, {"error": "missing X-Satmux header"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > 65536:   # a VPN profile is the largest body (OpenVPN: certificates inside)
                return self._json(413, {"error": "too large"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._json(400, {"error": "bad JSON"})
            return self._api("POST", path, body if isinstance(body, dict) else {})

        def _api(self, method, path, body):
            try:
                code, doc = console.handle(method, path, body)
            except (CloudError, DNSError, ValueError) as e:
                code, doc = 400, {"error": str(e)}
            self._json(code, doc)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# Settings made on the page (Settings section), kept in the data directory. They take precedence over
# the environment, so a server can be set up from the browser; the environment still works for
# setups that keep configuration in their deployment. Secrets are never sent back to the page.
SETTINGS = {
    "CF_API_TOKEN": {"secret": True}, "SATMUX_DNS_ZONE": {}, "SATMUX_DNS_NAME": {},
    "VULTR_API_KEY": {"secret": True}, "SATMUX_HOME_RELAY": {},
    "SATMUX_MAX_RELAYS": {"int": (1, 10)}, "SATMUX_MAX_HOURS": {"int": (1, 168)},
    "SATMUX_IDLE_MINUTES": {"int": (5, 240)}, "SATMUX_AUTO_REGIONS": {"bool": True},
}
SETTINGS_FILE = "settings.json"


def settings_path() -> str:
    return os.path.join(os.environ.get("SATMUX_DATA", ""), SETTINGS_FILE) if os.environ.get("SATMUX_DATA") else ""


def load_settings() -> dict:
    path = settings_path()
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        return {}
    saved = {k: str(v) for k, v in saved.items() if k in SETTINGS} if isinstance(saved, dict) else {}
    os.environ.update(saved)
    return saved


def settings_view() -> dict:
    """What the page shows: plain values, and for secrets only whether they are set and their end."""
    out = {}
    for key, kind in SETTINGS.items():
        value = os.environ.get(key, "")
        if kind.get("secret"):
            out[key] = {"set": bool(value), "hint": ("…" + value[-4:]) if len(value) >= 12 else ""}
        else:
            out[key] = {"value": value}
    out["SATMUX_AUTOMATION_TOKEN"] = {"set": bool(automation_token_from_env())}   # environment only; never its value
    return out


def save_settings(changes: dict) -> list:
    """Validates and stores changes from the page (an empty secret leaves it as it is). Returns the
    keys that changed; satmuxctl restarts to use them."""
    path = settings_path()
    if not path:
        raise CloudError("settings need SATMUX_DATA (a data directory)")
    try:
        with open(path, encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    changed = []
    for key, value in changes.items():
        kind = SETTINGS.get(key)
        if kind is None:
            raise CloudError(f"unknown setting {key}")
        value = str(value).strip()
        if kind.get("secret") and not value:
            continue
        if "int" in kind and value:
            low, high = kind["int"]
            if not value.isdigit() or not low <= int(value) <= high:
                raise CloudError(f"{key}: a number from {low} to {high}")
        if kind.get("bool"):
            value = "on" if value.lower() in ("1", "on", "yes", "true") else "off"
        if key == "SATMUX_HOME_RELAY" and value and not re.fullmatch(r"[A-Za-z0-9.\-]+:\d{1,5}", value):
            raise CloudError("home relay: host:port, e.g. 192.0.2.20:8444")
        if key in ("SATMUX_DNS_ZONE", "SATMUX_DNS_NAME") and value and not re.fullmatch(r"[A-Za-z0-9.\-]+", value):
            raise CloudError(f"{key}: a domain name")
        if os.environ.get(key, "") != value:
            saved[key] = value
            changed.append(key)
    if changed:
        fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(saved, f, indent=1)
        os.replace(path + ".new", path)
        os.environ.update({k: saved[k] for k in changed})
    return changed


# --- API keys: /api/v1/ (REST) and /mcp (assistants), by bearer key only. Keys are made and revoked
# on the page alone; satmuxctl keeps only each key's SHA-256.
API_KEY_FILE = "api-keys.json"
API_KEY_MAX = 50
API_KEY_PREFIX = "smx_"
API_KEY_RE = re.compile(r"^smx_[a-z2-7]{52}$")
API_KEY_TOUCH_S = 60            # last_used reaches the disk at most once a minute per key
API_KEY_EXPIRY = {"30d": 30 * 86400, "90d": 90 * 86400, "1y": 365 * 86400, "never": 0}
API_SCOPES = {"devices": "Devices", "servers": "Your Servers", "vpns": "VPNs", "settings": "Settings"}
API_BODY_MAX = 65536            # a VPN profile is the largest body
MCP_PROTOCOL = "2025-06-18"


def api_key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class ApiKeys:
    """api-keys.json in the data directory (0600): per key its hash, name, last 4 characters, scopes,
    created, expires and last used. Never the key."""

    def __init__(self, data_dir: str, clock=time.time):
        self.path, self.clock = os.path.join(data_dir, API_KEY_FILE), clock
        self.lock = threading.Lock()
        self.used: dict = {}       # id -> last use (memory)
        self.written: dict = {}    # id -> when last_used was last written

    def _load(self) -> list:
        try:
            with open(self.path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError):
            return []
        keys = doc.get("keys") if isinstance(doc, dict) else None
        return [k for k in keys if isinstance(k, dict) and k.get("id") and k.get("hash")] if isinstance(keys, list) else []

    def _save(self, keys: list):
        fd = os.open(self.path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"keys": keys}, f, indent=1)
        os.replace(self.path + ".new", self.path)

    def _view(self, k: dict) -> dict:
        used = max(k.get("last_used") or 0, self.used.get(k["id"], 0)) or None
        return {"id": k["id"], "name": k["name"], "last4": k["last4"], "scopes": list(k.get("scopes", [])),
                "created": k.get("created"), "expires": k.get("expires"), "last_used": used}

    def list(self) -> list:
        with self.lock:
            return [self._view(k) for k in self._load()]

    def create(self, name, scopes, expires) -> tuple[dict, str]:
        """A new key: returns its entry and the key itself, which is not kept."""
        name = clean_label(name)
        if not isinstance(scopes, list) or any(s not in API_SCOPES for s in scopes):
            raise CloudError("Choose what the key can change.")
        if expires not in API_KEY_EXPIRY:
            raise CloudError("Choose when the key expires.")
        key = API_KEY_PREFIX + base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=").lower()
        now = int(self.clock())
        entry = {"id": secrets.token_hex(6), "hash": api_key_hash(key), "name": name, "last4": key[-4:],
                 "scopes": [s for s in API_SCOPES if s in scopes], "created": now,
                 "expires": now + API_KEY_EXPIRY[expires] if API_KEY_EXPIRY[expires] else None, "last_used": None}
        with self.lock:
            keys = self._load()
            if len(keys) >= API_KEY_MAX:
                raise CloudError("Too many keys.")
            self._save(keys + [entry])
        return self._view(entry), key

    def revoke(self, kid: str) -> bool:
        with self.lock:
            keys = self._load()
            keep = [k for k in keys if k["id"] != kid]
            if len(keep) == len(keys):
                return False
            self._save(keep)
            self.used.pop(kid, None)
            self.written.pop(kid, None)
        return True

    def verify(self, header: str) -> dict | None:
        """The key an Authorization header carries, if it is one of ours and not expired."""
        scheme, _, given = (header or "").strip().partition(" ")
        given = given.strip()
        if scheme.lower() != "bearer" or not API_KEY_RE.match(given):
            return None
        digest, found = api_key_hash(given), None
        with self.lock:
            for k in self._load():
                if hmac.compare_digest(digest, str(k["hash"])):
                    found = k
        if found is None or (found.get("expires") and self.clock() >= found["expires"]):
            return None
        return found

    def touch(self, kid: str):
        now = int(self.clock())
        with self.lock:
            self.used[kid] = now
            if now - self.written.get(kid, -API_KEY_TOUCH_S) < API_KEY_TOUCH_S:
                return
            keys = self._load()
            for k in keys:
                if k["id"] == kid:
                    k["last_used"] = now
                    self._save(keys)
                    self.written[kid] = now


def _v1_state(c: "Console") -> dict:
    return c.handle("GET", "/api/state", {})[1]


def _v1_status(c, p, b):
    st = _v1_state(c)
    devs = st.get("devices", [])
    return 200, {"version": VERSION, "server_name": c.auth.base,
                 "home": {k: st["home"].get(k) for k in ("name", "last_push", "error")},
                 "health": st.get("relay_health"),
                 "devices": {"total": len(devs), "connected": sum(1 for d in devs if d.get("connected"))},
                 "servers": len(st.get("servers", [])), "vpns": len(st.get("vpns", [])),
                 "regions_on": [r["region"] for r in st.get("regions", []) if r.get("state") == "on"]}


def _v1_servers(c, p, b):
    st = _v1_state(c)
    return 200, {"servers": st.get("servers", []),
                 "pairing": [{k: r.get(k) for k in ("id", "label", "name", "addr")} for r in st.get("pairing", [])]}


def _v1_settings(c, p, b):
    view = c.handle("GET", "/api/settings", {})[1]
    return 200, {k: ({"set": bool(v.get("set"))} if "set" in v else {"value": v.get("value", "")}) for k, v in view.items()}


def _v1_link(c, p, b):
    with c.lock:
        return 200, {"name": p["device"], "link": c.auth.profile(p["device"])}


def _v1_add_device(c, p, b):
    code, doc = c.handle("POST", "/api/devices", {"label": b.get("label"), "kind": b.get("kind")})
    if code != 200:
        return code, doc
    try:
        with c.lock:
            link = c.auth.profile(doc["name"])
    except CloudError:
        link = None   # until the home relay has been reached once
    return 200, {"name": doc["name"], "label": c.auth.device_label(doc["name"]), "link": link, "push": doc.get("push")}


def _v1_remove(kind: str, key: str):
    def run(c, p, b):
        return c.handle("POST", f"/api/{kind}/{p[key]}/remove", {})
    return run


def _v1_post(path: str, fields=(), rename: dict | None = None):
    """A page action at `path` (with {param}s filled in) and the body fields it takes."""
    def run(c, p, b):
        body = {(rename or {}).get(f, f): b.get(f) for f in fields if f in b}
        return c.handle("POST", path.format(**p), body)
    return run


def _v1_vpn_add(c, p, b):
    code, doc = c.handle("POST", "/api/vpns", {k: b.get(k) for k in ("label", "conf", "server", "devices", "username", "password")})
    return code, ({"id": doc["id"], "overlaps": doc.get("overlaps", []), "push": doc.get("push")} if code == 200 else doc)


def _v1_settings_set(c, p, b):
    return c.handle("POST", "/api/settings", {k: v for k, v in b.items()})


STR = {"type": "string"}
# method, path under /api/v1, scope ("" = every key), name, body properties, required body fields, handler
API_ROUTES = [
    ("GET", "/status", "", "Status", {}, [], _v1_status),
    ("GET", "/devices", "", "Devices", {}, [], lambda c, p, b: (200, {"devices": _v1_state(c).get("devices", [])})),
    ("GET", "/servers", "", "Servers", {}, [], _v1_servers),
    ("GET", "/vpns", "", "VPNs", {}, [], lambda c, p, b: (200, {"vpns": _v1_state(c).get("vpns", [])})),
    ("GET", "/regions", "", "Regions", {}, [], lambda c, p, b: (200, {"regions": _v1_state(c).get("regions", [])})),
    ("GET", "/settings", "", "Settings", {}, [], _v1_settings),
    ("POST", "/devices", "devices", "Add Device",
     {"label": dict(STR, description="Name, e.g. Work Laptop"), "kind": dict(STR, enum=list(DEVICE_KINDS))},
     ["label"], _v1_add_device),
    ("GET", "/devices/{device}/link", "devices", "Device Link", {}, [], _v1_link),
    ("POST", "/devices/{device}/rename", "devices", "Rename Device", {"label": STR}, ["label"],
     _v1_post("/api/devices/{device}/rename", ["label"])),
    ("POST", "/devices/{device}/exit", "devices", "Set Exit", {"exit": dict(STR, enum=["auto", "home"])}, ["exit"],
     _v1_post("/api/devices/{device}/default", ["exit"], {"exit": "location"})),
    ("DELETE", "/devices/{device}", "devices", "Remove Device", {}, [], _v1_remove("devices", "device")),
    ("POST", "/servers/pair", "servers", "Add Server", {"label": dict(STR, description="Name, e.g. Cabin")}, ["label"],
     _v1_post("/api/servers/pair", ["label"])),
    ("POST", "/pairing/{request}/approve", "servers", "Approve Server", {}, [],
     _v1_post("/api/pairing/{request}/approve")),
    ("POST", "/pairing/{request}/decline", "servers", "Decline Server", {}, [],
     _v1_post("/api/pairing/{request}/decline")),
    ("POST", "/servers/{server}/rename", "servers", "Rename Server", {"label": STR}, ["label"],
     _v1_post("/api/servers/{server}/rename", ["label"])),
    ("DELETE", "/servers/{server}", "servers", "Remove Server", {}, [], _v1_remove("servers", "server")),
    ("POST", "/vpns", "vpns", "Add VPN",
     {"label": STR, "conf": dict(STR, description="WireGuard, AmneziaWG or OpenVPN profile"),
      "server": dict(STR, description="Server name"), "devices": {"type": "array", "items": STR},
      "username": STR, "password": STR}, ["label", "conf", "server"], _v1_vpn_add),
    ("POST", "/vpns/{vpn}/rename", "vpns", "Rename VPN", {"label": STR}, ["label"],
     _v1_post("/api/vpns/{vpn}/rename", ["label"])),
    ("POST", "/vpns/{vpn}/server", "vpns", "Set Server", {"server": STR}, ["server"],
     _v1_post("/api/vpns/{vpn}/server", ["server"])),
    ("POST", "/vpns/{vpn}/devices", "vpns", "Set Devices", {"devices": {"type": "array", "items": STR}}, ["devices"],
     _v1_post("/api/vpns/{vpn}/devices", ["devices"])),
    ("POST", "/vpns/{vpn}/on", "vpns", "Turn On or Off", {"on": {"type": "boolean"}}, ["on"],
     _v1_post("/api/vpns/{vpn}/on", ["on"])),
    ("POST", "/vpns/{vpn}/login", "vpns", "Set Sign-In",
     {"login": {"type": "object", "properties": {"username": STR, "password": STR}, "required": ["username", "password"]}},
     ["login"], _v1_post("/api/vpns/{vpn}/login", ["login"])),
    ("DELETE", "/vpns/{vpn}", "vpns", "Remove VPN", {}, [], _v1_remove("vpns", "vpn")),
    ("POST", "/settings", "settings", "Change Settings",
     {k: (dict(STR, writeOnly=True) if kind.get("secret") else STR) for k, kind in SETTINGS.items()}, [],
     _v1_settings_set),
]


def api_route(method: str, sub: str):
    """The route for a method and a path under /api/v1 (e.g. /devices/phone/link), and its parameters."""
    parts = [urllib.parse.unquote(x) for x in sub.strip("/").split("/")] if sub.strip("/") else []
    for route in API_ROUTES:
        if route[0] != method:
            continue
        tmpl = route[1].strip("/").split("/")
        if len(tmpl) != len(parts):
            continue
        params = {}
        for t, x in zip(tmpl, parts):
            if t.startswith("{"):
                if not x or "/" in x:
                    break
                params[t[1:-1]] = x
            elif t != x:
                break
        else:
            return route, params
    return None, {}


def api_call(console: "Console", key: dict, method: str, sub: str, body: dict) -> tuple[int, dict]:
    """One call by an API key: every key may look, only its scopes may change."""
    route, params = api_route(method, sub)
    if route is None:
        return 404, {"error": "not found"}
    scope = route[2]
    if scope and scope not in key.get("scopes", []):
        return 403, {"error": f"This key can’t change {API_SCOPES[scope]}."}
    return route[6](console, params, body if isinstance(body, dict) else {})


def _mcp_set_device_vpn(c, key, args):
    vid, device, on = args.get("vpn"), args.get("device"), args.get("on")
    if not isinstance(on, bool):
        return 400, {"error": "Choose On or Off."}
    code, doc = api_call(c, key, "GET", "/vpns", {})
    found = [v for v in doc.get("vpns", []) if v["id"] == vid]
    if not found:
        return 404, {"error": "VPN not found."}
    devices = set(found[0]["devices"]) | {device} if on else set(found[0]["devices"]) - {device}
    return api_call(c, key, "POST", f"/vpns/{urllib.parse.quote(str(vid), safe='')}/devices", {"devices": sorted(devices)})


# name, REST method and path (or a function and its scope), description
MCP_TOOLS = [
    ("get_status", "GET", "/status", "Home relay state, devices connected, servers, VPNs and regions on."),
    ("list_devices", "GET", "/devices", "Devices: name, label, type, exit (auto or home), connected, last seen."),
    ("add_device", "POST", "/devices", "Adds a device. Returns its link: open it on the device to install. "
     "Anyone with the link can connect."),
    ("device_link", "GET", "/devices/{device}/link", "A device's link: open it on the device to install. "
     "Anyone with the link can connect."),
    ("rename_device", "POST", "/devices/{device}/rename", "Renames a device."),
    ("set_device_exit", "POST", "/devices/{device}/exit", "Where a device exits: auto (nearest region) or home."),
    ("remove_device", "DELETE", "/devices/{device}", "Removes a device. Its link stops working."),
    ("list_servers", "GET", "/servers", "Your servers and new servers waiting for approval."),
    ("add_server", "POST", "/servers/pair", "Starts adding a server. Returns the install command to run on it; "
     "the code in it works for 15 minutes. The server then waits for approval (list_servers, approve_server)."),
    ("approve_server", "POST", "/pairing/{request}/approve", "Approves a server waiting for approval."),
    ("decline_server", "POST", "/pairing/{request}/decline", "Declines a server waiting for approval."),
    ("rename_server", "POST", "/servers/{server}/rename", "Renames a server."),
    ("remove_server", "DELETE", "/servers/{server}", "Removes a server. The home server can't be removed."),
    ("list_vpns", "GET", "/vpns", "VPNs on your servers: state, what they reach, the server and devices."),
    ("add_vpn", "POST", "/vpns", "Adds a VPN from a WireGuard, AmneziaWG or OpenVPN profile, to run on one of your servers."),
    ("rename_vpn", "POST", "/vpns/{vpn}/rename", "Renames a VPN."),
    ("set_vpn_server", "POST", "/vpns/{vpn}/server", "Moves a VPN to another of your servers."),
    ("set_vpn_on", "POST", "/vpns/{vpn}/on", "Turns a VPN on or off."),
    ("set_vpn_devices", "POST", "/vpns/{vpn}/devices", "Sets which devices use a VPN."),
    ("set_device_vpn", _mcp_set_device_vpn, "vpns", "Turns a VPN on or off for one device."),
    ("remove_vpn", "DELETE", "/vpns/{vpn}", "Removes a VPN."),
    ("list_regions", "GET", "/regions", "Cloud regions and whether each is on."),
    ("get_settings", "GET", "/settings", "Settings. Secret ones show only whether they are set."),
    ("change_settings", "POST", "/settings", "Changes settings. satmuxctl restarts to use them."),
]


def _route_by(method: str, path: str):
    return next(r for r in API_ROUTES if r[0] == method and r[1] == path)


def mcp_tool_defs() -> list:
    """Each tool with its scope and JSON schema: path parameters and the route's body fields."""
    out = []
    for name, a, b, desc in MCP_TOOLS:
        if callable(a):
            props = {"vpn": dict(STR, description="VPN id"), "device": dict(STR, description="Device name"),
                     "on": {"type": "boolean"}}
            out.append({"name": name, "scope": b, "description": desc,
                        "inputSchema": {"type": "object", "properties": props, "required": ["vpn", "device", "on"],
                                        "additionalProperties": False}})
            continue
        route = _route_by(a, b)
        params = re.findall(r"\{(\w+)\}", b)
        props = {p: dict(STR, description={"request": "Request id (list_servers)", "server": "Server name",
                                             "device": "Device name", "vpn": "VPN id"}[p]) for p in params}
        props.update(route[4])
        schema = {"type": "object", "properties": props, "additionalProperties": False}
        if params or route[5]:
            schema["required"] = params + route[5]
        out.append({"name": name, "scope": route[2], "description": desc, "inputSchema": schema})
    return out


def mcp_call(console: "Console", key: dict, name: str, args: dict) -> tuple[int, dict] | None:
    """Runs a tool as the REST call it mirrors; None when this key has no such tool."""
    tool = next((t for t in MCP_TOOLS if t[0] == name), None)
    scope = (tool[2] if callable(tool[1]) else _route_by(tool[1], tool[2])[2]) if tool else None
    if tool is None or (scope and scope not in key.get("scopes", [])):
        return None
    if callable(tool[1]):
        return tool[1](console, key, args)
    method, path = tool[1], tool[2]
    params = re.findall(r"\{(\w+)\}", path)
    for p in params:
        if not isinstance(args.get(p), str) or not args[p]:
            return 400, {"error": f"Missing {p}."}
    sub = re.sub(r"\{(\w+)\}", lambda m: urllib.parse.quote(args[m.group(1)], safe=""), path)
    return api_call(console, key, method, sub, {k: v for k, v in args.items() if k not in params})


def _rpc(mid, result=None, error=None) -> dict:
    out = {"jsonrpc": "2.0", "id": mid}
    out.update({"error": error} if error is not None else {"result": result})
    return out


def mcp_handle(console: "Console", key: dict, msg) -> tuple[dict | None, str]:
    """One JSON-RPC message to /mcp: the answer (None for a notification) and what to log."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        if isinstance(msg, dict) and ("result" in msg or "error" in msg) and "method" not in msg:
            return None, "response"
        return _rpc(msg.get("id") if isinstance(msg, dict) else None, error={"code": -32600, "message": "Invalid request"}), "invalid"
    method, mid = msg["method"], msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    if "id" not in msg:   # notifications (notifications/initialized and the like) need no answer
        return None, method
    if method == "initialize":
        return _rpc(mid, {"protocolVersion": MCP_PROTOCOL, "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "satmux", "version": VERSION}}), method
    if method == "ping":
        return _rpc(mid, {}), method
    if method == "tools/list":
        tools = [{k: t[k] for k in ("name", "description", "inputSchema")} for t in mcp_tool_defs()
                 if not t["scope"] or t["scope"] in key.get("scopes", [])]
        return _rpc(mid, {"tools": tools}), method
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(args, dict):
            return _rpc(mid, error={"code": -32602, "message": "Invalid params"}), method
        try:
            done = mcp_call(console, key, name, args)
        except (CloudError, DNSError, ValueError) as e:
            done = 400, {"error": str(e)}
        if done is None:
            return _rpc(mid, error={"code": -32602, "message": f"Unknown tool: {name}"}), f"{method} {name}"
        code, doc = done
        return _rpc(mid, {"content": [{"type": "text", "text": json.dumps(doc)}], "structuredContent": doc,
                          "isError": code >= 400}), f"{method} {name} {code}"
    return _rpc(mid, error={"code": -32601, "message": "Method not found"}), method


def openapi_doc() -> dict:
    """The OpenAPI 3.1 description of /api/v1/, from API_ROUTES."""
    names = {(t[1], t[2]): t[0] for t in MCP_TOOLS if not callable(t[1])}
    paths: dict = {}
    for method, path, scope, summary, props, required, _ in API_ROUTES:
        op = {"summary": summary, "operationId": names.get((method, path), summary.lower().replace(" ", "_")),
              "description": f"Needs a key that can change {API_SCOPES[scope]}." if scope else "Any key.",
              "x-satmux-scope": scope or "view",
              "responses": {"200": {"description": "Done", "content": {"application/json": {"schema": {"type": "object"}}}},
                            "400": {"$ref": "#/components/responses/Error"},
                            "401": {"$ref": "#/components/responses/Error"},
                            "403": {"$ref": "#/components/responses/Error"},
                            "404": {"$ref": "#/components/responses/Error"},
                            "429": {"$ref": "#/components/responses/Error"}}}
        params = re.findall(r"\{(\w+)\}", path)
        if params:
            op["parameters"] = [{"name": p, "in": "path", "required": True, "schema": STR} for p in params]
        if props:
            schema = {"type": "object", "properties": props}
            if required:
                schema["required"] = required
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": schema}}}
        paths.setdefault(path, {})[method.lower()] = op
    return {"openapi": "3.1.0",
            "info": {"title": "Satmux API", "version": VERSION,
                     "description": "Every key can view. Scopes: " + ", ".join(f"{k} ({v})" for k, v in API_SCOPES.items()) + "."},
            "servers": [{"url": "/api/v1"}],
            "security": [{"apiKey": []}],
            "components": {"securitySchemes": {"apiKey": {"type": "http", "scheme": "bearer", "bearerFormat": "smx_…"}},
                           "responses": {"Error": {"description": "Error", "content": {"application/json": {
                               "schema": {"type": "object", "properties": {"error": STR}}}}}}},
            "paths": paths}


def api_reference_html() -> str:
    """The reference at /api/v1/: plain HTML with the page's own styles, no script."""
    import html as h
    css = re.search(r"<style nonce=\"__NONCE__\">(.*?)</style>", console_html(), re.S).group(1)
    groups = [("", "View")] + list(API_SCOPES.items())
    tables = []
    for scope, title in groups:
        rows = "".join(f"<tr><td class=\"name\">{h.escape(summary)}</td><td><code>{method} /api/v1{h.escape(path)}</code></td></tr>"
                       for method, path, s, summary, *_ in API_ROUTES if s == scope)
        tables.append(f"<h2>{h.escape(title)}</h2><div class=\"card tablebox\"><table><tbody>{rows}</tbody></table></div>")
    tools = "".join(f"<tr><td class=\"name\">{h.escape(t['name'])}</td><td>{h.escape(API_SCOPES.get(t['scope'], 'View'))}</td></tr>"
                    for t in mcp_tool_defs())
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Satmux API</title>"
            f"<style nonce=\"__NONCE__\">{css}</style></head><body><main><div class=\"wrap\">"
            "<div class=\"top\"><h1>Satmux API</h1><a class=\"btn\" href=\"openapi.json\">OpenAPI</a></div>"
            "<h2>Authorization</h2><div class=\"card\">"
            "<div class=\"row\"><span>Header</span><code>Authorization: Bearer smx_…</code></div></div>"
            + "".join(tables)
            + "<h2>MCP Server</h2><div class=\"card\"><div class=\"row\"><span>Address</span><code>/mcp</code></div></div>"
            f"<h2>MCP Tools</h2><div class=\"card tablebox\"><table><tbody>{tools}</tbody></table></div>"
            "</div></main></body></html>")


def env_int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, default))
    except ValueError:
        raise SystemExit(f"{key} must be a number") from None


def bundles_from_env() -> dict:
    out = {}
    for key, value in os.environ.items():
        if key.startswith("SATMUX_BUNDLE_") and value.strip():
            out[key[len("SATMUX_BUNDLE_"):].lower()] = value
    return out


def make_authority() -> "Authority":
    name = os.environ.get("SATMUX_DNS_NAME", "")
    if not name:
        raise SystemExit("set SATMUX_DNS_NAME (the home relay's name; regions live under it)")
    regions = [r.strip() for r in os.environ.get("SATMUX_REGIONS", "").split(",") if r.strip()]
    bad = [r for r in regions if r not in REGIONS]
    if bad:
        raise SystemExit(f"SATMUX_REGIONS: unknown {', '.join(bad)} (have: {', '.join(sorted(REGIONS))})")
    return Authority(os.environ.get("SATMUX_DATA", "/data"), name, regions, os.environ.get("SATMUX_HOME_RELAY", ""))


def make_cloud(cf: "Cloudflare", authority: "Authority | None" = None) -> "CloudRelays":
    return CloudRelays(Vultr(os.environ.get("VULTR_API_KEY", ""), os.environ.get("SATMUX_VULTR_API", VULTR_API)), cf,
                       bundles_from_env(), os.environ.get("SATMUX_RELEASE_DIR", "/app/release"),
                       max_relays=env_int("SATMUX_MAX_RELAYS", 2), max_hours=float(os.environ.get("SATMUX_MAX_HOURS", 48)),
                       plan=os.environ.get("SATMUX_VULTR_PLAN", "vc2-1c-1gb"), authority=authority)


def make_auto(cloud: "CloudRelays", authority: "Authority") -> "AutoRegions":
    home_loc = None
    if os.environ.get("SATMUX_HOME_LOC"):   # "lat,lon" when the relay cannot look itself up
        try:
            home_loc = [float(x) for x in os.environ["SATMUX_HOME_LOC"].split(",")[:2]]
        except ValueError:
            raise SystemExit("SATMUX_HOME_LOC: latitude,longitude, e.g. 1.35,103.82") from None
    hours = min(float(os.environ.get("SATMUX_AUTO_HOURS", 3)), cloud.max_hours)
    feed = None
    if os.environ.get("SATMUX_STARLINK_FEED", starlink.FEED_URL):   # '' turns Starlink's list off
        feed = starlink.StarlinkFeed(os.environ.get("SATMUX_STARLINK_FEED", starlink.FEED_URL),
                                     os.path.join(authority.dir, "starlink-geofeed.csv"))
    return AutoRegions(cloud, authority.regions, hours=hours,
                       saving_km=float(os.environ.get("SATMUX_AUTO_SAVING_KM", 2000)), home_loc=home_loc,
                       starlink=feed)


def make_dns() -> "Cloudflare":
    token = os.environ.get("CF_API_TOKEN", "")
    zone, name = os.environ.get("SATMUX_DNS_ZONE", ""), os.environ.get("SATMUX_DNS_NAME", "")
    if not (token and zone and name):
        raise SystemExit("set CF_API_TOKEN, SATMUX_DNS_ZONE and SATMUX_DNS_NAME")
    try:
        return Cloudflare(token, zone, name, ttl=env_int("SATMUX_DNS_TTL", 60), api=os.environ.get("SATMUX_CF_API", CF_API))
    except DNSError as e:
        raise SystemExit(str(e)) from None


def cmd_device(args) -> int:
    auth = make_authority()
    try:
        if args.action == "add":
            auth.add_device(args.name)
            print(push_quietly(auth, background=False))
            print(auth.profile(args.name))
        elif args.action == "remove":
            print("removed" if auth.remove_device(args.name) else f"no device {args.name}")
            print(push_quietly(auth, background=False))
        elif args.action == "profile":
            print(auth.profile(args.name))
        else:
            for n, d in sorted(auth.devices().items()):
                print(n, time.strftime("%Y-%m-%d", time.gmtime(d["created"])))
    except CloudError as e:
        raise SystemExit(f"satmuxctl: {e}") from None
    return 0


def push_quietly(auth: "Authority", background: bool = True) -> str:
    """After a device change: the home relay now, your other servers too (in the background on the
    page, so one server out of reach does not hold it up)."""
    if auth.extra_servers():
        if background:
            threading.Thread(target=auth.push_servers, daemon=True).start()
        else:
            auth.push_servers()
    try:
        return auth.push_home()
    except CloudError as e:
        return f"home relay not updated yet ({e}); the service retries every few minutes"


def cmd_push(args) -> int:
    try:
        print(make_authority().push_home())
    except CloudError as e:
        raise SystemExit(f"satmuxctl: {e}") from None
    return 0


def cmd_admin_pubkey(args) -> int:
    sys.stdout.write(make_authority().public_key_pem())
    return 0


def relay_problems(health: dict | None) -> list[str]:
    """Plain findings from the home relay's self check (relays from 0.5.0 send it with each push)."""
    if not health:
        return []
    out = []
    tun = health.get("tun")
    if tun:
        if tun.get("ip_forward") not in (None, "1"):
            out.append("IP forwarding is off on the relay: tunnel traffic cannot leave it")
        if tun.get("nat_masquerade") is False:
            out.append("the relay's NAT rule for the tunnel is missing: tunnel traffic leaves without NAT")
        if tun.get("forward_accept") is False:
            out.append("the relay's iptables FORWARD rule for the tunnel is missing")
        if tun.get("host_fw_forward") is False:
            out.append(f"the host firewall (inet satmux_host) does not forward traffic from {tun.get('dev')}")
        if tun.get("dev_state") not in (None, "up", "unknown"):
            out.append(f"the tunnel device {tun.get('dev')} is {tun.get('dev_state')}")
        if tun.get("write_errors"):
            out.append(f"{tun['write_errors']} packet(s) could not be written into the tunnel ({tun.get('last_write_error')})")
    c = health.get("counters") or {}
    if c.get("tun_packets_up") and not c.get("tun_packets_down"):
        out.append(f"{c['tun_packets_up']} packet(s) went from devices to the internet and none came back")
    return out


def push_loop(auth: "Authority", stop: threading.Event, every: int = 15, auto: "AutoRegions | None" = None,
              control: "RegionControl | None" = None):
    """Keeps the home relay's keyring current (a rebuilt relay gets its keys within minutes) and,
    with `auto`, starts the region nearest a far-away exit point the relay reports."""
    last, last_problems, last_health_log, last_servers = None, None, 0.0, {}
    while not stop.is_set():
        if auth.home_addr:
            try:
                msg = auth.push_home()
                if msg != last:
                    log.info("keyring: %s", msg)
                last = msg
            except CloudError as e:
                log.warning("keyring push failed: %s", e)
                last = None
        servers = auth.push_servers()   # each server on its own: one failing never stops the rest
        for name, msg in servers.items():
            if msg != last_servers.get(name):
                (log.warning if msg.startswith("failed") else log.info)("server %s: %s", name, msg)
        last_servers = servers
        health = (auth.last_report or {}).get("health")
        if health:
            problems = relay_problems(health)
            c = health.get("counters") or {}
            summary = ("; ".join(problems) or "ok") + (
                f" (carriers {health.get('carriers', 0)}, tunnel packets up {c.get('tun_packets_up', 0)}"
                f" / down {c.get('tun_packets_down', 0)})")
            if problems != last_problems or time.monotonic() - last_health_log > 1800:
                (log.warning if problems else log.info)("relay health: %s", summary)
                last_problems, last_health_log = problems, time.monotonic()
        if auto is not None:
            try:
                for line in auto.consider(auth.last_report):
                    log.info("auto region: %s", line)
            except (CloudError, DNSError) as e:
                log.warning("auto region check failed: %s", e)
        if control is not None:
            try:
                control.tick()
            except Exception as e:   # keep the loop (and the keyring pushes) going
                log.warning("region check failed: %s", e)
        stop.wait(every)


def cmd_relay(args) -> int:
    cloud = make_cloud(make_dns(), make_authority() if os.environ.get("SATMUX_DATA") else None)
    try:
        if args.action == "up":
            print(json.dumps(cloud.up(args.region, args.hours)))
        elif args.action == "down":
            print("destroyed" if cloud.down(args.region) else "not running (DNS name removed)")
        elif args.action == "reap":
            print(json.dumps(cloud.reap()))
        else:
            print(json.dumps(cloud.status(), indent=1))
    except (CloudError, DNSError) as e:
        raise SystemExit(f"satmuxctl: {e}") from None
    return 0


def reaper_loop(cloud: "CloudRelays", stop: threading.Event, every: int = 300):
    while not stop.is_set():
        try:
            gone = cloud.reap()
            if gone:
                log.info("reaper: destroyed expired cloud relays %s", ", ".join(gone))
        except (CloudError, DNSError) as e:
            log.warning("reaper failed: %s", e)
        stop.wait(every)


class SetupConsole:
    """Before the DNS settings exist: the page shows Settings only, so a new server is set up from the
    browser. Saving restarts satmuxctl, which then starts properly."""

    def __init__(self, user_header: str, missing: list):
        self.user_header, self.missing = user_header, missing

    def handle(self, method: str, path: str, body: dict) -> tuple[int, dict]:
        parts = path.strip("/").split("/")
        if method == "GET" and parts == ["api", "state"]:
            return 200, {"setup": True, "missing": self.missing}
        if method == "GET" and parts == ["api", "settings"]:
            return 200, settings_view()
        if method == "POST" and parts == ["api", "settings"]:
            changed = save_settings(body)
            if changed:
                threading.Timer(1.0, lambda: os._exit(0)).start()
            return 200, {"changed": changed, "restarting": bool(changed)}
        return 404, {"error": "finish setup first"}


def setup_mode(missing: list) -> int:
    port = env_int("SATMUX_HEALTH_PORT", 8080)
    if not (port and os.environ.get("SATMUX_DATA")):
        raise SystemExit(f"set {', '.join(missing)} (or SATMUX_DATA, to set them up on the page)")
    log.info("satmuxctl %s: setup needed (%s); open the page to finish", VERSION, ", ".join(missing))
    state = State()
    state.last_ok = time.time()   # healthy while waiting for setup
    serve_health(port, "", state, 10 ** 6, SetupConsole(os.environ.get("SATMUX_UI_USER_HEADER", "Remote-User"), missing))
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    stop.wait()
    return 0


def cmd_ddns(args) -> int:
    token = os.environ.get("CF_API_TOKEN", "")
    zone, name = os.environ.get("SATMUX_DNS_ZONE", ""), os.environ.get("SATMUX_DNS_NAME", "")
    if not (token and zone and name):
        missing = [k for k, v in (("CF_API_TOKEN", token), ("SATMUX_DNS_ZONE", zone), ("SATMUX_DNS_NAME", name)) if not v]
        if args.once:
            raise SystemExit(f"set {', '.join(missing)}")
        return setup_mode(missing)
    interval = max(30, env_int("SATMUX_DNS_INTERVAL", 300))
    ip_urls = [u.strip() for u in os.environ.get("SATMUX_IP_URLS", ",".join(DEFAULT_IP_URLS)).split(",") if u.strip()]
    try:
        cf = Cloudflare(token, zone, name, ttl=env_int("SATMUX_DNS_TTL", 60),
                        api=os.environ.get("SATMUX_CF_API", CF_API))
    except DNSError as e:
        raise SystemExit(str(e)) from None
    state = State()
    if args.once:
        result = sync_once(cf, cf.base, ip_urls, state)
        if result != "failed":
            print(f"{cf.base} -> {state.ip} ({result})")
        return 0 if result != "failed" else 1
    port = env_int("SATMUX_HEALTH_PORT", 8080)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    log.info("satmuxctl %s: keeping %s on this connection's IPv4, every %ds", VERSION, cf.base, interval)
    authority = None
    if os.environ.get("SATMUX_DATA"):
        authority = make_authority()
        log.info("key authority: %d device(s), regions %s, home relay at %s", len(authority.devices()),
                 ",".join(authority.regions) or "none", authority.home_addr or "(not set)")
    cloud = auto = control = None
    catalog = RegionCatalog(os.environ.get("SATMUX_VULTR_API", VULTR_API),
                            os.path.join(os.environ["SATMUX_DATA"], "vultr-regions.json") if os.environ.get("SATMUX_DATA") else "")

    def catalog_loop():   # refresh() itself fetches at most once a day
        while not stop.is_set():
            catalog.refresh()
            if auto is not None and auto.starlink is not None and auto.starlink.refresh():
                log.info("starlink geofeed: %d ranges", len(auto.starlink))
            stop.wait(3600)
    if os.environ.get("VULTR_API_KEY"):
        cloud = make_cloud(cf, authority)

        def admin_from() -> str:   # region relays accept pushes from this connection's address only
            if not state.ip:
                raise CloudError("public IP not known yet")
            return f"{state.ip}/32"
        cloud.admin_from = admin_from
        log.info("cloud relays on: limit %d at once, %g h each", cloud.max_relays, cloud.max_hours)
        threading.Thread(target=reaper_loop, args=(cloud, stop), daemon=True).start()
        if authority and os.environ.get("SATMUX_AUTO_REGIONS", "off").lower() in ("1", "on", "yes", "true"):
            auto = make_auto(cloud, authority)
            log.info("auto regions on: start the nearest of %s when traffic exits %g km or more closer to it "
                     "than to home, for %g h", ",".join(auto.regions), auto.saving_km, auto.hours)
    threading.Thread(target=catalog_loop, daemon=True).start()
    if cloud and authority:
        control = RegionControl(authority, cloud, idle_s=60 * float(os.environ.get("SATMUX_IDLE_MINUTES", 15)), auto=auto)
        log.info("regions on request: offered %s; a region stops %g minutes after its last device leaves",
                 ",".join(authority.regions), control.idle_s / 60)
    if authority:
        authority.dns = cf   # A records for your servers named under the base
        home = bool(authority.home_addr)   # regions follow the home relay's reports
        threading.Thread(target=push_loop, args=(authority, stop),
                         kwargs={"auto": auto if home else None, "control": control if home else None,
                                 "every": max(5, env_int("SATMUX_PUSH_INTERVAL", 15))},
                         daemon=True).start()
    if port:
        console = Console(authority, cloud, os.environ.get("SATMUX_UI_USER_HEADER", "Remote-User"), auto,
                          control, automation_token_from_env()) if authority else None
        if console is not None and console.automation_token:
            log.info("automation API on: /api/automation/ (bearer token)")
        serve_health(port, cf.base, state, interval, console)
    while not stop.is_set():
        failed = sync_once(cf, cf.base, ip_urls, state) == "failed"
        stop.wait(min(60, interval) if failed else interval)
    return 0


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    ap = argparse.ArgumentParser(prog="satmuxctl", description=__doc__.split("\n")[0])
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("ddns", help="keep the relay's DNS name on this connection's public IPv4")
    d.add_argument("--once", action="store_true", help="one check, then exit (status 1 on failure)")
    d.set_defaults(fn=cmd_ddns)
    r = sub.add_parser("relay", help="cloud relays: up <region> [--hours N] | down <region> | list | reap")
    r.add_argument("action", choices=["up", "down", "list", "reap"])
    r.add_argument("region", nargs="?", default="")
    r.add_argument("--hours", type=float, default=12, help="lifetime of a new relay (the reaper destroys it after)")
    r.set_defaults(fn=cmd_relay)
    dv = sub.add_parser("device", help="device keys: add <name> | remove <name> | profile <name> | list")
    dv.add_argument("action", choices=["add", "remove", "profile", "list"])
    dv.add_argument("name", nargs="?", default="")
    dv.set_defaults(fn=cmd_device)
    sub.add_parser("push", help="send the home relay its keyring now").set_defaults(fn=cmd_push)
    sub.add_parser("admin-pubkey", help="print the public key relays trust for keyring pushes").set_defaults(fn=cmd_admin_pubkey)
    args = ap.parse_args(argv)
    load_settings()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
