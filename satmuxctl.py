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
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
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


def profile_uri(host: str, port: int, key_hex: str, pin_hex: str, name: str, alt_ports=(), relays=()) -> str:
    """Same format as satmux.py make_profile_uri(..., proto=5, kd=True)."""
    h = f"[{host}]" if ":" in host else host
    q = [("pin", pin_hex), ("name", name), ("proto", "5")]
    alt = [p for p in alt_ports if p != port]
    if alt:
        q.append(("alt", ",".join(str(p) for p in alt)))
    q.append(("kd", "1"))
    for r_host, r_port, r_pin in relays:
        q.append(("relay", f"{r_host}:{r_port}~{r_pin}"))
    return f"satmux://{key_hex}@{h}:{port}?{urllib.parse.urlencode(q, safe=':[]~,')}"


class Authority:
    """Device keys, the push signing key and region certificates, in one private directory.
    Relays only ever get keys derived for their own name."""

    def __init__(self, data_dir: str, base: str, regions=(), home_addr: str = "", clock=time.time):
        self.dir, self.base, self.clock = data_dir, base.lower().rstrip("."), clock
        self._env_regions = [r for r in regions if r]
        self.home_addr = home_addr   # host:port the controller reaches the home relay on (on your network)
        self.last_push: float | None = None
        self.last_error: str | None = None
        self.last_report: dict | None = None   # what the home relay answered to the last push (exit points)
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.signing_key = os.path.join(self.dir, "admin.key")
        if not os.path.exists(self.signing_key):
            openssl("genpkey", "-algorithm", "ed25519", "-out", self.signing_key)
            os.chmod(self.signing_key, 0o600)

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
    def add_device(self, name: str, kind: str = ""):
        if not DEVICE_RE.match(name):
            raise CloudError("Device names can use letters, numbers, dots, dashes and underscores (no spaces), up to 40.")
        devs = self.devices()
        if name in devs:
            raise CloudError(f"device {name} exists (remove it first to issue a new key)")
        devs[name] = {"key": os.urandom(32).hex(), "created": int(self.clock())}
        if kind in DEVICE_KINDS:   # only for the page: which set-up steps to show
            devs[name]["kind"] = kind
        self._save("devices.json", devs)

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
        return profile_uri(self.base, port, dev["key"], home["pin"], name, alt_ports=alt, relays=relays)

    # --- pushing the home relay's keyring
    def _sign(self, msg: bytes) -> str:
        import tempfile
        with tempfile.NamedTemporaryFile(dir=self.dir) as m:
            m.write(msg)
            m.flush()
            return openssl("pkeyutl", "-sign", "-inkey", self.signing_key, "-rawin", "-in", m.name).hex()

    def signed_push(self, relay_name: str, keyring: str, regions: dict | None = None) -> dict:
        serial = int(self.clock() * 1000)   # milliseconds: always newer, even after losing this directory
        doc = {"relay": relay_name, "serial": serial, "issued": int(self.clock()), "keyring": keyring}
        body = {k: doc[k] for k in ("relay", "serial", "issued", "keyring")}
        doc["sig"] = self._sign(ADMIN_LABEL + json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
        if regions is not None:   # relays from 0.6 hand it to devices; older ones ignore it
            doc["regions"] = regions
            doc["regions_sig"] = self._sign(REGIONS_LABEL + json.dumps(
                {"relay": relay_name, "serial": serial, "regions": regions}, sort_keys=True, separators=(",", ":")).encode())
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
        report, pin = self.push_to(host, int(port), self.base, home.get("pin"), regions)
        self.last_report = report
        if report is not None and isinstance(report.get("wants"), list) and self.on_wants:
            self.on_wants(report["wants"])
        if not home.get("pin"):
            home["pin"] = pin
            self._save("home.json", home)
        return f"pushed {len(self.devices())} device key(s) to {self.base}"

    # set by the region controller: () -> the regions document, and wants -> None
    regions_doc = None
    on_wants = None

    def push_to(self, host: str, port: int, relay_name: str, pin: str | None, regions: dict | None = None):
        """One signed keyring push. Returns (the relay's report or None, its certificate pin). Refuses
        a relay whose certificate does not match `pin` (when given)."""
        doc = json.dumps(self.signed_push(relay_name, self.keyring_for(relay_name), regions)).encode()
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
                                     "refusing to push; if the relay's certificate was rotated, clear home.json")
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
                 auto: "AutoRegions | None" = None, control: "RegionControl | None" = None):
        self.auth, self.cloud, self.user_header, self.auto, self.control = authority, cloud, user_header, auto, control
        self.lock = threading.Lock()

    def state(self) -> dict:
        running = {r["region"]: r for r in self.cloud.status()} if self.cloud else {}
        regions = [{"region": r, "name": self.auth.region_name(r), "running": r in running,
                    "ip": running.get(r, {}).get("ip"), "expires": running.get(r, {}).get("expires"),
                    "city": REGION_INFO.get(r, {}).get("city"), "country": REGION_INFO.get(r, {}).get("country"),
                    "state": self.control.state(r, running) if self.control else ("on" if r in running else "off"),
                    "carriers": self.control.carriers.get(r) if self.control else None}
                   for r in self.auth.regions]
        return {"devices": [{"name": n, "created": d["created"], "default": self.auth.default_location(n),
                             "kind": d.get("kind", "")}
                            for n, d in sorted(self.auth.devices().items())],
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
            if method == "POST" and parts == ["api", "devices"]:
                self.auth.add_device(str(body.get("name", "")), str(body.get("kind", "")))
                return 200, {"push": push_quietly(self.auth)}
            if len(parts) == 4 and parts[:2] == ["api", "devices"]:
                name = parts[2]
                if method == "GET" and parts[3] == "profile":
                    uri = self.auth.profile(name)
                    return 200, {"uri": uri, "svg": qr_svg(uri)}
                if method == "POST" and parts[3] == "remove":
                    if not self.auth.remove_device(name):
                        return 404, {"error": f"no device {name}"}
                    return 200, {"push": push_quietly(self.auth)}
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


def serve_health(port: int, name: str, state: State, interval: int, console: "Console | None" = None) -> ThreadingHTTPServer:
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

        def do_GET(self):
            path = self.path.split("?")[0]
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
            if not path.startswith("/api/"):
                return self._send(404, b"not found\n", "text/plain")
            if not self._console_allowed():
                return None
            if self.headers.get("X-Satmux") != "1":   # cross-site forms cannot set it
                return self._json(403, {"error": "missing X-Satmux header"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4096:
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
            print(push_quietly(auth))
            print(auth.profile(args.name))
        elif args.action == "remove":
            print("removed" if auth.remove_device(args.name) else f"no device {args.name}")
            print(push_quietly(auth))
        elif args.action == "profile":
            print(auth.profile(args.name))
        else:
            for n, d in sorted(auth.devices().items()):
                print(n, time.strftime("%Y-%m-%d", time.gmtime(d["created"])))
    except CloudError as e:
        raise SystemExit(f"satmuxctl: {e}") from None
    return 0


def push_quietly(auth: "Authority") -> str:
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
    last, last_problems, last_health_log = None, None, 0.0
    while not stop.is_set():
        try:
            msg = auth.push_home()
            if msg != last:
                log.info("keyring: %s", msg)
            last = msg
        except CloudError as e:
            log.warning("keyring push failed: %s", e)
            last = None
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
    if authority and authority.home_addr:
        threading.Thread(target=push_loop, args=(authority, stop),
                         kwargs={"auto": auto, "control": control, "every": max(5, env_int("SATMUX_PUSH_INTERVAL", 15))},
                         daemon=True).start()
    if port:
        console = Console(authority, cloud, os.environ.get("SATMUX_UI_USER_HEADER", "Remote-User"), auto,
                          control) if authority else None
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
