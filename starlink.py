"""Where Starlink traffic reaches the internet, from Starlink's published geofeed.

On a flight with Starlink the plane's traffic leaves the satellite network at a point of presence
(PoP) and gets a public address from that PoP's ranges. The PoP changes a few times per flight.
Starlink publishes its ranges with their locations (RFC 8805 geofeed, one CSV line per prefix:
`prefix,country,region,city,postal`), e.g. `98.97.0.0/24,US,US-TX,Dallas,`. The feed has city
names, no coordinates; PoP cities get theirs from POP_LOC below.

Python 3.9+ standard library only. Used by satmuxctl (automatic regions)."""
from __future__ import annotations

import bisect
import ipaddress
import os
import time
import urllib.request

FEED_URL = "https://geoip.starlinkisp.net/feed.csv"
MAX_FEED_BYTES = 8 << 20

# Cities where Starlink has points of presence or ground station hubs, and other large cities its
# feed names often. (city, country) -> (lat, lon). A city not listed keeps the IP-location estimate.
POP_LOC = {
    ("Ashburn", "US"): (39.04, -77.49), ("Atlanta", "US"): (33.75, -84.39), ("Chicago", "US"): (41.88, -87.63),
    ("Dallas", "US"): (32.78, -96.80), ("Denver", "US"): (39.74, -104.99), ("Los Angeles", "US"): (34.05, -118.24),
    ("Miami", "US"): (25.76, -80.19), ("New York", "US"): (40.71, -74.01), ("New York City", "US"): (40.71, -74.01),
    ("Phoenix", "US"): (33.45, -112.07), ("San Jose", "US"): (37.34, -121.89), ("Seattle", "US"): (47.61, -122.33),
    ("Salt Lake City", "US"): (40.76, -111.89), ("Kansas City", "US"): (39.10, -94.58),
    ("Minneapolis", "US"): (44.98, -93.27), ("Portland", "US"): (45.52, -122.68), ("Anchorage", "US"): (61.22, -149.90),
    ("Honolulu", "US"): (21.31, -157.86), ("Hagatna", "GU"): (13.48, 144.75), ("San Juan", "PR"): (18.47, -66.11),
    ("Toronto", "CA"): (43.65, -79.38), ("Montreal", "CA"): (45.50, -73.57), ("Vancouver", "CA"): (49.28, -123.12),
    ("Calgary", "CA"): (51.05, -114.07), ("Mexico City", "MX"): (19.43, -99.13), ("Queretaro", "MX"): (20.59, -100.39),
    ("Bogota", "CO"): (4.71, -74.07), ("Lima", "PE"): (-12.05, -77.04), ("Santiago", "CL"): (-33.45, -70.67),
    ("Buenos Aires", "AR"): (-34.60, -58.38), ("Sao Paulo", "BR"): (-23.55, -46.63), ("Fortaleza", "BR"): (-3.73, -38.53),
    ("Rio de Janeiro", "BR"): (-22.91, -43.17), ("London", "GB"): (51.51, -0.13), ("Frankfurt", "DE"): (50.11, 8.68),
    ("Berlin", "DE"): (52.52, 13.40), ("Paris", "FR"): (48.86, 2.35), ("Madrid", "ES"): (40.42, -3.70),
    ("Milan", "IT"): (45.46, 9.19), ("Warsaw", "PL"): (52.23, 21.01), ("Sofia", "BG"): (42.70, 23.32),
    ("Stockholm", "SE"): (59.33, 18.07), ("Oslo", "NO"): (59.91, 10.75), ("Budapest", "HU"): (47.50, 19.04),
    ("Athens", "GR"): (37.98, 23.73), ("Kyiv", "UA"): (50.45, 30.52), ("Istanbul", "TR"): (41.01, 28.98),
    ("Lagos", "NG"): (6.52, 3.38), ("Nairobi", "KE"): (-1.29, 36.82), ("Johannesburg", "ZA"): (-26.20, 28.05),
    ("Doha", "QA"): (25.29, 51.53), ("Dubai", "AE"): (25.20, 55.27), ("Mumbai", "IN"): (19.08, 72.88),
    ("Delhi", "IN"): (28.61, 77.21), ("Singapore", "SG"): (1.35, 103.82), ("Kuala Lumpur", "MY"): (3.14, 101.69),
    ("Jakarta", "ID"): (-6.21, 106.85), ("Manila", "PH"): (14.60, 120.98), ("Tokyo", "JP"): (35.68, 139.69),
    ("Seoul", "KR"): (37.57, 126.98), ("Sydney", "AU"): (-33.87, 151.21), ("Melbourne", "AU"): (-37.81, 144.96),
    ("Brisbane", "AU"): (-27.47, 153.03), ("Perth", "AU"): (-31.95, 115.86), ("Auckland", "NZ"): (-36.85, 174.76),
}


def parse(text: str) -> dict:
    """Geofeed CSV -> {4: ranges, 6: ranges}, each sorted by start: (start, end, country, region, city).
    Comments, blank lines and malformed lines are skipped."""
    out: dict = {4: [], 6: []}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        cols = [c.strip() for c in line.split(",")]
        try:
            net = ipaddress.ip_network(cols[0], strict=False)
        except ValueError:
            continue
        cols += [""] * (5 - len(cols))
        out[net.version].append((int(net.network_address), int(net.broadcast_address), cols[1], cols[2], cols[3]))
    for v in out:
        out[v].sort()
    return out


class StarlinkFeed:
    """Starlink's geofeed, fetched at start and then daily, cached on disk so a restart without
    internet still knows the last one."""

    def __init__(self, url: str = FEED_URL, cache: str = "", every: float = 86400, fetch=None, clock=time.time):
        self.url, self.cache, self.every, self.clock = url, cache, every, clock
        self.fetch = fetch or self._get
        self.fetched: float | None = None
        self.ranges: dict = {4: [], 6: []}
        self._starts: dict = {4: [], 6: []}
        if cache and os.path.exists(cache):
            try:
                with open(cache, encoding="utf-8") as f:
                    self._load(f.read())
            except (OSError, ValueError):
                pass

    @staticmethod
    def _get(url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "satmuxctl"})
        with urllib.request.urlopen(req, timeout=30) as r:
            if r.status != 200:
                raise OSError(f"geofeed answered {r.status}")
            return r.read(MAX_FEED_BYTES).decode("utf-8", errors="replace")

    def _load(self, text: str) -> int:
        ranges = parse(text)
        n = len(ranges[4]) + len(ranges[6])
        if n:
            self.ranges = ranges
            self._starts = {v: [r[0] for r in ranges[v]] for v in ranges}
        return n

    def __len__(self) -> int:
        return len(self.ranges[4]) + len(self.ranges[6])

    def refresh(self) -> bool:
        """Fetches the feed when the last fetch is a day old; keeps what it has on any failure."""
        if self.fetched is not None and self.clock() - self.fetched < self.every:
            return False
        try:
            text = self.fetch(self.url)
        except Exception:   # network, HTTP: keep what we have, try again next time
            return False
        if not self._load(text or ""):
            return False
        self.fetched = self.clock()
        if self.cache:
            try:
                fd = os.open(self.cache + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text)
                os.replace(self.cache + ".new", self.cache)
            except OSError:
                pass
        return True

    def lookup(self, addr: str) -> dict | None:
        """The feed's entry for an address or a network (its first address), the most specific one:
        {"city", "region", "country", "loc"}; loc is None for a city without known coordinates.
        None when the address is not Starlink's."""
        try:
            net = ipaddress.ip_network(addr, strict=False)
        except ValueError:
            return None
        v, n, last = net.version, int(net.network_address), int(net.broadcast_address)
        ranges, starts = self.ranges[v], self._starts[v]
        best = None
        i = bisect.bisect_right(starts, n) - 1
        # Entries do not overlap in practice; look back a little in case one is nested in another.
        for j in range(i, max(-1, i - 64), -1):
            start, end, country, region, city = ranges[j]
            if start <= n <= end and (best is None or end - start < best[1] - best[0]):
                best = ranges[j]
        if best is None:
            # A network (relays report /24s) holding smaller entries: theirs, when they agree.
            inside = ranges[bisect.bisect_left(starts, n):bisect.bisect_right(starts, last)]
            if not inside or len({(r[2], r[4]) for r in inside}) != 1:
                return None
            best = inside[0]
        _, _, country, region, city = best
        loc = POP_LOC.get((city, country))
        return {"city": city or None, "region": region or None, "country": country or None,
                "loc": list(loc) if loc else None}
