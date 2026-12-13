"""Detection engine: stateful rules over a stream of MgmtFrames.

Rules
-----
DEAUTH_FLOOD      Too many deauth/disassoc frames for one BSSID in a short window.
BROADCAST_DEAUTH  Repeated deauths to ff:ff:ff:ff:ff:ff (kicks every client at once).
SPOOFED_DEAUTH    A deauth that the real AP could not have sent: unprotected on a
                  network that requires 802.11w, a sequence number far from the
                  AP's own counter, or a signal strength unlike the AP's beacons.
RECONNECT_CYCLE   A client that keeps getting kicked and re-authenticating.

All timing uses frame timestamps, so a pcap replay gives the same alerts as
the live capture did.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

from .frames import BROADCAST, REASON_CODES, MgmtFrame

MITRE = {"id": "T1498", "name": "Network Denial of Service"}


@dataclass
class Config:
    window: float = 10.0             # seconds, for flood and broadcast counting
    flood_threshold: int = 15        # kick frames per BSSID per window
    broadcast_threshold: int = 3     # broadcast kicks per BSSID per window
    seq_gap: int = 256               # circular distance (mod 4096) that counts as foreign
    seq_max_age: float = 2.0         # seconds a beacon sequence baseline stays valid
    rssi_delta: int = 15             # dB away from the beacon baseline
    rssi_min_samples: int = 5        # beacons needed before RSSI is trusted
    cycle_threshold: int = 3         # kick -> re-auth cycles per client
    cycle_window: float = 60.0
    reauth_within: float = 10.0      # auth must follow the kick within this many s
    cooldown: float = 30.0           # min seconds between repeat alerts for one key
    protect: set[str] = field(default_factory=set)       # only watch these BSSIDs
    protect_ssids: set[str] = field(default_factory=set) # ...or BSSIDs with these SSIDs


@dataclass
class Alert:
    ts: float
    rule: str
    severity: str
    message: str
    bssid: str
    ssid: Optional[str] = None
    src: Optional[str] = None
    dst: Optional[str] = None
    channel: Optional[int] = None
    count: int = 1
    details: dict = field(default_factory=dict)


@dataclass
class _AP:
    ssid: Optional[str] = None
    channel: Optional[int] = None
    mfpc: bool = False
    mfpr: bool = False
    seq: Optional[int] = None
    seq_ts: float = 0.0
    rssi_avg: Optional[float] = None
    rssi_n: int = 0
    stations: set = field(default_factory=set)


def seq_distance(a: int, b: int) -> int:
    d = abs(a - b) % 4096
    return min(d, 4096 - d)


class Detector:
    def __init__(self, config: Optional[Config] = None):
        self.cfg = config or Config()
        self.aps: dict[str, _AP] = defaultdict(_AP)
        self._kicks: dict[str, deque] = defaultdict(deque)        # bssid -> frames
        self._bcast: dict[str, deque] = defaultdict(deque)        # bssid -> ts
        self._pending: dict[str, float] = {}                      # sta -> kick ts
        self._cycles: dict[str, deque] = defaultdict(deque)       # sta -> cycle ts
        self._last_alert: dict[tuple, float] = {}
        self._suppressed: Counter = Counter()
        self.stats: Counter = Counter()

    # ------------------------------------------------------------------ helpers

    def _watched(self, bssid: str) -> bool:
        if not self.cfg.protect and not self.cfg.protect_ssids:
            return True
        if bssid in self.cfg.protect:
            return True
        ap = self.aps.get(bssid)
        return bool(ap and ap.ssid in self.cfg.protect_ssids)

    def _emit(self, key: tuple, alert: Alert) -> Optional[Alert]:
        last = self._last_alert.get(key)
        if last is not None and alert.ts - last < self.cfg.cooldown:
            self._suppressed[key] += 1
            return None
        self._last_alert[key] = alert.ts
        if self._suppressed[key]:
            alert.details["suppressed_since_last"] = self._suppressed.pop(key)
        ap = self.aps.get(alert.bssid)
        if ap:
            alert.ssid = alert.ssid or ap.ssid
            alert.channel = alert.channel or ap.channel
        self.stats["alerts"] += 1
        self.stats[f"alert.{alert.rule}"] += 1
        return alert

    @staticmethod
    def _expire(q: deque, now: float, window: float, key=lambda x: x):
        while q and now - key(q[0]) > window:
            q.popleft()

    # ------------------------------------------------------------------ main

    def process(self, f: MgmtFrame) -> list[Alert]:
        self.stats["frames"] += 1
        if f.kind in ("beacon", "probe_resp"):
            self._learn_ap(f)
            return []
        if f.kind in ("auth", "assoc_req", "reassoc_req"):
            return self._on_join(f)
        if f.is_kick:
            self.stats["kicks"] += 1
            if not self._watched(f.bssid):
                return []
            return self._on_kick(f)
        return []

    def _learn_ap(self, f: MgmtFrame) -> None:
        ap = self.aps[f.bssid]
        if f.ssid:
            ap.ssid = f.ssid
        ap.channel = f.channel or ap.channel
        ap.mfpc, ap.mfpr = f.mfpc, f.mfpr
        # Only frames the AP itself originates set the baselines; deauths never do,
        # or a flood of spoofed frames would become the new "normal".
        if f.src == f.bssid:
            if f.seq is not None:
                ap.seq, ap.seq_ts = f.seq, f.ts
            if f.rssi is not None and f.kind == "beacon":
                if ap.rssi_avg is None:
                    ap.rssi_avg = float(f.rssi)
                else:
                    ap.rssi_avg = 0.9 * ap.rssi_avg + 0.1 * f.rssi
                ap.rssi_n += 1

    def _on_join(self, f: MgmtFrame) -> list[Alert]:
        # Station -> AP direction only (auth frames go both ways).
        if f.src == f.bssid:
            return []
        sta = f.src
        self.aps[f.bssid].stations.add(sta)
        kicked = self._pending.pop(sta, None)
        if kicked is None or f.ts - kicked > self.cfg.reauth_within:
            return []
        cycles = self._cycles[sta]
        cycles.append(f.ts)
        self._expire(cycles, f.ts, self.cfg.cycle_window)
        if len(cycles) < self.cfg.cycle_threshold or not self._watched(f.bssid):
            return []
        alert = Alert(
            ts=f.ts, rule="RECONNECT_CYCLE", severity="medium", bssid=f.bssid,
            src=sta, count=len(cycles),
            message=(f"client {sta} was kicked and re-authenticated {len(cycles)} times "
                     f"in {self.cfg.cycle_window:.0f}s"),
            details={"window_s": self.cfg.cycle_window},
        )
        out = self._emit(("RECONNECT_CYCLE", sta), alert)
        return [out] if out else []

    def _on_kick(self, f: MgmtFrame) -> list[Alert]:
        cfg, ap = self.cfg, self.aps[f.bssid]
        alerts: list[Alert] = []

        # Who just lost their connection? Remember it for RECONNECT_CYCLE.
        if f.is_broadcast:
            for sta in ap.stations:
                self._pending[sta] = f.ts
        else:
            sta = f.dst if f.src == f.bssid else f.src
            self._pending[sta] = f.ts

        # --- spoofing indicators on this single frame
        indicators = self._spoof_indicators(f, ap)
        if indicators:
            high = "pmf_unprotected" in indicators
            alert = Alert(
                ts=f.ts, rule="SPOOFED_DEAUTH", severity="high" if high else "medium",
                bssid=f.bssid, src=f.src, dst=f.dst,
                message=f"{f.kind} claiming to be from {f.src} looks forged: "
                        + ", ".join(indicators),
                details={"indicators": indicators, "reason": f.reason,
                         "reason_text": REASON_CODES.get(f.reason, "other"),
                         "seq": f.seq, "rssi": f.rssi},
            )
            out = self._emit(("SPOOFED_DEAUTH", f.bssid, f.dst), alert)
            if out:
                alerts.append(out)

        # --- volume: all kicks for this BSSID
        q = self._kicks[f.bssid]
        q.append((f.ts, f.dst, f.reason, bool(indicators)))
        self._expire(q, f.ts, cfg.window, key=lambda x: x[0])
        if len(q) >= cfg.flood_threshold:
            targets = Counter(d for _, d, _, _ in q)
            reasons = Counter(r for _, _, r, _ in q)
            spoofed = sum(1 for *_, s in q if s)
            alert = Alert(
                ts=f.ts, rule="DEAUTH_FLOOD",
                severity="high" if spoofed else "medium",
                bssid=f.bssid, src=f.src, count=len(q),
                message=(f"{len(q)} deauth/disassoc frames for BSSID {f.bssid} "
                         f"in {cfg.window:.0f}s"),
                details={"window_s": cfg.window,
                         "top_targets": dict(targets.most_common(5)),
                         "reasons": {str(k): v for k, v in reasons.items()},
                         "frames_with_spoof_indicators": spoofed},
            )
            out = self._emit(("DEAUTH_FLOOD", f.bssid), alert)
            if out:
                alerts.append(out)

        # --- broadcast kicks
        if f.is_broadcast:
            b = self._bcast[f.bssid]
            b.append(f.ts)
            self._expire(b, f.ts, cfg.window)
            if len(b) >= cfg.broadcast_threshold:
                alert = Alert(
                    ts=f.ts, rule="BROADCAST_DEAUTH", severity="medium",
                    bssid=f.bssid, src=f.src, dst=BROADCAST, count=len(b),
                    message=(f"{len(b)} broadcast {f.kind} frames for {f.bssid} "
                             f"in {cfg.window:.0f}s: every client is being disconnected"),
                    details={"window_s": cfg.window,
                             "clients_known": len(ap.stations)},
                )
                out = self._emit(("BROADCAST_DEAUTH", f.bssid), alert)
                if out:
                    alerts.append(out)
        return alerts

    def _spoof_indicators(self, f: MgmtFrame, ap: _AP) -> list[str]:
        cfg = self.cfg
        found = []
        claims_ap = f.src == f.bssid
        if not claims_ap:
            return found

        # 802.11w required: unicast kicks must be encrypted, broadcast must carry BIP.
        if ap.mfpr:
            if f.is_broadcast and not f.has_mmie:
                found.append("pmf_unprotected")
            elif not f.is_broadcast and not f.protected:
                found.append("pmf_unprotected")

        if (f.seq is not None and ap.seq is not None
                and f.ts - ap.seq_ts <= cfg.seq_max_age
                and seq_distance(f.seq, ap.seq) > cfg.seq_gap):
            found.append(f"seq_gap({seq_distance(f.seq, ap.seq)})")

        if (f.rssi is not None and ap.rssi_avg is not None
                and ap.rssi_n >= cfg.rssi_min_samples
                and abs(f.rssi - ap.rssi_avg) > cfg.rssi_delta):
            found.append(f"rssi_mismatch({f.rssi} vs {ap.rssi_avg:.0f} dBm)")
        return found
