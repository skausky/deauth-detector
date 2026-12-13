"""Where alerts go: console, JSON lines (for a SIEM), and an optional webhook."""

from __future__ import annotations

import json
import queue
import sys
import threading
import urllib.request
from datetime import datetime, timezone
from typing import Optional

from .detector import MITRE, Alert
from .frames import MgmtFrame

SEVERITY_NUM = {"low": 21, "medium": 47, "high": 73}
COLORS = {"low": "\033[36m", "medium": "\033[33m", "high": "\033[31m"}


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds")


def alert_to_doc(a: Alert, sensor: str) -> dict:
    """ECS-style document, so it drops into Elastic (or Splunk) without a parser."""
    return {
        "@timestamp": iso(a.ts),
        "message": a.message,
        "event": {
            "kind": "alert",
            "category": ["network", "intrusion_detection"],
            "type": ["denied"] if a.rule != "RECONNECT_CYCLE" else ["connection"],
            "module": "deauthdetect",
            "severity": SEVERITY_NUM[a.severity],
        },
        "rule": {"name": a.rule},
        "log": {"level": a.severity},
        "observer": {"name": sensor, "type": "wids"},
        "threat": {"framework": "MITRE ATT&CK",
                   "technique": {"id": MITRE["id"], "name": MITRE["name"]}},
        "wifi": {
            "bssid": a.bssid, "ssid": a.ssid, "channel": a.channel,
            "src": a.src, "dst": a.dst, "count": a.count, **a.details,
        },
    }


def frame_to_doc(f: MgmtFrame, sensor: str) -> dict:
    """Raw telemetry for every deauth/disassoc seen, for SIEM-side rules and hunting."""
    return {
        "@timestamp": iso(f.ts),
        "event": {"kind": "event", "category": ["network"], "module": "deauthdetect",
                  "action": f.kind},
        "observer": {"name": sensor, "type": "wids"},
        "wifi": {
            "bssid": f.bssid, "src": f.src, "dst": f.dst, "reason": f.reason,
            "seq": f.seq, "rssi": f.rssi, "channel": f.channel,
            "protected": f.protected, "has_mmie": f.has_mmie,
            "broadcast": f.is_broadcast,
        },
    }


class Console:
    def __init__(self, stream=sys.stdout):
        self.stream = stream
        self.color = stream.isatty()

    def __call__(self, a: Alert) -> None:
        sev = a.severity.upper()
        if self.color:
            sev = f"{COLORS[a.severity]}{sev}\033[0m"
        when = datetime.fromtimestamp(a.ts).strftime("%H:%M:%S")
        ssid = f" ({a.ssid})" if a.ssid else ""
        print(f"[{when}] {sev:<6} {a.rule:<16} {a.bssid}{ssid}  {a.message}",
              file=self.stream, flush=True)


class JsonLines:
    def __init__(self, path: str):
        self.fh = open(path, "a", encoding="utf-8")

    def write(self, doc: dict) -> None:
        self.fh.write(json.dumps(doc, default=str) + "\n")
        self.fh.flush()

    def close(self) -> None:
        self.fh.close()


class Webhook:
    """POSTs alerts as JSON from a background thread so capture never blocks."""

    def __init__(self, url: str, timeout: float = 5.0):
        self.url, self.timeout = url, timeout
        self.q: "queue.Queue[Optional[dict]]" = queue.Queue(maxsize=1000)
        self.dropped = 0
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def send(self, doc: dict) -> None:
        try:
            self.q.put_nowait(doc)
        except queue.Full:
            self.dropped += 1

    def _run(self) -> None:
        while (doc := self.q.get()) is not None:
            body = json.dumps({"text": doc["message"], "alert": doc}, default=str).encode()
            req = urllib.request.Request(self.url, data=body,
                                         headers={"Content-Type": "application/json"})
            try:
                urllib.request.urlopen(req, timeout=self.timeout).close()
            except OSError as e:
                print(f"webhook error: {e}", file=sys.stderr)

    def close(self) -> None:
        self.q.put(None)
        self.t.join(timeout=self.timeout + 1)
