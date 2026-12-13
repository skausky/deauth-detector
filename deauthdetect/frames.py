"""Turn raw 802.11 packets into small, library-independent records.

The detector never touches scapy objects directly: everything it needs is
copied into a MgmtFrame here. That keeps detection logic testable without a
radio, a pcap or scapy installed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

BROADCAST = "ff:ff:ff:ff:ff:ff"

# 802.11 management frame subtypes we care about.
SUBTYPES = {
    0: "assoc_req",
    2: "reassoc_req",
    5: "probe_resp",
    8: "beacon",
    10: "disassoc",
    11: "auth",
    12: "deauth",
}

# IEEE 802.11-2020 Table 9-49, the codes seen most often in the wild.
REASON_CODES = {
    1: "unspecified",
    2: "previous authentication no longer valid",
    3: "station is leaving",
    4: "inactivity",
    5: "AP unable to handle all associated stations",
    6: "class 2 frame from nonauthenticated station",
    7: "class 3 frame from nonassociated station",
    8: "station is leaving BSS",
    15: "4-way handshake timeout",
}

ELT_SSID = 0
ELT_DS_PARAMS = 3
ELT_RSN = 48
ELT_MMIE = 76  # Management MIC element (BIP), carried by protected broadcast deauths


@dataclass
class MgmtFrame:
    ts: float
    kind: str                 # one of SUBTYPES values
    dst: str                  # addr1
    src: str                  # addr2 (transmitter as claimed in the header)
    bssid: str                # addr3
    seq: Optional[int] = None
    rssi: Optional[int] = None
    channel: Optional[int] = None
    reason: Optional[int] = None
    protected: bool = False   # Protected Frame bit in Frame Control
    has_mmie: bool = False    # body ends in a Management MIC element
    ssid: Optional[str] = None
    mfpc: bool = False        # RSN capabilities: MFP capable
    mfpr: bool = False        # RSN capabilities: MFP required

    @property
    def is_kick(self) -> bool:
        return self.kind in ("deauth", "disassoc")

    @property
    def is_broadcast(self) -> bool:
        return self.dst == BROADCAST


def parse_rsn_caps(info: bytes) -> tuple[bool, bool]:
    """Return (mfp_capable, mfp_required) from the body of an RSN element."""
    try:
        i = 2 + 4                                   # version, group cipher
        n = int.from_bytes(info[i:i + 2], "little")
        i += 2 + 4 * n                              # pairwise suites
        n = int.from_bytes(info[i:i + 2], "little")
        i += 2 + 4 * n                              # AKM suites
        if len(info) < i + 2:
            return False, False
        caps = int.from_bytes(info[i:i + 2], "little")
    except (IndexError, ValueError):
        return False, False
    return bool(caps & 0x0080), bool(caps & 0x0040)


def ends_with_mmie(body: bytes) -> bool:
    """True if a management frame body ends in an MMIE (BIP-CMAC-128 or GMAC-256)."""
    for length in (16, 24):
        start = len(body) - (length + 2)
        if start >= 0 and body[start] == ELT_MMIE and body[start + 1] == length:
            return True
    return False


def freq_to_channel(freq: Optional[int]) -> Optional[int]:
    if not freq:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def from_scapy(pkt) -> Optional[MgmtFrame]:
    """Build a MgmtFrame from a scapy packet, or None if it isn't one we track."""
    from scapy.layers.dot11 import Dot11, Dot11Elt, RadioTap

    if not pkt.haslayer(Dot11):
        return None
    dot = pkt[Dot11]
    if dot.type != 0 or dot.subtype not in SUBTYPES:
        return None

    kind = SUBTYPES[dot.subtype]
    frame = MgmtFrame(
        ts=float(pkt.time),
        kind=kind,
        dst=(dot.addr1 or "").lower(),
        src=(dot.addr2 or "").lower(),
        bssid=(dot.addr3 or "").lower(),
        seq=(dot.SC >> 4) if dot.SC is not None else None,
        protected=bool(int(dot.FCfield) & 0x40),
    )

    if pkt.haslayer(RadioTap):
        rt = pkt[RadioTap]
        sig = getattr(rt, "dBm_AntSignal", None)
        if sig is not None:
            frame.rssi = int(sig)
        frame.channel = freq_to_channel(getattr(rt, "ChannelFrequency", None))

    body_layer = dot.payload
    if kind in ("deauth", "disassoc"):
        frame.reason = getattr(body_layer, "reason", None)
        frame.has_mmie = ends_with_mmie(bytes(body_layer)[2:])
        return frame

    if kind in ("beacon", "probe_resp"):
        layer = body_layer.payload
        while isinstance(layer, Dot11Elt):
            info = bytes(layer)[2:2 + (layer.len or 0)]
            if layer.ID == ELT_SSID:
                frame.ssid = info.decode("utf-8", "replace")
            elif layer.ID == ELT_DS_PARAMS and info:
                frame.channel = info[0]
            elif layer.ID == ELT_RSN:
                frame.mfpc, frame.mfpr = parse_rsn_caps(info)
            layer = layer.payload
    return frame
