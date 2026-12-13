"""Generate synthetic lab captures so the detector can be tested without a radio.

    python -m deauthdetect.lab samples/

writes samples/lab_benign.pcap (normal network churn, should raise nothing)
and samples/lab_attack.pcap (the same baseline plus two attacks).

All MAC addresses are locally administered (02:...) and the SSIDs are made up.

Timeline (seconds)
------------------
 0-30  baseline: two APs beaconing, three clients join, a laptop leaves
       (deauth reason 3), the AP drops an idle camera (reason 4), it rejoins.
40-58  aireplay-style unicast attack on the camera: 4 bursts of 64 + 64
       spoofed deauths, weaker signal, attacker's own sequence numbers;
       the camera re-authenticates after each burst.
70     broadcast deauth against the WPA3 (802.11w required) AP, no BIP MIC.
"""

from __future__ import annotations

import sys
from pathlib import Path

from scapy.layers.dot11 import (Dot11, Dot11AssoReq, Dot11Auth, Dot11Beacon,
                                Dot11Deauth, Dot11Elt, RadioTap)
from scapy.utils import wrpcap

T0 = 1796083200.0           # fixed epoch so runs are reproducible
FREQ = 2437                 # channel 6

AP_MAIN = "02:00:00:aa:00:01"
AP_IOT = "02:00:00:aa:00:02"
LAPTOP = "02:00:00:cc:00:01"
CAMERA = "02:00:00:cc:00:02"
SENSOR = "02:00:00:cc:00:03"
BCAST = "ff:ff:ff:ff:ff:ff"


def rsn(akm: int, mfpc: bool, mfpr: bool) -> bytes:
    caps = (0x80 if mfpc else 0) | (0x40 if mfpr else 0)
    return (b"\x01\x00" + b"\x00\x0f\xac\x04"           # version 1, group CCMP
            + b"\x01\x00" + b"\x00\x0f\xac\x04"         # 1 pairwise: CCMP
            + b"\x01\x00" + b"\x00\x0f\xac" + bytes([akm])
            + caps.to_bytes(2, "little"))


def radiotap(rssi: int) -> RadioTap:
    return RadioTap(present="Channel+dBm_AntSignal", ChannelFrequency=FREQ,
                    ChannelFlags="2GHz+CCK", dBm_AntSignal=rssi)


def mgmt(ts, subtype, a1, a2, a3, seq, rssi, body):
    p = radiotap(rssi) / Dot11(type=0, subtype=subtype, addr1=a1, addr2=a2, addr3=a3,
                               SC=(seq % 4096) << 4) / body
    p.time = T0 + ts
    return p


class _AP:
    def __init__(self, bssid, ssid, rssi, akm, mfpc, mfpr, seq):
        self.bssid, self.ssid, self.rssi = bssid, ssid, rssi
        self.rsn = rsn(akm, mfpc, mfpr)
        self.seq = seq

    def next_seq(self):
        self.seq += 1
        return self.seq

    def beacon(self, ts):
        body = (Dot11Beacon(cap="ESS+privacy")
                / Dot11Elt(ID=0, info=self.ssid.encode())
                / Dot11Elt(ID=3, info=b"\x06")
                / Dot11Elt(ID=48, info=self.rsn))
        return mgmt(ts, 8, BCAST, self.bssid, self.bssid, self.next_seq(), self.rssi, body)

    def deauth(self, ts, sta, reason):
        return mgmt(ts, 12, sta, self.bssid, self.bssid, self.next_seq(), self.rssi,
                    Dot11Deauth(reason=reason))


def join(ts, sta, ap, rssi=-50):
    """Station authenticates then associates."""
    return [
        mgmt(ts, 11, ap.bssid, sta, ap.bssid, 10, rssi, Dot11Auth(algo=0, seqnum=1)),
        mgmt(ts + 0.002, 11, sta, ap.bssid, ap.bssid, ap.next_seq(), ap.rssi,
             Dot11Auth(algo=0, seqnum=2)),
        mgmt(ts + 0.004, 0, ap.bssid, sta, ap.bssid, 11, rssi,
             Dot11AssoReq(cap="ESS+privacy") / Dot11Elt(ID=0, info=ap.ssid.encode())),
    ]


def build(attack: bool) -> list:
    main = _AP(AP_MAIN, "HomeLab", -42, akm=2, mfpc=True, mfpr=False, seq=1500)
    iot = _AP(AP_IOT, "HomeLab-IoT", -55, akm=8, mfpc=True, mfpr=True, seq=3000)
    end = 80.0 if attack else 32.0
    events = []

    # Beacons every 102.4 ms from both APs.
    t = 0.0
    while t < end:
        events.append((t, lambda t=t: main.beacon(t)))
        events.append((t + 0.05, lambda t=t: iot.beacon(t + 0.05)))
        t += 0.1024

    # Baseline churn.
    events.append((1.0, lambda: join(1.0, LAPTOP, main)))
    events.append((2.0, lambda: join(2.0, CAMERA, main, rssi=-60)))
    events.append((3.0, lambda: join(3.0, SENSOR, iot, rssi=-65)))
    events.append((15.0, lambda: mgmt(15.0, 12, AP_MAIN, LAPTOP, AP_MAIN, 40, -50,
                                      Dot11Deauth(reason=3))))        # laptop leaves
    events.append((20.0, lambda: main.deauth(20.0, CAMERA, reason=4)))  # idle timeout
    events.append((22.0, lambda: join(22.0, CAMERA, main, rssi=-60)))

    if attack:
        attacker_seq = [0]

        def burst(ts):
            frames = []
            for i in range(64):
                for a1, a2 in ((CAMERA, AP_MAIN), (AP_MAIN, CAMERA)):
                    attacker_seq[0] += 1
                    frames.append(mgmt(ts + i * 0.002, 12, a1, a2, AP_MAIN,
                                       attacker_seq[0], -68, Dot11Deauth(reason=7)))
            return frames

        for k in range(4):
            ts = 40.0 + 6.0 * k
            events.append((ts, lambda ts=ts: burst(ts)))
            events.append((ts + 1.5, lambda ts=ts: join(ts + 1.5, CAMERA, main, rssi=-60)))

        def broadcast(ts):
            return [mgmt(ts + i * 0.01, 12, BCAST, AP_IOT, AP_IOT, 7 + i, -71,
                         Dot11Deauth(reason=7)) for i in range(32)]
        events.append((70.0, lambda: broadcast(70.0)))

    packets = []
    for _, make in sorted(events, key=lambda e: e[0]):
        out = make()
        packets.extend(out if isinstance(out, list) else [out])
    packets.sort(key=lambda p: p.time)
    return packets


def main(argv=None) -> int:
    out = Path((argv or sys.argv[1:] or ["samples"])[0])
    out.mkdir(parents=True, exist_ok=True)
    for name, attack in (("lab_benign.pcap", False), ("lab_attack.pcap", True)):
        pkts = build(attack)
        wrpcap(str(out / name), pkts, linktype=127)
        print(f"wrote {out / name} ({len(pkts)} frames)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
