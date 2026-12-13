"""End to end: build lab pcaps, write them to disk, read back, run the CLI."""

import contextlib
import io
import json
import logging
import os
import tempfile
import unittest

logging.getLogger("scapy").setLevel(logging.ERROR)

try:
    from scapy.layers.dot11 import Dot11, Dot11Deauth, RadioTap
    from scapy.utils import rdpcap, wrpcap
    HAVE_SCAPY = True
except ImportError:  # pragma: no cover
    HAVE_SCAPY = False

from deauthdetect.frames import ends_with_mmie, freq_to_channel, parse_rsn_caps


class Parsing(unittest.TestCase):
    def test_rsn_caps(self):
        from deauthdetect.lab import rsn
        self.assertEqual(parse_rsn_caps(rsn(8, True, True)), (True, True))
        self.assertEqual(parse_rsn_caps(rsn(2, True, False)), (True, False))
        self.assertEqual(parse_rsn_caps(rsn(2, False, False)), (False, False))
        self.assertEqual(parse_rsn_caps(b"\x01\x00"), (False, False))

    def test_mmie(self):
        mmie = bytes([76, 16]) + bytes(16)
        self.assertTrue(ends_with_mmie(mmie))
        self.assertTrue(ends_with_mmie(b"\x00\x01" + bytes([76, 24]) + bytes(24)))
        self.assertFalse(ends_with_mmie(b""))
        self.assertFalse(ends_with_mmie(bytes(18)))

    def test_channels(self):
        self.assertEqual(freq_to_channel(2412), 1)
        self.assertEqual(freq_to_channel(2437), 6)
        self.assertEqual(freq_to_channel(2484), 14)
        self.assertEqual(freq_to_channel(5180), 36)
        self.assertEqual(freq_to_channel(5955), 1)
        self.assertIsNone(freq_to_channel(None))


@unittest.skipUnless(HAVE_SCAPY, "scapy not installed")
class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from deauthdetect import lab
        cls.tmp = tempfile.TemporaryDirectory()
        cls.benign = os.path.join(cls.tmp.name, "benign.pcap")
        cls.attack = os.path.join(cls.tmp.name, "attack.pcap")
        wrpcap(cls.benign, lab.build(attack=False), linktype=127)
        wrpcap(cls.attack, lab.build(attack=True), linktype=127)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def cli(self, *args):
        from deauthdetect.cli import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(list(args))
        self.assertEqual(rc, 0, err.getvalue())
        return out.getvalue()

    def alerts(self, pcap, *extra):
        path = os.path.join(self.tmp.name, "alerts.jsonl")
        if os.path.exists(path):
            os.remove(path)
        self.cli("pcap", pcap, "--alerts", path, "--sensor", "test", "-q", *extra)
        with open(path) as fh:
            return [json.loads(line) for line in fh]

    def test_parse_roundtrip(self):
        from deauthdetect.frames import from_scapy
        frames = [from_scapy(p) for p in rdpcap(self.attack)]
        beacon = next(f for f in frames if f and f.kind == "beacon"
                      and f.ssid == "HomeLab-IoT")
        self.assertTrue(beacon.mfpr)
        self.assertEqual(beacon.channel, 6)
        self.assertEqual(beacon.rssi, -55)
        kick = next(f for f in frames if f and f.kind == "deauth" and f.reason == 7)
        self.assertEqual(kick.rssi, -68)
        self.assertFalse(kick.protected)

    def test_benign_capture_raises_nothing(self):
        self.assertEqual(self.alerts(self.benign), [])

    def test_attack_capture_raises_every_rule(self):
        docs = self.alerts(self.attack)
        got = {(d["rule"]["name"], d["wifi"]["ssid"]) for d in docs}
        self.assertEqual(got, {
            ("SPOOFED_DEAUTH", "HomeLab"),
            ("DEAUTH_FLOOD", "HomeLab"),
            ("RECONNECT_CYCLE", "HomeLab"),
            ("SPOOFED_DEAUTH", "HomeLab-IoT"),
            ("BROADCAST_DEAUTH", "HomeLab-IoT"),
            ("DEAUTH_FLOOD", "HomeLab-IoT"),
        })
        pmf = next(d for d in docs if d["rule"]["name"] == "SPOOFED_DEAUTH"
                   and d["wifi"]["ssid"] == "HomeLab-IoT")
        self.assertIn("pmf_unprotected", pmf["wifi"]["indicators"])
        self.assertEqual(pmf["log"]["level"], "high")
        for d in docs:
            self.assertEqual(d["event"]["kind"], "alert")
            self.assertEqual(d["threat"]["technique"]["id"], "T1498")
            self.assertEqual(d["observer"]["name"], "test")

    def test_protect_ssid_scopes_alerts(self):
        docs = self.alerts(self.attack, "--protect-ssid", "HomeLab-IoT")
        self.assertTrue(docs)
        self.assertEqual({d["wifi"]["ssid"] for d in docs}, {"HomeLab-IoT"})

    def test_events_file_has_every_kick(self):
        path = os.path.join(self.tmp.name, "events.jsonl")
        self.cli("pcap", self.attack, "--events", path, "-q")
        with open(path) as fh:
            events = [json.loads(line) for line in fh]
        self.assertEqual(len(events), 2 + 4 * 128 + 32)
        self.assertTrue(all(e["event"]["action"] == "deauth" for e in events))

    def test_mmie_from_real_bytes(self):
        from deauthdetect.frames import from_scapy
        body = Dot11Deauth(reason=7) / (bytes([76, 16]) + bytes(16))
        pkt = RadioTap() / Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff",
                                 addr2="02:00:00:aa:00:01",
                                 addr3="02:00:00:aa:00:01") / body
        f = from_scapy(RadioTap(bytes(pkt)))
        self.assertTrue(f.has_mmie)
        self.assertTrue(f.is_broadcast)


if __name__ == "__main__":
    unittest.main()
