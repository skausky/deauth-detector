"""Rule tests on hand-built frames: no scapy or radio needed."""

import unittest

from deauthdetect.detector import Config, Detector, seq_distance
from deauthdetect.frames import BROADCAST, MgmtFrame

AP = "02:00:00:aa:00:01"
STA = "02:00:00:cc:00:01"
STA2 = "02:00:00:cc:00:02"


def beacon(ts, seq, rssi=-40, mfpr=False, ssid="Lab", bssid=AP):
    return MgmtFrame(ts=ts, kind="beacon", dst=BROADCAST, src=bssid, bssid=bssid,
                     seq=seq, rssi=rssi, ssid=ssid, channel=6, mfpc=True, mfpr=mfpr)


def deauth(ts, dst=STA, src=AP, seq=None, rssi=None, reason=7, protected=False,
           mmie=False, bssid=AP):
    return MgmtFrame(ts=ts, kind="deauth", dst=dst, src=src, bssid=bssid, seq=seq,
                     rssi=rssi, reason=reason, protected=protected, has_mmie=mmie)


def auth(ts, sta=STA):
    return MgmtFrame(ts=ts, kind="auth", dst=AP, src=sta, bssid=AP)


def run(det, frames):
    out = []
    for f in frames:
        out.extend(det.process(f))
    return out


def rules(alerts):
    return sorted(a.rule for a in alerts)


def baseline(n=10, rssi=-40, mfpr=False, start_seq=100):
    return [beacon(i * 0.1, start_seq + i, rssi=rssi, mfpr=mfpr) for i in range(n)]


class SeqDistance(unittest.TestCase):
    def test_wraps(self):
        self.assertEqual(seq_distance(4095, 1), 2)
        self.assertEqual(seq_distance(10, 2058), 2048)
        self.assertEqual(seq_distance(5, 5), 0)


class Benign(unittest.TestCase):
    def test_single_legit_deauth_is_quiet(self):
        det = Detector()
        frames = baseline() + [deauth(1.05, seq=110, rssi=-41, reason=4)]
        self.assertEqual(run(det, frames), [])

    def test_client_leaving_is_quiet(self):
        det = Detector()
        frames = baseline() + [deauth(1.0, dst=AP, src=STA, reason=3)]
        self.assertEqual(run(det, frames), [])

    def test_below_flood_threshold(self):
        det = Detector(Config(flood_threshold=15))
        frames = [deauth(i * 0.5) for i in range(14)]
        self.assertEqual(run(det, frames), [])

    def test_slow_trickle_never_fills_window(self):
        det = Detector(Config(flood_threshold=5, window=10))
        frames = [deauth(i * 3.0) for i in range(20)]   # ~3-4 per window
        self.assertEqual(run(det, frames), [])


class Flood(unittest.TestCase):
    def test_flood_fires_once_then_cools_down(self):
        det = Detector(Config(flood_threshold=10, cooldown=30))
        alerts = run(det, [deauth(i * 0.01) for i in range(100)])
        self.assertEqual(rules(alerts), ["DEAUTH_FLOOD"])
        self.assertEqual(alerts[0].severity, "medium")   # no spoof evidence
        self.assertEqual(alerts[0].count, 10)

    def test_realerts_after_cooldown_with_suppressed_count(self):
        det = Detector(Config(flood_threshold=10, cooldown=30))
        run(det, [deauth(i * 0.01) for i in range(50)])
        later = run(det, [deauth(40 + i * 0.01) for i in range(10)])
        self.assertEqual(rules(later), ["DEAUTH_FLOOD"])
        self.assertEqual(later[0].details["suppressed_since_last"], 40)

    def test_flood_with_spoof_evidence_is_high(self):
        det = Detector(Config(flood_threshold=10))
        frames = baseline() + [deauth(1.0 + i * 0.01, seq=i, rssi=-70) for i in range(10)]
        flood = [a for a in run(det, frames) if a.rule == "DEAUTH_FLOOD"]
        self.assertEqual(flood[0].severity, "high")
        self.assertEqual(flood[0].details["top_targets"], {STA: 10})


class Spoofing(unittest.TestCase):
    def test_seq_gap(self):
        det = Detector()
        alerts = run(det, baseline() + [deauth(1.0, seq=2000, rssi=-40)])
        self.assertEqual(rules(alerts), ["SPOOFED_DEAUTH"])
        self.assertTrue(alerts[0].details["indicators"][0].startswith("seq_gap"))

    def test_seq_baseline_goes_stale(self):
        det = Detector(Config(seq_max_age=2.0))
        alerts = run(det, baseline() + [deauth(10.0, seq=2000, rssi=-40)])
        self.assertEqual(alerts, [])

    def test_rssi_mismatch_needs_enough_beacons(self):
        self.assertEqual(run(Detector(), baseline(n=3) + [deauth(1.0, rssi=-80)]), [])
        alerts = run(Detector(), baseline(n=10) + [deauth(1.0, rssi=-80)])
        self.assertIn("rssi_mismatch", alerts[0].details["indicators"][0])

    def test_pmf_required_unprotected_unicast_is_high(self):
        alerts = run(Detector(), baseline(mfpr=True) + [deauth(1.0)])
        self.assertEqual(alerts[0].rule, "SPOOFED_DEAUTH")
        self.assertEqual(alerts[0].severity, "high")

    def test_pmf_required_protected_frames_are_fine(self):
        frames = baseline(mfpr=True) + [
            deauth(1.0, protected=True, seq=110, rssi=-40),
            deauth(1.1, dst=BROADCAST, mmie=True, seq=111, rssi=-40),
        ]
        self.assertEqual(run(Detector(), frames), [])

    def test_pmf_required_broadcast_without_mic(self):
        alerts = run(Detector(), baseline(mfpr=True) + [deauth(1.0, dst=BROADCAST)])
        self.assertIn("pmf_unprotected", alerts[0].details["indicators"])

    def test_pmf_optional_does_not_flag(self):
        self.assertEqual(run(Detector(), baseline(mfpr=False) + [deauth(1.0)]), [])

    def test_deauths_do_not_poison_baseline(self):
        det = Detector(Config(cooldown=0))
        frames = baseline() + [deauth(1.0 + i * 0.01, seq=3000 + i, rssi=-40)
                               for i in range(5)]
        spoof = [a for a in run(det, frames) if a.rule == "SPOOFED_DEAUTH"]
        self.assertEqual(len(spoof), 5)


class Broadcast(unittest.TestCase):
    def test_broadcast_threshold(self):
        det = Detector(Config(broadcast_threshold=3))
        alerts = run(det, [deauth(i * 0.1, dst=BROADCAST) for i in range(3)])
        self.assertEqual(rules(alerts), ["BROADCAST_DEAUTH"])

    def test_single_broadcast_is_quiet(self):
        self.assertEqual(run(Detector(), [deauth(0, dst=BROADCAST)]), [])


class ReconnectCycle(unittest.TestCase):
    def test_kicked_and_rejoining(self):
        det = Detector(Config(cycle_threshold=3))
        frames = []
        for k in range(3):
            frames += [deauth(k * 10.0), auth(k * 10.0 + 1)]
        self.assertEqual(rules(run(det, frames)), ["RECONNECT_CYCLE"])

    def test_slow_rejoin_does_not_count(self):
        det = Detector(Config(cycle_threshold=3, reauth_within=10))
        frames = []
        for k in range(3):
            frames += [deauth(k * 30.0), auth(k * 30.0 + 15)]
        self.assertEqual(run(det, frames), [])

    def test_broadcast_kick_counts_for_known_clients(self):
        det = Detector(Config(cycle_threshold=2, broadcast_threshold=99))
        frames = [auth(0, STA), auth(0, STA2)]
        for k in range(2):
            frames += [deauth(5 + k * 10.0, dst=BROADCAST),
                       auth(6 + k * 10.0, STA), auth(6 + k * 10.0, STA2)]
        alerts = run(det, frames)
        self.assertEqual(sorted(a.src for a in alerts), [STA, STA2])


class Scope(unittest.TestCase):
    def flood(self, bssid):
        return [deauth(i * 0.01, bssid=bssid, src=bssid) for i in range(20)]

    def test_protect_bssid(self):
        det = Detector(Config(protect={AP}))
        self.assertEqual(run(det, self.flood("02:00:00:bb:00:09")), [])
        self.assertEqual(rules(run(det, self.flood(AP))), ["DEAUTH_FLOOD"])

    def test_protect_ssid_learned_from_beacons(self):
        det = Detector(Config(protect_ssids={"Lab"}))
        self.assertEqual(run(det, self.flood(AP)), [])       # SSID not known yet
        det = Detector(Config(protect_ssids={"Lab"}))
        self.assertEqual(rules(run(det, baseline() + self.flood(AP))), ["DEAUTH_FLOOD"])


if __name__ == "__main__":
    unittest.main()
