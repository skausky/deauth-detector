# deauthdetect: a Wi-Fi Deauthentication Attack Detector

> A passive wireless IDS sensor. It watches 802.11 management traffic from a monitor-mode adapter, detects deauthentication attacks, tells forged frames apart from real ones, and writes ECS-formatted alerts that go straight into Elastic or Splunk.

[![Language](https://img.shields.io/badge/language-Python-3776ab?style=flat-square)](.)
[![Type](https://img.shields.io/badge/type-Blue%20Team%20%2F%20WIDS-2ea043?style=flat-square)](.)
[![Tests](https://img.shields.io/badge/tests-32%20passing-2ea043?style=flat-square)](tests/)

This is the defensive half of [CamJam](https://github.com/skausky/camjam), my deauth lab tool. I built the attack first so I'd know exactly what it puts on the air. This project catches it.

**Receive-only.** deauthdetect never transmits. It only listens.

## Why deauth attacks matter

802.11 management frames are unauthenticated unless 802.11w (Protected Management Frames, PMF) is turned on. Anyone in radio range can send a deauthentication frame that claims to come from your access point, and the client drops off the network. Attackers use this to:

- **knock devices offline**: Wi-Fi cameras, alarm sensors, doorbells (MITRE ATT&CK T1498)
- **force a reconnect** so they can capture the WPA handshake and crack the password offline
- **push clients onto an evil-twin AP** that is waiting with the same SSID

Nothing on the wired side sees any of this. Firewalls, EDR and the router's own logs at best show "client disconnected". You need a sensor that listens to the air.

## What it detects

| Rule | Fires when | Severity |
|---|---|---|
| `DEAUTH_FLOOD` | 15+ deauth/disassoc frames for one BSSID within 10 s. A normal AP sends a few per hour. | medium, **high** if any of the frames are forged |
| `SPOOFED_DEAUTH` | A deauth that claims to come from the AP but the AP could not have sent it (see below) | medium, **high** for PMF violations |
| `BROADCAST_DEAUTH` | 3+ deauths to `ff:ff:ff:ff:ff:ff` within 10 s, which kicks every client at once | medium |
| `RECONNECT_CYCLE` | The same client gets kicked and re-authenticates 3+ times in 60 s: someone is holding a specific device offline or harvesting handshakes | medium |

### Telling forged frames from real ones

A flood counter alone can't tell an attack from a misbehaving AP. The sensor builds a baseline for every AP from its **beacons** (which an attacker isn't sending) and checks each deauth against it:

| Indicator | Logic | Why it works |
|---|---|---|
| `pmf_unprotected` | The AP's beacon advertises *MFP required* in its RSN element, but the deauth is unencrypted (unicast) or has no BIP MIC element (broadcast) | On a PMF-required network the real AP *cannot* send that frame. Near-certain forgery. |
| `seq_gap` | The frame's 802.11 sequence number is more than 256 away (mod 4096) from the AP's current counter, seen in a beacon within the last 2 s | Tools like aireplay-ng use their own counter. The real AP's frames share one counter. |
| `rssi_mismatch` | Signal strength is more than 15 dB away from the AP's beacon average | The attacker is in a different place from the AP, so their signal is different. |

Deauth frames never update the baseline, so a long flood can't teach the sensor that forged frames are normal.

## Example output

Replaying the included lab capture (`samples/lab_attack.pcap`):

```
$ deauthdetect pcap samples/lab_attack.pcap --alerts alerts.jsonl
[00:00:40] MEDIUM SPOOFED_DEAUTH   02:00:00:aa:00:01 (HomeLab)  deauth claiming to be from 02:00:00:aa:00:01 looks forged: seq_gap(1894), rssi_mismatch(-68 vs -42 dBm)
[00:00:40] HIGH   DEAUTH_FLOOD     02:00:00:aa:00:01 (HomeLab)  15 deauth/disassoc frames for BSSID 02:00:00:aa:00:01 in 10s
[00:00:47] MEDIUM RECONNECT_CYCLE  02:00:00:aa:00:01 (HomeLab)  client 02:00:00:cc:00:02 was kicked and re-authenticated 3 times in 60s
[00:01:10] HIGH   SPOOFED_DEAUTH   02:00:00:aa:00:02 (HomeLab-IoT)  deauth claiming to be from 02:00:00:aa:00:02 looks forged: pmf_unprotected, seq_gap(418), rssi_mismatch(-71 vs -55 dBm)
[00:01:10] MEDIUM BROADCAST_DEAUTH 02:00:00:aa:00:02 (HomeLab-IoT)  3 broadcast deauth frames for 02:00:00:aa:00:02 in 10s: every client is being disconnected
[00:01:10] HIGH   DEAUTH_FLOOD     02:00:00:aa:00:02 (HomeLab-IoT)  15 deauth/disassoc frames for BSSID 02:00:00:aa:00:02 in 10s

2134 mgmt frames, 546 deauth/disassoc, 6 alerts (BROADCAST_DEAUTH=1, DEAUTH_FLOOD=2, RECONNECT_CYCLE=1, SPOOFED_DEAUTH=2) in 0.7s; 2 BSSIDs seen
```

The benign capture (`samples/lab_benign.pcap`) contains normal churn: clients joining, a laptop leaving (reason 3), and the AP dropping an idle camera (reason 4) that then rejoins. It produces **zero alerts**.

Each alert is also written as one JSON line ([full sample](samples/lab_attack_alerts.jsonl)):

```json
{
  "@timestamp": "2026-12-01T00:01:10.000+00:00",
  "message": "deauth claiming to be from 02:00:00:aa:00:02 looks forged: pmf_unprotected, seq_gap(418), rssi_mismatch(-71 vs -55 dBm)",
  "event": {"kind": "alert", "category": ["network", "intrusion_detection"], "module": "deauthdetect", "severity": 73},
  "rule": {"name": "SPOOFED_DEAUTH"},
  "log": {"level": "high"},
  "observer": {"name": "lab-sensor", "type": "wids"},
  "threat": {"framework": "MITRE ATT&CK", "technique": {"id": "T1498", "name": "Network Denial of Service"}},
  "wifi": {"bssid": "02:00:00:aa:00:02", "ssid": "HomeLab-IoT", "channel": 6, "dst": "ff:ff:ff:ff:ff:ff",
           "indicators": ["pmf_unprotected", "seq_gap(418)", "rssi_mismatch(-71 vs -55 dBm)"],
           "reason": 7, "reason_text": "class 3 frame from nonassociated station"}
}
```

## Install

Linux, Python 3.10+, and a Wi-Fi adapter that supports monitor mode (for live capture; pcap replay needs no hardware).

```bash
git clone https://github.com/skausky/deauth-detector.git
cd deauth-detector
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Replay a capture (yours, or the lab samples)
python -m deauthdetect pcap samples/lab_attack.pcap

# Live: put the adapter in monitor mode, then watch one channel...
sudo ./scripts/monitor-mode.sh wlan1 on 6
sudo .venv/bin/python -m deauthdetect live -i wlan1 -c 6

# ...or hop across channels, only alert for your own network, and feed a SIEM
sudo .venv/bin/python -m deauthdetect live -i wlan1 --hop 1,6,11,36,40 \
    --protect-ssid HomeLab --protect-ssid HomeLab-IoT \
    --alerts /var/log/deauthdetect/alerts.jsonl \
    --events /var/log/deauthdetect/events.jsonl \
    --webhook https://example.invalid/hooks/wids
```

| Option | Purpose |
|---|---|
| `--protect BSSID`, `--protect-ssid SSID` | Only alert for your own APs. Without these it alerts for every network in range (useful for a survey, noisy in an apartment). |
| `--alerts FILE` | Alerts as ECS JSON lines |
| `--events FILE` | Every deauth/disassoc frame as JSON lines, so the SIEM can run its own rules and you can hunt |
| `--webhook URL` | POST each alert as JSON (Discord/Slack-style `text` field included); sent from a background thread so capture never blocks |
| `--window`, `--flood-threshold`, `--broadcast-threshold`, `--seq-gap`, `--rssi-delta`, `--cooldown` | Tuning. `--cooldown` (default 30 s) stops one attack producing thousands of alerts; the next alert reports how many were suppressed. |

Regenerate the lab captures with `python -m deauthdetect.lab samples/`.

## SIEM integration

> **Planned, not yet connected.** The output format, rules and Filebeat config below are written and ready, but I haven't shipped these alerts into my [Elastic SOC lab](https://github.com/skausky/cybersecurity-portfolio/tree/main/projects/17-elastic-soc-lab) yet. That comes after live testing.

- [`detections/sigma/`](detections/sigma/): a Sigma rule for high-severity sensor alerts, and a Sigma **correlation** rule that recomputes the flood in the SIEM from raw `--events`, independent of the sensor's thresholds.
- [`detections/queries.md`](detections/queries.md): Splunk SPL, Elastic KQL and ES|QL hunting queries, plus a triage checklist for an analyst handling one of these alerts.
- [`detections/filebeat.yml`](detections/filebeat.yml): ships both files into Elasticsearch. Documents are already ECS-shaped, so no ingest pipeline is needed.

## How it works

```
monitor-mode adapter (or pcap)
        │  scapy, BPF filter "type mgt": management frames only
        ▼
frames.py    packet → MgmtFrame (addresses, seq, RSSI, reason, Protected bit,
             BIP MIC element, SSID/channel/RSN MFP bits from beacons)
        ▼
detector.py  per-AP baselines from beacons (seq counter, RSSI average, PMF)
             sliding windows per BSSID · per-client kick → re-auth tracking
             cooldown per rule+key
        ▼
alerts.py    console · ECS JSON lines · webhook
```

The detector is pure Python with no scapy dependency, and all timing uses frame timestamps rather than the wall clock. A pcap replay therefore produces exactly the alerts the live run did, and the rules can be unit tested with hand-built frames.

## Testing

```bash
python3 -m unittest discover -s tests -t .
```

32 tests: every rule's firing and *non*-firing cases (single legit deauth, a client leaving, slow trickles below threshold, stale baselines, protected PMF frames, BSSID/SSID scoping, cooldown and suppressed counts), plus end-to-end runs that write the lab captures to disk, read them back through scapy and check the CLI's JSON output.

## Limitations

- **One channel at a time.** While hopping, the sensor misses frames on the other channels. Use `-c` on your AP's channel, or one adapter per band, for full coverage.
- **`seq_gap` and `rssi_mismatch` are heuristics.** Some APs keep separate sequence counters for beacons, and a client can move. They're reported as *medium* on their own; the PMF check is the strong one.
- **A careful attacker** can copy the AP's sequence counter and match its signal strength. They can't forge PMF-protected frames, which is why the real fix is below.
- Detection doesn't stop the attack. It tells you it's happening.

## Mitigation

| Control | Effect |
|---|---|
| **802.11w / PMF set to *required*** (mandatory with WPA3) | Clients ignore forged deauths. This sensor's `pmf_unprotected` check then catches every attempt. |
| Separate SSID/VLAN for cameras and IoT | A deauth only takes out the segment it targets |
| Wired cameras where possible | Immune to wireless deauth |
| Sensors in more than one location | RSSI from several points helps locate the attacker |

## Project structure

```
deauthdetect/
├── frames.py     802.11 parsing (RSN capabilities, BIP MIC, channel)
├── detector.py   rules, baselines, windows, cooldown
├── alerts.py     console, ECS JSON lines, webhook
├── cli.py        live / pcap modes, channel hopper
└── lab.py        synthetic lab capture generator
detections/       Sigma rules, SPL/KQL/ES|QL queries, Filebeat config
samples/          lab captures (open them in Wireshark) and their alert output
scripts/          monitor-mode helper
tests/            unittest suite
```

## Status

Validated against synthetic lab captures that reproduce aireplay-ng's frame pattern. Next: live testing against CamJam on my own network. Later: shipping the alerts into my [Elastic SOC lab](https://github.com/skausky/cybersecurity-portfolio/tree/main/projects/17-elastic-soc-lab) (planned, not started).

## License

MIT
