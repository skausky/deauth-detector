"""Command line: watch a monitor-mode interface live, or replay a pcap."""

from __future__ import annotations

import argparse
import itertools
import os
import socket
import subprocess
import sys
import threading
import time

from . import __version__
from .alerts import Console, JsonLines, Webhook, alert_to_doc, frame_to_doc
from .detector import Config, Detector
from .frames import from_scapy


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="deauthdetect",
        description="Passive 802.11 deauthentication attack detector (wireless IDS).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="mode", required=True)

    live = sub.add_parser("live", help="sniff a monitor-mode interface")
    live.add_argument("-i", "--iface", required=True, help="monitor-mode interface, e.g. wlan1mon")
    ch = live.add_mutually_exclusive_group()
    ch.add_argument("-c", "--channel", type=int, help="stay on one channel")
    ch.add_argument("--hop", help="comma-separated channels to cycle through, e.g. 1,6,11")
    live.add_argument("--dwell", type=float, default=2.0, help="seconds per channel when hopping")

    pc = sub.add_parser("pcap", help="replay a capture file")
    pc.add_argument("file")

    for s in (live, pc):
        g = s.add_argument_group("scope")
        g.add_argument("--protect", action="append", default=[], metavar="BSSID",
                       help="only alert for this BSSID (repeatable)")
        g.add_argument("--protect-ssid", action="append", default=[], metavar="SSID",
                       help="only alert for BSSIDs advertising this SSID (repeatable)")
        t = s.add_argument_group("tuning")
        d = Config()
        t.add_argument("--window", type=float, default=d.window)
        t.add_argument("--flood-threshold", type=int, default=d.flood_threshold)
        t.add_argument("--broadcast-threshold", type=int, default=d.broadcast_threshold)
        t.add_argument("--rssi-delta", type=int, default=d.rssi_delta)
        t.add_argument("--seq-gap", type=int, default=d.seq_gap)
        t.add_argument("--cooldown", type=float, default=d.cooldown)
        o = s.add_argument_group("output")
        o.add_argument("--alerts", metavar="FILE", help="append alerts as JSON lines")
        o.add_argument("--events", metavar="FILE",
                       help="append every deauth/disassoc frame as JSON lines (raw telemetry)")
        o.add_argument("--webhook", metavar="URL", help="POST each alert as JSON")
        o.add_argument("--sensor", default=socket.gethostname(), help="sensor name in output")
        o.add_argument("-q", "--quiet", action="store_true", help="no console alerts")
    return p


def config_from_args(a) -> Config:
    return Config(
        window=a.window, flood_threshold=a.flood_threshold,
        broadcast_threshold=a.broadcast_threshold, rssi_delta=a.rssi_delta,
        seq_gap=a.seq_gap, cooldown=a.cooldown,
        protect={b.lower() for b in a.protect}, protect_ssids=set(a.protect_ssid),
    )


def hopper(iface: str, channels: list[int], dwell: float, stop: threading.Event) -> None:
    for ch in itertools.cycle(channels):
        if stop.is_set():
            return
        r = subprocess.run(["iw", "dev", iface, "set", "channel", str(ch)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(f"channel {ch}: {r.stderr.strip()}", file=sys.stderr)
        stop.wait(dwell)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        from scapy.all import PcapReader, sniff
    except ImportError:
        print("scapy is required: pip install -r requirements.txt", file=sys.stderr)
        return 2

    det = Detector(config_from_args(args))
    console = None if args.quiet else Console()
    alerts_out = JsonLines(args.alerts) if args.alerts else None
    events_out = JsonLines(args.events) if args.events else None
    hook = Webhook(args.webhook) if args.webhook else None

    def handle(pkt) -> None:
        f = from_scapy(pkt)
        if f is None:
            return
        if events_out and f.is_kick:
            events_out.write(frame_to_doc(f, args.sensor))
        for alert in det.process(f):
            if console:
                console(alert)
            if alerts_out or hook:
                doc = alert_to_doc(alert, args.sensor)
                if alerts_out:
                    alerts_out.write(doc)
                if hook:
                    hook.send(doc)

    stop = threading.Event()
    started = time.time()
    try:
        if args.mode == "pcap":
            with PcapReader(args.file) as reader:
                for pkt in reader:
                    handle(pkt)
        else:
            if os.geteuid() != 0:
                print("live capture needs root (or CAP_NET_RAW)", file=sys.stderr)
                return 2
            if args.channel:
                hopper_channels = [args.channel]
            elif args.hop:
                hopper_channels = [int(c) for c in args.hop.split(",")]
            else:
                hopper_channels = []
            if len(hopper_channels) == 1:
                subprocess.run(["iw", "dev", args.iface, "set", "channel",
                                str(hopper_channels[0])], check=False)
            elif hopper_channels:
                threading.Thread(target=hopper, daemon=True,
                                 args=(args.iface, hopper_channels, args.dwell, stop)).start()
            print(f"watching {args.iface} (Ctrl-C to stop)", file=sys.stderr)
            # Management frames only: keeps userspace load low during a flood.
            sniff(iface=args.iface, prn=handle, store=False, filter="type mgt")
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        for out in (alerts_out, events_out, hook):
            if out:
                out.close()

    s = det.stats
    rules = ", ".join(f"{k.split('.', 1)[1]}={v}" for k, v in sorted(s.items())
                      if k.startswith("alert.")) or "none"
    print(f"\n{s['frames']} mgmt frames, {s['kicks']} deauth/disassoc, "
          f"{s['alerts']} alerts ({rules}) in {time.time() - started:.1f}s; "
          f"{len(det.aps)} BSSIDs seen", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
