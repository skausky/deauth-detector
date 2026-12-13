# Hunting and alerting queries

These run against the two JSON-lines files deauthdetect writes:

- `--alerts alerts.jsonl`: one document per alert (`event.kind: alert`)
- `--events events.jsonl`: one document per deauth/disassoc frame (`event.kind: event`)

Field names follow ECS where one exists (`@timestamp`, `event.*`, `rule.name`,
`log.level`, `observer.name`, `threat.technique.id`). 802.11 fields are under `wifi.*`.

## Splunk (SPL)

Assumes the files are ingested with `sourcetype=_json` (or `KV_MODE=json`).

```spl
# All high-severity alerts, newest first
index=wids event.kind=alert log.level=high
| table _time observer.name rule.name wifi.ssid wifi.bssid wifi.dst wifi.indicators{} message
| sort - _time

# Recompute the flood rule from raw frames, per BSSID, in 10 s buckets
index=wids event.kind=event event.action IN (deauth, disassoc)
| bin _time span=10s
| stats count AS frames dc(wifi.dst) AS targets values(wifi.reason) AS reasons BY _time wifi.bssid
| where frames >= 15

# Reason-code baseline: what normal looks like on your network
index=wids event.kind=event
| stats count BY wifi.bssid wifi.reason
| sort wifi.bssid - count

# Clients that are targeted most (who is the attacker after?)
index=wids event.kind=event wifi.broadcast=false
| stats count AS kicks dc(wifi.bssid) AS aps BY wifi.dst
| sort - kicks | head 20
```

## Elastic (KQL, for Discover or a detection rule)

```kql
event.module : "deauthdetect" and event.kind : "alert" and log.level : "high"
```

```kql
event.module : "deauthdetect" and rule.name : "SPOOFED_DEAUTH" and wifi.indicators : pmf_unprotected*
```

For a threshold rule in Elastic Security: query
`event.module : "deauthdetect" and event.kind : "event"`, group by `wifi.bssid`,
threshold `>= 15`, look-back 1 minute, run every minute.

## Elastic (ES|QL)

```esql
FROM logs-deauthdetect*
| WHERE event.kind == "event"
| EVAL bucket = DATE_TRUNC(10 seconds, @timestamp)
| STATS frames = COUNT(*), targets = COUNT_DISTINCT(wifi.dst) BY bucket, wifi.bssid
| WHERE frames >= 15
| SORT bucket DESC
```

## Triage checklist

1. **Is it my network?** Check `wifi.ssid` / `wifi.bssid` against the AP inventory.
   Alerts for a neighbour's network mean an attack nearby, not on you; use
   `--protect-ssid` to scope the sensor.
2. **Real AP or forged?** `wifi.indicators` explains it: `pmf_unprotected`
   is near-certain forgery; `seq_gap` and `rssi_mismatch` are strong hints,
   stronger together.
3. **Who was targeted?** `wifi.top_targets` / `wifi.dst`. Cameras and IoT
   devices being kicked repeatedly (`RECONNECT_CYCLE`) suggests someone
   blinding a specific device, or forcing reconnects to capture a WPA handshake.
4. **Where is the attacker?** Signal strength of the forged frames (`wifi.rssi`
   in raw events) against sensors in different rooms narrows it down.
5. **Fix:** enable 802.11w (PMF) as *required* where every client supports it
   (WPA3 makes it mandatory), move cameras to wired or a separate SSID.
