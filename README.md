# zeek-other-conn

A Zeek package that logs the connections Zeek's core `conn.log` does **not**
record. Zeek's `conn.log` covers TCP, UDP, ICMP/ICMPv6 and, as
`unknown_transport`, every other IP protocol number. It does not cover non-IP
Ethernet frames, or the IP protocols for which Zeek creates no connection
(ESP, Mobility Header, IPv6 No Next Header). This package fills that gap by
aggregating:

* **Pure L2 / non-IP Ethernet frames**: ARP, LLDP, STP, PROFINET, EtherCAT,
  and any other non-IP EtherType.
* **IP protocols with no `conn.log` entry** (on by default): ESP (50),
  IPv6 No Next Header (59) and Mobility Header (135). Zeek creates no
  connection for these. Configurable with `OtherConn::always_log_protos`.
* **Optional: other IP protocols** (off by default). Any IP protocol number
  other than `1`, `6`, `17` and `58`, for example OSPF (89) or SCTP (132).
  Zeek already logs these in `conn.log` as `unknown_transport`, so enabling
  this duplicates them. Enable with `OtherConn::include_ip_protos`.

Frames are grouped into flows and written to `other_conn.log`, one row per
flow. As in `conn.log`, both directions of a conversation map to a single row,
with per-direction counts kept separately in the `orig_*` and `resp_*` fields.
Flows are accumulated and flushed every flush interval.

## What it logs

`other_conn.log` reuses standard `conn.log` column naming where it is
meaningful, and adds L2 telemetry so no information is lost:

| Field | Meaning |
|-------|---------|
| `ts` | Flow start time |
| `uid` | Per-flow identifier, random like `conn.log`, starting with `OC` |
| `id.orig_h` / `id.resp_h` | IP addresses (empty for pure-L2 frames). No port fields. |
| `proto` | Context tag: `ip` or `non_ip` |
| `duration` | `last_seen - first_seen` |
| `orig_bytes` / `resp_bytes` | Bytes per direction |
| `orig_pkts` / `resp_pkts` | Packets per direction |
| `orig_ip_bytes` / `resp_ip_bytes` | Mirror of the byte counts |
| `orig_l2_addr` / `resp_l2_addr` | Source / destination MAC addresses |
| `vlan` | VLAN tag (`0` if untagged) |
| `eth_type` | EtherType value |
| `ip_proto` | Numeric L3 protocol (`255` = non-IP) |
| `first_seen` / `last_seen` | First and last frame timestamps |

L4-only `conn.log` fields (`service`, `conn_state`, `missed_bytes`, `history`,
`tunnel_parents`) are intentionally omitted — they are not derivable here.

## Requirements

* Zeek >= 5.0
* The script uses the `raw_packet` event, so Zeek must have access to the raw
  link layer (live capture or a pcap that includes L2 headers). It does not
  work on traces that start at the IP layer.

## Installation

```sh
zkg install https://github.com/sndpbhavyaa/zeek-other-conn
```

Or from a local clone:

```sh
zkg install .
```

Then load it from your `local.zeek` (zkg does this automatically if you use
`@load packages`):

```
@load zeek-other-conn
```

## Configuration

All tunables are `&redef`-able:

```
# How often flows are flushed to the log (default 60s).
redef OtherConn::flush_interval = 30sec;

# Sentinel protocol number used for pure-L2 frames (default 255).
redef OtherConn::non_ip_proto = 255;

# IP protocols always logged because Zeek's conn.log has no entry for them
# (default { 50, 59, 135 }).
redef OtherConn::always_log_protos += { 99 };

# Also log every IP protocol except 1/6/17/58 (default F). Duplicates the
# "unknown_transport" rows in conn.log.
redef OtherConn::include_ip_protos = T;
```

IPv6 detection uses only the first next-header value. ESP, 59 or 135 behind
IPv6 extension headers (hop-by-hop, routing, fragment) is not detected.

## Change notes

* Default scope narrowed. Zeek's `conn.log` already records every IP protocol
  (unknown numbers as `unknown_transport`), so IP protocols such as 46, 89 and
  132 are no longer logged by default. This removes the duplicate rows.
* Non-IP frames, and IP protocols 50, 59 and 135, are logged by default.
* New `OtherConn::always_log_protos` (`&redef`, default `{ 50, 59, 135 }`).
* New `OtherConn::include_ip_protos` (`&redef`, default `F`). Setting it to
  `T` restores the previous behavior of logging all IP protocols except
  1, 6, 17 and 58.
* The log format is unchanged.

## Extending

An event hook fires immediately before each record is written, so other
scripts can observe or enrich flows:

```
event OtherConn::log_other_conn(rec: OtherConn::Info)
    {
    # inspect rec ...
    }
```

## License

BSD 3-Clause. See [COPYING](COPYING).
