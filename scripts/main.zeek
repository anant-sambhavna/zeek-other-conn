##! other-conn: log the connections that Zeek's core conn.log does not record.
##!
##! Scope:
##!   Aggregates frames that conn.log does not record into bidirectional flows
##!   and flushes them every ``OtherConn::flush_interval`` (default 60s).
##!     * Default: pure L2 / non-IP Ethernet frames (ARP, LLDP, STP...) plus
##!       IP protocols 50 (ESP), 59 (no next header) and 135 (Mobility),
##!       which Zeek does not put in conn.log. All other IP protocols are in
##!       conn.log (unknown numbers appear as "unknown_transport").
##!     * With ``redef OtherConn::include_ip_protos = T;`` IP packets whose
##!       protocol is not 1/6/17/58 are also logged (duplicates conn.log).
##!
##! Output (other_conn.log):
##!   Uses standard conn.log column naming where meaningful (ts, uid,
##!   id.orig_h, id.resp_h, proto, duration, orig/resp bytes, orig/resp
##!   pkts, orig/resp ip_bytes) plus conn.log's L2 fields orig_l2_addr /
##!   resp_l2_addr, then appends vlan, eth_type, the numeric ip_proto and
##!   first_seen / last_seen so no telemetry is lost. L4-only conn.log fields
##!   (service, conn_state, missed_bytes, history, tunnel_parents) and the
##!   port fields (id.orig_p / id.resp_p) are omitted because they are not
##!   derivable here.
##!
##!   uid uses Zeek's unique_id() like conn.log (random, e.g. "CHhAvVGS1DHFjpQ6t"),
##!   so it does not repeat across restarts.
##!
##!   orig_bytes / orig_ip_bytes (and the resp_ pair) hold the same value:
##!   the frame length minus the Ethernet header (14 bytes, 18 with one VLAN
##!   tag, 22 with two). This applies to IP and non-IP frames alike and
##!   includes any Ethernet padding.

module OtherConn;

export {
    ## The other_conn logging stream identifier.
    redef enum Log::ID += { LOG };

    ## How often accumulated flows are written out and cleared.
    const flush_interval = 60sec &redef;

    ## When F (default), only non-IP frames are logged, because Zeek's
    ## conn.log already records IP protocols other than ESP (50), Mobility
    ## (135) and IPv6 no-next-header (59). Set to T to also log IP packets
    ## whose protocol is not 1/6/17/58 (this duplicates conn.log's
    ## "unknown_transport" entries). Change with:
    ##   redef OtherConn::include_ip_protos = T;
    const include_ip_protos = F &redef;

    ## IP protocols that Zeek's core does not put in conn.log (no Connection
    ## is created): ESP (50), Mobility Header (135), IPv6 No Next Header (59).
    ## Always logged, even when include_ip_protos is F. For IPv6 only the
    ## first next-header value is checked, so these behind extension headers
    ## are not detected.
    const always_log_protos: set[count] = { 50, 59, 135 } &redef;

    ## Sentinel L3 protocol number used for pure L2 / non-IP frames.
    const non_ip_proto: count = 255 &redef;

    ## Prefix for generated uids. "C" matches conn.log's uid format.
    const uid_prefix = "OC" &redef;

    ## conn.log-style nested identifier, without ports (the protocols logged
    ## here carry no port numbers that Zeek exposes).
    type OtherConnID: record {
        orig_h: string &log;   ##< orig IP (empty for pure-L2 frames)
        resp_h: string &log;   ##< resp IP (empty for pure-L2 frames)
    };

    type Info: record {
        # ---- conn.log core (fields meaningful here) ----
        ts:            time     &log;
        uid:           string   &log;
        id:            OtherConnID  &log;
        proto:         string   &log;  ##< "ip" / "ipv6" context tag, or "non_ip"
        duration:      interval &log;
        orig_bytes:    count    &log;  ##< frame bytes minus 14/18/22 Ethernet header
        resp_bytes:    count    &log;  ##< frame bytes minus 14/18/22 Ethernet header
        orig_pkts:     count    &log;
        orig_ip_bytes: count    &log;  ##< frame bytes minus 14/18/22 Ethernet header
        resp_pkts:     count    &log;
        resp_ip_bytes: count    &log;  ##< frame bytes minus 14/18/22 Ethernet header

        # ---- L2 telemetry (conn.log naming: orig_l2_addr / resp_l2_addr) ----
        orig_l2_addr: string &log;
        resp_l2_addr: string &log;
        vlan:         count  &log;
        eth_type:     count  &log;
        ip_proto:     count  &log;  ##< numeric L3 protocol (255 = non-IP)
        first_seen:   time   &log;
        last_seen:    time   &log;
    };

    ## Event fired just before a flow record is written. Allows other scripts
    ## to inspect or redef the record via a hook-style extension point.
    global log_other_conn: event(rec: Info);
}

type Flow: record {
    uid:        string;
    first_seen: time;
    last_seen:  time;

    orig_l2_addr: string;
    resp_l2_addr: string;
    orig_ip:    string;
    resp_ip:    string;

    vlan:       count;
    eth_type:   count;
    ip_proto:   count;

    orig_pkts:  count;
    resp_pkts:  count;
    orig_bytes: count;
    resp_bytes: count;
    orig_ip_bytes: count;
    resp_ip_bytes: count;
};

global flows: table[string] of Flow;

# conn.log-style uid, random and unique with high probability, so it does not
# restart from the same value after a Zeek restart.
function next_uid(): string
{
    return unique_id(uid_prefix);
}

# Frame length minus the Ethernet header: 14 bytes, +4 for a VLAN tag,
# +4 more for a second (QinQ) tag, i.e. 14 / 18 / 22. Applies to IP and
# non-IP frames alike.
function l2_payload_len(p: raw_pkt_hdr): count
{
    local hdr: count = 14;

    if ( p$l2?$vlan )
        hdr += 4;

    if ( p$l2?$inner_vlan )
        hdr += 4;

    if ( p$l2$len <= hdr )
        return 0;

    return p$l2$len - hdr;
}

# Human-friendly protocol context tag for the conn.log-style `proto` column.
function proto_tag(ip_proto: count): string
{
    if ( ip_proto == non_ip_proto )
        return "non_ip";
    return "ip";
}

event flush_flows()
{
    local keys: vector of string = vector();

    for ( k in flows )
        {
        local f = flows[k];

        local rec: Info = [
            $ts=f$first_seen,
            $uid=f$uid,
            $id=[$orig_h=f$orig_ip, $resp_h=f$resp_ip],
            $proto=proto_tag(f$ip_proto),
            $duration=f$last_seen - f$first_seen,
            $orig_bytes=f$orig_bytes,
            $resp_bytes=f$resp_bytes,
            $orig_pkts=f$orig_pkts,
            $orig_ip_bytes=f$orig_ip_bytes,
            $resp_pkts=f$resp_pkts,
            $resp_ip_bytes=f$resp_ip_bytes,
            $orig_l2_addr=f$orig_l2_addr,
            $resp_l2_addr=f$resp_l2_addr,
            $vlan=f$vlan,
            $eth_type=f$eth_type,
            $ip_proto=f$ip_proto,
            $first_seen=f$first_seen,
            $last_seen=f$last_seen];

        event OtherConn::log_other_conn(rec);
        Log::write(LOG, rec);

        keys[|keys|] = k;
        }

    for ( i in keys )
        delete flows[keys[i]];

    schedule flush_interval { flush_flows() };
}

event zeek_init()
{
    Log::create_stream(LOG, [$columns=Info, $path="other_conn"]);
    schedule flush_interval { flush_flows() };
}

event raw_packet(p: raw_pkt_hdr)
{
    if ( ! p?$l2 )
        return;

    local vlan: count = 0;
    if ( p$l2?$vlan )
        vlan = p$l2$vlan;

    local sm = fmt("%s", p$l2$src);
    local dm = fmt("%s", p$l2$dst);

    local sip = "";
    local dip = "";
    local proto: count = non_ip_proto;

    if ( p?$ip )
        {
        proto = p$ip$p;
        if ( include_ip_protos )
            {
            # Skip protocols already covered by conn.log.
            if ( proto == 1 || proto == 6 || proto == 17 )
                return;
            }
        else if ( proto !in always_log_protos )
            return;

        sip = fmt("%s", p$ip$src);
        dip = fmt("%s", p$ip$dst);
        }
    else if ( p?$ip6 )
        {
        proto = p$ip6$nxt;
        if ( include_ip_protos )
            {
            # Skip protocols already covered by conn.log.
            if ( proto == 58 || proto == 6 || proto == 17 )
                return;
            }
        else if ( proto !in always_log_protos )
            return;

        sip = fmt("%s", p$ip6$src);
        dip = fmt("%s", p$ip6$dst);
        }

    # Canonicalize direction so A->B and B->A collapse into one flow.
    local forward = T;
    if ( sm > dm )
        forward = F;
    else if ( sm == dm && sip > dip )
        forward = F;

    local om  = forward ? sm  : dm;
    local rm  = forward ? dm  : sm;
    local oip = forward ? sip : dip;
    local rip = forward ? dip : sip;

    local key = fmt("%s|%s|%s|%s|%d|%d|%d",
                    om, rm, oip, rip, vlan, p$l2$eth_type, proto);

    if ( key !in flows )
        flows[key] =
            [$uid=next_uid(),
             $first_seen=network_time(),
             $last_seen=network_time(),
             $orig_l2_addr=om,
             $resp_l2_addr=rm,
             $orig_ip=oip,
             $resp_ip=rip,
             $vlan=vlan,
             $eth_type=p$l2$eth_type,
             $ip_proto=proto,
             $orig_pkts=0,
             $resp_pkts=0,
             $orig_bytes=0,
             $resp_bytes=0,
             $orig_ip_bytes=0,
             $resp_ip_bytes=0];

    flows[key]$last_seen = network_time();

    local payload_len = l2_payload_len(p);

    if ( forward )
        {
        ++flows[key]$orig_pkts;
        flows[key]$orig_bytes += payload_len;
        flows[key]$orig_ip_bytes += payload_len;
        }
    else
        {
        ++flows[key]$resp_pkts;
        flows[key]$resp_bytes += payload_len;
        flows[key]$resp_ip_bytes += payload_len;
        }
}
