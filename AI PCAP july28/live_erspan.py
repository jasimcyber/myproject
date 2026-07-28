"""
live_erspan.py — Experimental live switch statistics via ERSPAN / remote mirror.

Lazily imported by AI_PCAP_merged.py (like wireshark_parity.py, snmp_trap_analyzer.py,
protocol_extensions.py). If this file is missing the feature simply no-ops — the rest
of the app is unaffected.

────────────────────────────────────────────────────────────────────────────────
END-TO-END FLOW
────────────────────────────────────────────────────────────────────────────────
  1. SSH to the switch (Extreme EXOS / Switch Engine) using the caller-supplied,
     EXOS-compatible connect/exec helpers (falls back to a built-in paramiko
     connect if none are injected).
  2. Auto-detect the analyzer IP = this host's IP as seen from the switch
     (unless the caller overrides it).
  3. Best-effort clear any stale session, then run:
         create mirror <NAME> to remote-ip <ANALYZER_IP> from auto-source-ip ping-check on
         configure mirror <NAME> add port <SRC_PORT> <DIRECTION>
         enable mirror <NAME>
  4. Start a live sniffer that captures the GRE/ERSPAN traffic arriving from the
     switch, decapsulates the inner Ethernet frame, and updates rolling
     packets/sec, bytes/sec, per-protocol and per-flow statistics.
  5. On stop:
         disable mirror <NAME>
         delete mirror <NAME>
     …then VERIFY via `show mirror <NAME>` that the mirror is gone and report the
     cleanup status back to the UI.

The sniffer has layered backends (first that initialises wins):
     scapy  ->  raw AF_PACKET (Linux)  ->  tcpdump subprocess  ->  unavailable
If none are available/permitted the session lifecycle still runs end-to-end (the
switch mirror is still created, enabled and — crucially — cleaned up), and the UI
is told *why* no packets are being counted, rather than the whole feature failing.

Nothing in this module imports the host application, so it is safe to import in
isolation and its pure helpers (decapsulation + stats) are unit-testable without a
switch, paramiko, or scapy present.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
import subprocess
import shutil
import collections
import random
import re
from typing import Optional, Callable, Dict, Any, List, Tuple

# ═══════════════════════════════════════════════════════════════════════════════
#  Defaults / constants
# ═══════════════════════════════════════════════════════════════════════════════

DEFAULT_MIRROR_NAME = "AI_CAPTURE"
DEFAULT_SOURCE_PORT = "1:1"
DEFAULT_DIRECTION   = "ingress-and-egress"
VALID_DIRECTIONS    = ("ingress-and-egress", "ingress", "egress")

# How many recent decoded packets each switch's live capture keeps in memory —
# both for the on-screen feed/flow diagram and for on-demand full decode
# (packet_raw / GET /api/live/packet). Packets are still counted in every
# total/rate/protocol/flow stat regardless of this window; only the raw
# per-packet rows fall out of it once a capture has produced more than this
# many. Raised from the original 256 so bursty switches leave far fewer
# packets counted-but-unseen between 750ms UI polls.
LIVE_FEED_MAXLEN = 2000

# GRE protocol-type values used by ERSPAN encapsulation.
# NOTE: 0x88BE is shared by ERSPAN Type I (no shim, original Ethernet follows GRE
# directly) AND Type II (8-byte shim before the Ethernet frame). The GRE protocol
# number alone cannot distinguish them — see _detect_erspan_hdr() (Bug 4).
_GRE_PROTO_ERSPAN_II      = 0x88BE
_GRE_PROTO_ERSPAN_I_OR_II = _GRE_PROTO_ERSPAN_II   # clearer alias for the shared value
_GRE_PROTO_ERSPAN_III     = 0x22EB

# EtherTypes we care about for inner-frame flow classification
_ETH_IPV4 = 0x0800
_ETH_IPV6 = 0x86DD
_ETH_ARP  = 0x0806
_ETH_VLAN = 0x8100
_ETH_LLDP = 0x88CC
_ETH_SLOW = 0x8809     # Slow protocols: LACP (subtype 1) / Marker (subtype 2)
_ETH_EAPOL = 0x888E    # 802.1X EAP over LAN

# Well-known L2 destination MACs used to recognise control-plane frames.
_MAC_STP  = "01:80:c2:00:00:00"
_MAC_LACP = "01:80:c2:00:00:02"
_MAC_LLDP = "01:80:c2:00:00:0e"
_MAC_CDP  = "01:00:0c:cc:cc:cc"

_IPPROTO_NAMES = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE",
    50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}

# TCP flag bits, most-significant first for a stable, readable order.
_TCP_FLAG_BITS = [(0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"),
                  (0x01, "FIN"), (0x04, "RST"), (0x20, "URG")]
_ICMP_TYPES = {0: "Echo Reply", 3: "Unreachable", 5: "Redirect",
               8: "Echo Request", 11: "Time Exceeded", 13: "Timestamp"}
# RADIUS (MAC / 802.1X authentication control traffic): UDP 1812/1813 (RFC 2865/
# 2866) and the legacy 1645/1646. Code byte identifies the message.
_RADIUS_PORTS = frozenset((1812, 1813, 1645, 1646))
_RADIUS_CODES = {1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject",
                 4: "Accounting-Request", 5: "Accounting-Response",
                 11: "Access-Challenge"}

# per-second history kept for the browser sparkline
_HISTORY_SECONDS = 60
# window (seconds) over which "current" pps/bps is averaged
_RATE_WINDOW = 3.0


# ═══════════════════════════════════════════════════════════════════════════════
#  Pure decapsulation helpers  (no I/O — fully unit-testable)
# ═══════════════════════════════════════════════════════════════════════════════

def _proto_name(num: int) -> str:
    return _IPPROTO_NAMES.get(num, f"IP/{num}")


def _mac(b: bytes) -> str:
    """Format 6 raw bytes as a lower-case colon-separated MAC (or '')."""
    return ":".join(f"{x:02x}" for x in b) if len(b) == 6 else ""


def _tcp_flag_str(flags: int) -> str:
    names = [n for bit, n in _TCP_FLAG_BITS if flags & bit]
    return ",".join(names) if names else "-"


def _looks_ip(s: Any) -> bool:
    """True when the string looks like a dotted-quad IPv4 address."""
    if not isinstance(s, str) or s.count(".") != 3:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in s.split("."))
    except ValueError:
        return False


def strip_outer_eth(frame: bytes) -> Optional[bytes]:
    """Given a raw Ethernet II frame, return the L3 payload (after any 802.1Q tags).

    Returns None if the frame is too short. The returned bytes start at the IP
    header (or ARP, etc.). We only strip; we do not validate the EtherType here so
    the caller can inspect it via strip_ipv4.
    """
    if len(frame) < 14:
        return None
    off = 12
    etype = int.from_bytes(frame[off:off + 2], "big")
    off += 2
    # skip any stacked VLAN tags
    while etype == _ETH_VLAN and len(frame) >= off + 4:
        etype = int.from_bytes(frame[off + 2:off + 4], "big")
        off += 4
    if etype != _ETH_IPV4:
        # We only decapsulate IPv4-carried GRE/ERSPAN. Non-IPv4 outer -> ignore.
        return None
    return frame[off:]


def strip_ipv4(data: bytes) -> Optional[Tuple[int, str, str, bytes]]:
    """Parse an IPv4 packet.

    Returns (protocol, src_ip, dst_ip, payload) or None on malformed input.
    """
    if len(data) < 20:
        return None
    ver_ihl = data[0]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    return proto, src, dst, data[ihl:]


def strip_gre(data: bytes) -> Optional[Tuple[int, bytes]]:
    """Parse a GRE header (RFC 2784 + optional key/seq per RFC 2890).

    Returns (gre_protocol_type, payload_after_gre) or None.
    Handles the Checksum (C), Key (K) and Sequence (S) flag bits, which ERSPAN
    sets (ERSPAN always carries a Sequence Number).
    """
    if len(data) < 4:
        return None
    flags = data[0]
    c_present = bool(flags & 0x80)   # bit 0
    k_present = bool(flags & 0x20)   # bit 2
    s_present = bool(flags & 0x10)   # bit 3
    proto_type = int.from_bytes(data[2:4], "big")
    off = 4
    if c_present:
        off += 4          # checksum (2) + reserved1 (2)
    if k_present:
        off += 4          # key
    if s_present:
        off += 4          # sequence number
    if len(data) < off:
        return None
    return proto_type, data[off:]


_REGISTERED_ETYPES = {
    0x0800, 0x0806, 0x86DD, 0x8100, 0x88CC, 0x8809, 0x88BE, 0x8847, 0x8848,
    0x8863, 0x8864, 0x8906, 0x8035, 0x88F7, 0x88A8, 0x22F3,
}
# LLC DSAP values that begin common 802.3 frames (STP=0x42, SNAP=0xAA, IPX=0xE0,
# NetBIOS=0xF0, IP-over-802.2=0x06, ISIS=0xFE).
_LLC_DSAPS = {0x42, 0xAA, 0xE0, 0xF0, 0x06, 0xFE}


def _eth_confidence(payload: bytes, off: int) -> int:
    """How strongly `payload[off:]` looks like the start of an Ethernet frame.

    2 = a registered EtherType, or an 802.3 length whose LLC DSAP is well-known;
    1 = a plausible 802.3 length only; 0 = doesn't look like Ethernet.
    """
    if len(payload) < off + 14:
        return 0
    etype = int.from_bytes(payload[off + 12:off + 14], "big")
    if etype in _REGISTERED_ETYPES:
        return 2
    if 1 <= etype <= 0x05DC:                       # 802.3 length field
        dsap = payload[off + 14] if len(payload) > off + 14 else -1
        return 2 if dsap in _LLC_DSAPS else 1
    return 0


def _detect_erspan_hdr(payload: bytes) -> int:
    """For GRE proto 0x88BE, decide the ERSPAN header size (Bug 4).

    Returns 0 for Type I (Ethernet immediately after GRE) or 8 for Type II
    (8-byte shim, then Ethernet). Chooses whichever offset more convincingly
    begins an Ethernet frame; prefers the no-shim interpretation on a tie, and
    falls back to the legacy Type II size when nothing looks like Ethernet.
    """
    c0 = _eth_confidence(payload, 0)   # Type I: no shim
    c8 = _eth_confidence(payload, 8)   # Type II: 8-byte shim
    if c0 == 0 and c8 == 0:
        return 8
    return 0 if c0 >= c8 else 8


def strip_erspan(data: bytes, gre_proto_type: int) -> Optional[bytes]:
    """Strip the ERSPAN header, returning the inner (mirrored) Ethernet frame.

    Type I  = no shim (original Ethernet follows GRE directly).
    Type II  = 8 bytes.
    Type III = 12 bytes, +8 more when the Optional sub-header (O) bit is set.
    """
    if gre_proto_type == _GRE_PROTO_ERSPAN_I_OR_II:
        # 0x88BE covers both Type I and Type II — detect which from the payload,
        # never assume 8 bytes (that corrupts Type I frames).
        hdr = _detect_erspan_hdr(data)
    elif gre_proto_type == _GRE_PROTO_ERSPAN_III:
        hdr = 12
        # Type III: the 'O' (optional sub-header present) bit lives in the flags
        # byte at offset 11, bit 0. When set, an 8-byte platform sub-header follows.
        if len(data) >= 12 and (data[11] & 0x01):
            hdr += 8
    else:
        # Not ERSPAN — some switches mirror with a plain GRE/transparent-ethernet
        # (proto 0x6558) bridging header and no ERSPAN shim at all.
        if gre_proto_type == 0x6558:   # Transparent Ethernet Bridging
            hdr = 0
        else:
            return None
    if len(data) < hdr:
        return None
    return data[hdr:]


def parse_inner_frame(eth: bytes) -> Dict[str, Any]:
    """Best-effort classification of the mirrored inner Ethernet frame.

    Returns a dict with keys:
        ethertype, l3proto, src, dst, l4, sport, dport, proto, info
    where `proto` is a short display label (TCP/UDP/ICMP/ARP/STP/LACP/LLDP/…)
    and `info` is a human-readable one-liner for the packet feed. Any field that
    can't be determined is left as '' / None. Never raises.
    """
    out: Dict[str, Any] = {
        "ethertype": None, "l3proto": "", "src": "", "dst": "",
        "l4": "", "sport": None, "dport": None, "proto": "", "info": "",
        # full inner Ethernet bytes (hex, capped) so the app can render the
        # complete field-by-field packet tree + hex dump on demand.
        "raw_hex": eth[:512].hex(), "inner_len": len(eth),
    }
    try:
        if len(eth) < 14:
            return out
        dmac = _mac(eth[0:6])
        smac = _mac(eth[6:12])
        off = 12
        etype = int.from_bytes(eth[off:off + 2], "big")
        off += 2
        while etype == _ETH_VLAN and len(eth) >= off + 4:
            etype = int.from_bytes(eth[off + 2:off + 4], "big")
            off += 4
        out["ethertype"] = etype

        # 802.3 length-encoded frame (value is a length, not an EtherType) →
        # LLC-based control traffic such as STP BPDUs or CDP.
        if etype is not None and etype <= 0x05DC:
            llc = eth[off:]
            if (len(llc) >= 2 and llc[0] == 0x42 and llc[1] == 0x42) or dmac == _MAC_STP:
                # src/dst are the real MACs (dst is the STP multicast) so flow-building
                # has something to key on; the human label lives in `info` (§8/§13).
                out.update(l3proto="STP", proto="STP", l4="STP", src=smac, dst=dmac)
                if len(llc) >= 7:
                    out["info"] = {0x00: "Config BPDU", 0x02: "RSTP/MSTP BPDU",
                                   0x80: "TCN BPDU"}.get(llc[6], "BPDU")
                else:
                    out["info"] = "BPDU"
                return out
            if dmac == _MAC_CDP:
                out.update(l3proto="CDP", proto="CDP", l4="CDP",
                           src=smac, dst=dmac, info="CDP advertisement")
                return out
            out.update(l3proto="LLC", proto="LLC",
                       src=smac, dst=dmac, info="802.3 LLC frame")
            return out

        if etype == _ETH_IPV4:
            parsed = strip_ipv4(eth[off:])
            if parsed:
                proto, src, dst, payload = parsed
                name = _proto_name(proto)
                out.update(l3proto="IPv4", src=src, dst=dst, l4=name, proto=name)
                if proto in (6, 17) and len(payload) >= 4:      # TCP / UDP
                    sp = int.from_bytes(payload[0:2], "big")
                    dp = int.from_bytes(payload[2:4], "big")
                    out["sport"], out["dport"] = sp, dp
                    if proto == 6 and len(payload) >= 14:        # TCP flags
                        out["info"] = f"{sp}\u2192{dp} [{_tcp_flag_str(payload[13])}]"
                    else:
                        out["info"] = f"{sp}\u2192{dp}"
                    # RADIUS (auth/acct) \u2014 the control traffic for MAC / 802.1X
                    # authentication. UDP data starts after the 8-byte UDP header.
                    if proto == 17 and (sp in _RADIUS_PORTS or dp in _RADIUS_PORTS):
                        rcode = payload[8] if len(payload) >= 9 else 0
                        out.update(proto="RADIUS", l4="RADIUS")
                        out["info"] = (f"RADIUS {_RADIUS_CODES.get(rcode, f'code {rcode}')}"
                                       f" ({sp}\u2192{dp})")
                elif proto == 1 and len(payload) >= 1:           # ICMP
                    out["info"] = _ICMP_TYPES.get(payload[0], f"type {payload[0]}")
        elif etype == _ETH_IPV6:
            ip6 = eth[off:]
            if len(ip6) >= 40:
                name = _proto_name(ip6[6])
                out.update(
                    l3proto="IPv6", proto=name, l4=name,
                    src=socket.inet_ntop(socket.AF_INET6, ip6[8:24]),
                    dst=socket.inet_ntop(socket.AF_INET6, ip6[24:40]),
                )
        elif etype == _ETH_ARP:
            arp = eth[off:]
            out.update(l3proto="ARP", l4="ARP", proto="ARP", info="ARP")
            if len(arp) >= 28:
                op = int.from_bytes(arp[6:8], "big")
                spa = socket.inet_ntoa(arp[14:18])
                tpa = socket.inet_ntoa(arp[24:28])
                out["src"], out["dst"] = spa, tpa
                if op == 1:
                    out["info"] = f"Who has {tpa}? Tell {spa}"
                elif op == 2:
                    out["info"] = f"{spa} is at {_mac(arp[8:14])}"
        elif etype == _ETH_LLDP:
            out.update(l3proto="LLDP", proto="LLDP", l4="LLDP",
                       src=smac, dst=dmac, info="LLDP advertisement")
        elif etype == _ETH_EAPOL:
            eap = eth[off:]
            ptype = eap[1] if len(eap) >= 2 else -1
            name = {0: "EAP", 1: "EAPOL-Start", 2: "EAPOL-Logoff",
                    3: "EAPOL-Key", 4: "EAPOL-ASF"}.get(ptype, "EAPOL")
            out.update(l3proto="EAPOL", proto="EAPOL", l4="EAPOL",
                       src=smac, dst=dmac, info=name)
        elif etype == _ETH_SLOW:
            slow = eth[off:]
            subtype = slow[0] if slow else 0
            if subtype == 1:
                out.update(l3proto="LACP", proto="LACP", l4="LACP",
                           src=smac, dst=dmac, info="LACPDU")
            elif subtype == 2:
                out.update(l3proto="Marker", proto="Marker", l4="Marker",
                           src=smac, dst=dmac, info="Marker PDU")
            else:
                out.update(l3proto="Slow", proto="Slow", l4="Slow",
                           src=smac, dst=dmac, info="Slow protocol")
        else:
            out["proto"] = f"0x{etype:04x}" if etype is not None else "OTHER"
            out.update(src=smac, dst=dmac)
        # L2 fallback: a recognized EtherType whose L3/L4 parse failed (e.g. a
        # synthetic/test frame claiming 0x0800 but not real IPv4) — still surface
        # the source/dest MAC + EtherType so the feed isn't blank/OTHER.
        if not out["proto"] or (not out["src"] and not out["dst"]):
            out["src"] = out["src"] or smac
            out["dst"] = out["dst"] or dmac
            et = out.get("ethertype")
            if et == _ETH_IPV4:
                out["proto"] = out["proto"] or "IPv4?"
                out["info"] = out["info"] or "EtherType 0x0800 but payload is not valid IPv4"
            elif et == _ETH_IPV6:
                out["proto"] = out["proto"] or "IPv6?"
            elif et:
                out["proto"] = out["proto"] or f"0x{et:04x}"
                out["info"] = out["info"] or f"EtherType 0x{et:04x}"
    except Exception:
        pass
    if not out["proto"]:
        out["proto"] = out["l4"] or out["l3proto"] or "OTHER"
    return out


def _is_ipv4_gre(b: bytes) -> bool:
    """True if `b` starts with a well-formed IPv4 header carrying GRE (proto 47).

    Requiring proto 47 makes this a strong discriminator, so framing detection
    below won't mistake an Ethernet/loopback header for an IP header by accident.
    """
    if len(b) < 20 or (b[0] >> 4) != 4:
        return False
    ihl = (b[0] & 0x0F) * 4
    if ihl < 20 or len(b) < ihl:
        return False
    return b[9] == 47


def find_outer_ipv4(frame: bytes) -> Optional[bytes]:
    """Locate the outer IPv4 header regardless of link-layer framing (Bug 3).

    Handles the three ways ERSPAN/GRE frames actually arrive on a capture:
      * raw IPv4        — utun / DLT_RAW: byte 0 is already the IP version nibble
      * DLT_NULL / loopback — 4-byte address-family header (AF_INET, either endian)
      * Ethernet (+VLAN)    — AF_PACKET / normal NICs, via strip_outer_eth()

    Returns the bytes starting at the outer IPv4 header, or None. Each candidate
    is validated as IPv4+GRE so a wrong guess is rejected rather than returned.
    """
    if frame is None:
        return None
    # raw IPv4 (no link header at all)
    if _is_ipv4_gre(frame):
        return frame
    # DLT_NULL / BSD loopback: 4-byte AF_INET (2) family word, either endianness
    if len(frame) >= 24:
        fam_le = int.from_bytes(frame[0:4], "little")
        fam_be = int.from_bytes(frame[0:4], "big")
        if (fam_le == socket.AF_INET or fam_be == socket.AF_INET) and _is_ipv4_gre(frame[4:]):
            return frame[4:]
    # Ethernet (with any 802.1Q tags) — strip_outer_eth already requires IPv4
    eth = strip_outer_eth(frame)
    if eth is not None and _is_ipv4_gre(eth):
        return eth
    return None


def decap_erspan(frame: bytes, has_outer_eth: bool = True,
                 auto_framing: bool = False) -> Optional[Dict[str, Any]]:
    """Full ERSPAN decapsulation from a captured frame.

    Framing selection:
      * auto_framing=True  — detect raw-IP / DLT_NULL / Ethernet automatically
        (use this for interface captures, especially macOS utun; Bug 3).
      * auto_framing=False — legacy behavior: has_outer_eth=True strips an outer
        Ethernet header, False treats `frame` as starting at the outer IPv4 header.

    Returns a dict describing the mirrored inner packet, or None if the frame is
    not GRE/ERSPAN or can't be parsed.

    Dict keys: outer_src, outer_dst, inner (parse_inner_frame result), length.
    """
    try:
        if auto_framing:
            ip_bytes = find_outer_ipv4(frame)
        else:
            ip_bytes = strip_outer_eth(frame) if has_outer_eth else frame
        if ip_bytes is None:
            return None
        ipv4 = strip_ipv4(ip_bytes)
        if not ipv4:
            return None
        proto, osrc, odst, gre_payload = ipv4
        if proto != 47:  # not GRE
            return None
        gre = strip_gre(gre_payload)
        if not gre:
            return None
        gre_type, erspan_payload = gre
        inner_eth = strip_erspan(erspan_payload, gre_type)
        if inner_eth is None:
            # GRE but not a recognised ERSPAN/TEB shim — still count it at the
            # outer level so pps/bps is correct even if we can't classify inner.
            return {"outer_src": osrc, "outer_dst": odst,
                    "inner": parse_inner_frame(b""), "length": len(frame)}
        inner = parse_inner_frame(inner_eth)
        return {"outer_src": osrc, "outer_dst": odst,
                "inner": inner, "length": len(frame)}
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════════════════════════
#  Rolling statistics engine  (thread-safe, unit-testable)
# ═══════════════════════════════════════════════════════════════════════════════

class LiveStats:
    """Thread-safe rolling packet statistics for the live view."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._start = time.time()
        self.total_packets = 0
        self.total_bytes = 0
        # rolling window of (timestamp, length) for instantaneous rate
        self._recent: "collections.deque[Tuple[float, int]]" = collections.deque()
        # per-second buckets for the sparkline: {second_int: (pkts, bytes)}
        self._buckets: "collections.OrderedDict[int, List[int]]" = collections.OrderedDict()
        self._proto = collections.Counter()   # inner L4 protocol -> packets
        self._flows = collections.Counter()    # "src -> dst" -> packets
        self._flow_bytes = collections.Counter()
        # rolling tail of recent decoded packets for the live feed / flow diagram
        self._feed: "collections.deque[Dict[str, Any]]" = collections.deque(maxlen=LIVE_FEED_MAXLEN)
        # raw inner bytes per seq for on-demand full decode (NOT sent in polls);
        # bounded to the feed window so it can't grow without limit.
        self._raw_by_seq: "collections.OrderedDict[int, Dict[str, Any]]" = collections.OrderedDict()
        self._seq = 0                          # monotonic per-packet id (dedup)
        self._decoded = False                  # have we classified any inner frame?
        # §12 pipeline diagnostic counters (per capture stage)
        self._counters = {"raw_gre_packets_received": 0, "erspan_packets_decoded": 0,
                          "inner_frames_extracted": 0, "normalization_failures": 0}
        self._last_failure = ""

    def note_stage(self, stage: str, detail: str = "") -> None:
        """Increment a pipeline-stage counter (§12). Safe to call from sniffers."""
        with self._lock:
            if stage in self._counters:
                self._counters[stage] += 1
            if stage == "normalization_failures" and detail:
                self._last_failure = detail

    def record(self, length: int, inner: Optional[Dict[str, Any]]) -> None:
        now = time.time()
        with self._lock:
            self.total_packets += 1
            self.total_bytes += length
            self._recent.append((now, length))
            # evict old samples outside the rate window
            cutoff = now - _RATE_WINDOW
            while self._recent and self._recent[0][0] < cutoff:
                self._recent.popleft()
            sec = int(now)
            b = self._buckets.get(sec)
            if b is None:
                b = [0, 0]
                self._buckets[sec] = b
                # keep only the last _HISTORY_SECONDS buckets
                while len(self._buckets) > _HISTORY_SECONDS + 2:
                    self._buckets.popitem(last=False)
            b[0] += 1
            b[1] += length
            self._seq += 1
            if inner:
                self._decoded = True
                proto = (inner.get("proto") or inner.get("l4")
                         or inner.get("l3proto") or "OTHER")
                self._proto[proto] += 1
                src, dst = inner.get("src") or "", inner.get("dst") or ""
                # only IP-to-IP endpoints form a flow (matches the flow diagram)
                if _looks_ip(src) and _looks_ip(dst):
                    key = f"{src} \u2192 {dst}"
                    self._flows[key] += 1
                    self._flow_bytes[key] += length
                self._feed.append({
                    "seq": self._seq, "ts": now, "proto": proto,
                    "src": src, "dst": dst,
                    "sport": inner.get("sport"), "dport": inner.get("dport"),
                    "size": length, "info": inner.get("info") or "",
                    # extra fields for the packet-detail drawer (client-side only)
                    "l3proto": inner.get("l3proto") or "",
                    "l4": inner.get("l4") or "",
                    "ethertype": inner.get("ethertype"),
                })
                # stash raw inner bytes for on-demand full decode (kept out of the
                # per-poll snapshot; bounded to the feed window).
                raw = inner.get("raw_hex")
                if raw:
                    self._raw_by_seq[self._seq] = {
                        "raw_hex": raw, "ts": now,
                        "inner_len": inner.get("inner_len") or (len(raw) // 2),
                        "proto": proto, "ethertype": inner.get("ethertype"),
                    }
                    while len(self._raw_by_seq) > LIVE_FEED_MAXLEN:
                        self._raw_by_seq.popitem(last=False)
            else:
                # opaque capture (tcpdump fallback): keep the feed alive but do
                # not fabricate protocol stats we cannot actually see.
                self._feed.append({
                    "seq": self._seq, "ts": now, "proto": "ERSPAN",
                    "src": "", "dst": "", "sport": None, "dport": None,
                    "size": length, "info": "inner not decoded (tcpdump)",
                })

    def raw_for_seq(self, seq: int) -> Optional[Dict[str, Any]]:
        """Raw inner bytes + metadata for one captured packet, or None if it has
        rolled out of the bounded window. Used for the on-demand full decode."""
        with self._lock:
            rec = self._raw_by_seq.get(int(seq))
            return dict(rec) if rec else None

    def export_pcap(self) -> bytes:
        """Build a classic pcap file from the raw inner frames in the buffer.

        Returns bytes of a valid pcap file (linktype Ethernet = 1). Packets
        are the inner mirrored Ethernet frames after ERSPAN decapsulation.
        """
        with self._lock:
            records = list(self._raw_by_seq.values())  # ordered by seq (OrderedDict)
        # Classic pcap global header: magic, v2.4, GMT, snaplen 262144, Ethernet
        hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
        parts = [hdr]
        for rec in records:
            raw_hex = rec.get("raw_hex", "")
            if not raw_hex:
                continue
            try:
                frame = bytes.fromhex(raw_hex)
            except (ValueError, TypeError):
                continue
            ts = rec.get("ts", 0.0)
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1_000_000)
            incl_len = len(frame)
            orig_len = rec.get("inner_len") or incl_len
            parts.append(struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len))
            parts.append(frame)
        return b"".join(parts)

    def snapshot(self, since_seq: int = 0) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            elapsed = max(now - self._start, 0.001)
            win_pkts = len(self._recent)
            win_bytes = sum(l for _, l in self._recent)
            span = _RATE_WINDOW
            pps = win_pkts / span
            bps = (win_bytes * 8) / span     # bits per second
            # build dense per-second pps + bps histories ending "now"
            hist: List[float] = []
            bps_hist: List[float] = []
            base = int(now)
            for s in range(base - _HISTORY_SECONDS + 1, base + 1):
                bucket = self._buckets.get(s)
                hist.append(float(bucket[0]) if bucket else 0.0)
                bps_hist.append(float(bucket[1] * 8) if bucket else 0.0)
            top_proto = self._proto.most_common(8)
            top_flows = [
                {"flow": k, "packets": v, "bytes": self._flow_bytes.get(k, 0)}
                for k, v in self._flows.most_common(8)
            ]
            # Only ship packets the caller hasn't already seen. With a much
            # bigger feed window (LIVE_FEED_MAXLEN) than before, resending the
            # whole deque every 750ms poll would multiply payload size for no
            # benefit — the UI only ever renders rows newer than its last seq.
            if since_seq:
                recent_packets = [p for p in self._feed if p["seq"] > since_seq]
            else:
                recent_packets = list(self._feed)
            return {
                "elapsed": round(elapsed, 1),
                "pps": round(pps, 1),
                "bps": round(bps, 1),
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "avg_pps": round(self.total_packets / elapsed, 1),
                "pps_history": hist,
                "bps_history": bps_hist,
                "top_protocols": [[k, v] for k, v in top_proto],
                "protocol_counts": dict(self._proto),
                "top_flows": top_flows,
                "unique_flows": len(self._flows),
                "recent_packets": recent_packets,
                "feed_seq": self._seq,
                "feed_capacity": LIVE_FEED_MAXLEN,
                "decoded": self._decoded,
                "counters": dict(self._counters),
                "last_decode_failure": self._last_failure,
            }


# ═══════════════════════════════════════════════════════════════════════════════
#  Sniffer backends
# ═══════════════════════════════════════════════════════════════════════════════

class _BaseSniffer:
    name = "base"

    def __init__(self, switch_ip: str,
                 on_packet: Callable[[int, Optional[dict]], None],
                 analyzer_ip: str = "", iface: str = "",
                 on_event: Optional[Callable[..., None]] = None,
                 expected_src: str = ""):
        # switch_ip is the SSH/management IP — kept only for logging/diagnostics.
        # analyzer_ip is this host's ERSPAN-return address and is what we actually
        # filter captured GRE on (outer *destination*), never switch_ip (Bug 1).
        # iface, when set, targets a specific capture interface (Bug 2).
        # on_event(stage, detail="") records pipeline-stage counters (§12).
        # expected_src (multi-switch isolation): the switch's outer GRE source IP,
        # if the caller already knows it. Several switches can mirror to the same
        # analyzer_ip/interface at once; without a source filter every session
        # would see every switch's traffic. When set, only that source is
        # accepted from the first packet on. When left blank, the backend
        # bootstraps by locking onto whichever source arrives first (same as the
        # single-switch behaviour before this), then rejects any other source.
        self.switch_ip = switch_ip
        self.analyzer_ip = analyzer_ip
        self.iface = iface
        self.on_packet = on_packet
        self._event = on_event if callable(on_event) else (lambda *a, **k: None)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.note = ""
        self.learned_src = ""   # actual outer GRE source IP, learned from traffic
        self.expected_src = (expected_src or "").strip()

    def _note_first(self, outer_src: Optional[str]) -> None:
        """Record (once) the real outer source IP of arriving ERSPAN traffic.

        The switch's auto-source-ip may differ from its SSH IP, so we learn it
        from the wire for diagnostics rather than requiring it a priori.
        """
        if outer_src and not self.learned_src:
            self.learned_src = outer_src
            if not self.note:
                self.note = f"receiving ERSPAN from {outer_src}"

    def _accept_and_lock(self, outer_src: Optional[str]) -> bool:
        """Multi-switch isolation gate: decide whether a decoded packet belongs to
        *this* session and record/lock the source as a side effect.

        - If expected_src was supplied (caller already knows the switch's outer
          source IP), only packets from that source are accepted.
        - Otherwise, the first source seen is locked in (via _note_first, same as
          before) and any *different* source afterwards is rejected. This keeps
          single-switch behaviour identical while stopping one session from
          silently absorbing another concurrently-running switch's traffic once
          a source is known.
        - An undecodable/missing outer_src is accepted but not locked (rare).
        """
        if self.expected_src:
            if outer_src and outer_src != self.expected_src:
                return False
            self._note_first(outer_src or self.expected_src)
            return True
        if outer_src and self.learned_src and outer_src != self.learned_src:
            return False
        self._note_first(outer_src)
        return True

    def available(self) -> bool:
        return False

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        raise NotImplementedError


class _ScapySniffer(_BaseSniffer):
    name = "scapy"

    def available(self) -> bool:
        try:
            import importlib.util
            return importlib.util.find_spec("scapy") is not None
        except Exception:
            return False

    def _run(self) -> None:
        try:
            from scapy.all import AsyncSniffer
        except Exception as e:
            self.note = f"scapy import failed: {e}"
            return

        def _prn(pkt):
            try:
                raw = bytes(pkt)
                self._event("raw_gre_packets_received")     # BPF already GRE→analyzer
                d = decap_erspan(raw, auto_framing=True)   # Bug 3: detect framing
                if d is None:
                    self._event("normalization_failures", "ERSPAN decode failed after GRE")
                    return
                self._event("erspan_packets_decoded")
                if not self._accept_and_lock(d.get("outer_src")):
                    self._event("cross_capture_filtered")   # another switch's traffic
                    return
                inner = d.get("inner")
                if inner:
                    self._event("inner_frames_extracted")
                self.on_packet(d.get("length", len(raw)), inner)
            except Exception:
                pass

        # Filter on the analyzer (outer destination), i.e. traffic arriving *here*,
        # not on the switch's SSH IP as a source (Bug 1).
        bpf = "ip proto 47"
        if self.analyzer_ip:
            bpf += f" and dst host {self.analyzer_ip}"
        try:
            kwargs = dict(filter=bpf, store=False, prn=_prn)
            if self.iface:                       # Bug 2: target a specific interface
                kwargs["iface"] = self.iface
            sniffer = AsyncSniffer(**kwargs)
            sniffer.start()
            while not self._stop.is_set():
                time.sleep(0.2)
            try:
                sniffer.stop()
            except Exception:
                pass
        except Exception as e:
            self.note = f"scapy sniff error (need root?): {e}"


class _AfPacketSniffer(_BaseSniffer):
    name = "afpacket"

    def available(self) -> bool:
        return hasattr(socket, "AF_PACKET")

    def _run(self) -> None:
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            s.settimeout(0.5)
        except PermissionError as e:
            self.note = f"AF_PACKET needs root: {e}"
            return
        except Exception as e:
            self.note = f"AF_PACKET unavailable: {e}"
            return
        try:
            while not self._stop.is_set():
                try:
                    frame = s.recv(65535)
                except socket.timeout:
                    continue
                except Exception:
                    break
                # No BPF here, so identify GRE-to-analyzer first for honest counters.
                ipb = find_outer_ipv4(frame)
                if ipb is None:
                    continue                                # not GRE to us — uncounted
                try:
                    outer_dst = socket.inet_ntoa(ipb[16:20])
                except Exception:
                    outer_dst = ""
                if self.analyzer_ip and outer_dst != self.analyzer_ip:
                    continue                                # GRE, but not addressed here
                self._event("raw_gre_packets_received")
                d = decap_erspan(frame, auto_framing=True)   # Bug 3: detect framing
                if d is None:
                    self._event("normalization_failures", "ERSPAN decode failed after GRE")
                    continue
                self._event("erspan_packets_decoded")
                if not self._accept_and_lock(d.get("outer_src")):
                    self._event("cross_capture_filtered")   # another switch's traffic
                    continue
                inner = d.get("inner")
                if inner:
                    self._event("inner_frames_extracted")
                self.on_packet(d.get("length", len(frame)), inner)
        finally:
            try:
                s.close()
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────────────────────
#  _DumpcapSniffer — cross-platform, unprivileged ERSPAN capture via dumpcap.
#
#  One code path for macOS AND Ubuntu/Linux: it reads the pcap link-layer type
#  straight from dumpcap's stream and strips the outer frame per-linktype
#  instead of guessing, so `-i <iface>` and `-i any` both decode on either OS:
#
#      Ethernet (en0 / eth0 / enpXsY) ....... DLT_EN10MB  (+ 802.1Q / QinQ)
#      macOS utun / BSD loopback ............ DLT_NULL    (AF word, either endian)
#      raw-IP tunnels ....................... DLT_RAW
#      Linux  `-i any` ...................... DLT_LINUX_SLL / DLT_LINUX_SLL2
#      macOS  `-i any` ...................... DLT_PKTAP   (best-effort)
#
#  dumpcap needs no root once the OS grants capture rights to one small audited
#  binary (macOS: access_bpf group via ChmodBPF; Linux: setcap on dumpcap /
#  wireshark group). The Python process itself stays unprivileged.
# ─────────────────────────────────────────────────────────────────────────────

# pcap global-header 'network' (link-layer type) values we handle.
LINKTYPE_NULL       = 0
LINKTYPE_ETHERNET   = 1
LINKTYPE_RAW        = 101          # also seen as 12 / 14 on some stacks
LINKTYPE_LINUX_SLL  = 113
LINKTYPE_LINUX_SLL2 = 276
LINKTYPE_PKTAP      = 258          # macOS `-i any`; historically also 149

_PCAP_MAGIC = {                    # classic-pcap magic -> record-field endianness
    0xA1B2C3D4: "<", 0xA1B23C4D: "<",       # microsecond / nanosecond, little
    0xD4C3B2A1: ">", 0x4D3CB2A1: ">",       # microsecond / nanosecond, big
}


def _looks_like_ipv4(b: bytes) -> bool:
    return len(b) >= 20 and (b[0] >> 4) == 4


def strip_link_to_ipv4(linktype: int, pkt: bytes, _depth: int = 0):
    """Return bytes starting at the outer IPv4 header for a pcap linktype, or None.

    Deterministic: driven by the capture's declared link-layer type, not by
    content-sniffing. Handles the framings produced on both macOS and Linux,
    including the OS-specific `-i any` cooked / pktap headers.
    """
    try:
        if linktype == LINKTYPE_ETHERNET:
            if len(pkt) < 14:
                return None
            pos = 12
            etype = int.from_bytes(pkt[pos:pos + 2], "big")
            while etype in (0x8100, 0x88A8):                           # 802.1Q / QinQ
                pos += 4
                if len(pkt) < pos + 2:
                    return None
                etype = int.from_bytes(pkt[pos:pos + 2], "big")
            if etype != 0x0800:
                return None
            ip = pkt[pos + 2:]

        elif linktype == LINKTYPE_NULL:
            if len(pkt) < 4:
                return None
            if pkt[:4] in (b"\x02\x00\x00\x00", b"\x00\x00\x00\x02"):   # AF_INET, either endian
                ip = pkt[4:]
            else:                                                      # some utun emit bare IP
                return pkt if _looks_like_ipv4(pkt) else None

        elif linktype in (LINKTYPE_RAW, 12, 14):
            ip = pkt

        elif linktype == LINKTYPE_LINUX_SLL:                           # Linux `-i any`
            if len(pkt) < 16 or int.from_bytes(pkt[14:16], "big") != 0x0800:
                return None
            ip = pkt[16:]

        elif linktype == LINKTYPE_LINUX_SLL2:                          # Linux `-i any` (newer)
            if len(pkt) < 20 or int.from_bytes(pkt[0:2], "big") != 0x0800:
                return None
            ip = pkt[20:]

        elif linktype in (LINKTYPE_PKTAP, 149):                        # macOS `-i any`
            # pktap: pth_length (LE u32) @0, pth_dlt (LE u32) @8, then inner frame.
            if _depth or len(pkt) < 12:
                return pkt if _looks_like_ipv4(pkt) else None
            pth_len = int.from_bytes(pkt[0:4], "little")
            pth_dlt = int.from_bytes(pkt[8:12], "little")
            if 12 <= pth_len <= len(pkt):
                return strip_link_to_ipv4(pth_dlt, pkt[pth_len:], _depth + 1)
            return pkt if _looks_like_ipv4(pkt) else None

        else:                                                          # unknown -> sniff
            return pkt if _looks_like_ipv4(pkt) else None

        return ip if _looks_like_ipv4(ip) else None
    except Exception:
        return None


def _read_exact(stream, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _parse_pcap_global_header(stream):
    """Return (record_struct, linktype) or None. 24-byte classic-pcap header."""
    magic_raw = _read_exact(stream, 4)
    if len(magic_raw) < 4:
        return None
    endian = (_PCAP_MAGIC.get(int.from_bytes(magic_raw, "little"))
              or _PCAP_MAGIC.get(int.from_bytes(magic_raw, "big")))
    if endian is None:
        return None
    rest = _read_exact(stream, 20)
    if len(rest) < 20:
        return None
    linktype = struct.unpack(endian + "I", rest[16:20])[0]
    return struct.Struct(endian + "IIII"), linktype        # ts_s, ts_us, incl, orig


class _DumpcapSniffer(_BaseSniffer):
    """Capture ERSPAN GRE with dumpcap (no root) and decode inner frames fully.

    UNLIKE the text-parsing _TcpdumpTextSniffer, dumpcap emits real pcap bytes, so
    every mirrored frame goes through decap_erspan() and full inner-flow
    classification is preserved (same fidelity as the scapy backend) with no
    elevated privilege on the Python process.
    """
    name = "dumpcap"

    def available(self) -> bool:
        return shutil.which("dumpcap") is not None

    def _iface(self) -> str:
        iface = self.iface
        if not iface and self.analyzer_ip:
            try:
                iface = interface_for_ip(self.analyzer_ip) or ""
                if not iface:
                    # ambiguous single-match failed; take the first owner if any
                    owners = interfaces_for_ip(self.analyzer_ip)
                    iface = owners[0] if owners else ""
            except Exception:
                iface = ""
        if iface:
            return iface
        # `-i any` is a Linux-only pseudo-device (there it correctly yields SLL /
        # SLL2, which strip_link_to_ipv4 handles). On macOS/BSD it does NOT exist
        # and dumpcap exits 1 ("capture session could not be initiated on ... any"),
        # so never emit it there — surface the resolution failure instead.
        import sys
        if sys.platform.startswith("linux"):
            return "any"
        self.note = (f"could not resolve a capture interface for analyzer IP "
                     f"{self.analyzer_ip or '(unknown)'}; specify capture_iface")
        return ""

    # Populated from dumpcap's exit summary (see _drain_stderr). None until then —
    # dumpcap only prints received/dropped when it terminates, so this is a
    # session-total kernel-drop figure available at stop/cleanup, not a live gauge.
    drops = None       # type: Optional[int]
    recv = None        # type: Optional[int]

    def _build_cmd(self) -> list:
        bpf = "ip proto 47"
        if self.analyzer_ip:
            bpf += f" and dst host {self.analyzer_ip}"      # Bug 1: outer DEST
        # -B 64: larger kernel capture buffer to reduce drops under load.
        return ["dumpcap", "-i", self._iface(),
                "-f", bpf, "-P", "-w", "-", "-s", "0", "-B", "64", "-q"]

    # dumpcap exit line, e.g.:
    #   Packets received/dropped on interface 'en0': 1234/5 (pcap:3/dumpcap:0/
    #   flushed:0/ps_ifdrop:2) (0.4%)
    # greedy .* so the match lands on the LAST colon before the counts — macOS
    # labels the interface "'Wi-Fi: en0'", whose internal colon would otherwise
    # truncate the match and drop the counters silently.
    _DROP_RE = re.compile(r"received/dropped on interface.*:\s*(\d+)\s*/\s*(\d+)")
    _PSIFDROP_RE = re.compile(r"ps_ifdrop:(\d+)")

    def _drain_stderr(self, proc) -> None:
        try:
            for raw in iter(proc.stderr.readline, b""):
                line = raw.decode("utf-8", "replace").strip()
                low = line.lower()
                m = self._DROP_RE.search(line)
                if m:
                    self.recv = int(m.group(1))
                    dropped = int(m.group(2))
                    psm = self._PSIFDROP_RE.search(line)
                    if psm:
                        dropped += int(psm.group(1))     # kernel iface drops too
                    self.drops = dropped
                    continue
                if line and not self.learned_src and (
                    "permission" in low or "permitted" in low
                    or "you don't have" in low or "no such" in low
                    or "failed" in low or "could not be initiated" in low
                    or "not initialized" in low
                ):
                    self.note = f"dumpcap: {line}"
        except Exception:
            pass

    def _run(self) -> None:
        if not self._iface():          # resolution failed on macOS/BSD; note is set
            self.note = self.note or "no capture interface resolved"
            return
        try:
            proc = subprocess.Popen(self._build_cmd(),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except FileNotFoundError:
            self.note = "dumpcap not found (install Wireshark)"
            return
        except Exception as e:
            self.note = f"dumpcap launch failed: {e}"
            return
        self._proc = proc
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, args=(proc,), daemon=True)
        self._stderr_thread.start()

        out = proc.stdout
        parsed = _parse_pcap_global_header(out)
        if parsed is None:
            if not self.note:
                self.note = (f"dumpcap produced no pcap stream (exit {proc.poll()}); "
                             "check capture permissions / interface")
            return
        rec_hdr, linktype = parsed
        self.note = self.note or f"dumpcap capturing (linktype {linktype})"

        try:
            while not self._stop.is_set():
                hdr = _read_exact(out, rec_hdr.size)
                if len(hdr) < rec_hdr.size:
                    break
                _s, _us, incl_len, orig_len = rec_hdr.unpack(hdr)
                if incl_len == 0 or incl_len > 0x40000:
                    break
                pkt = _read_exact(out, incl_len)
                if len(pkt) < incl_len:
                    break

                ipb = strip_link_to_ipv4(linktype, pkt)
                if ipb is None:
                    self._event("normalization_failures",
                                f"link strip failed (linktype {linktype})")
                    continue
                self._event("raw_gre_packets_received")
                d = decap_erspan(ipb, has_outer_eth=False)     # ipb starts at outer IPv4
                if d is None:
                    self._event("normalization_failures", "ERSPAN decode failed after GRE")
                    continue
                self._event("erspan_packets_decoded")
                if not self._accept_and_lock(d.get("outer_src")):
                    self._event("cross_capture_filtered")   # another switch's traffic
                    continue
                inner = d.get("inner")
                if inner:
                    self._event("inner_frames_extracted")
                self.on_packet(d.get("length", orig_len), inner)
        except Exception as e:
            if not self.note or self.note.startswith("dumpcap capturing"):
                self.note = f"dumpcap read error: {e}"
        finally:
            try:
                proc.terminate()
            except Exception:
                pass

    def stop(self) -> None:
        super().stop()
        p = getattr(self, "_proc", None)
        if p is not None:
            try:
                p.terminate()
            except Exception:
                pass
            # dumpcap prints its received/dropped summary only as it exits, so wait
            # for the process and the stderr-drain thread to finish before callers
            # read .drops (pause/cleanup are deliberate actions — a short settle is
            # fine, and never blocks forever).
            try:
                p.wait(timeout=2)
            except Exception:
                pass
        t = getattr(self, "_stderr_thread", None)
        if t is not None:
            try:
                t.join(timeout=1.5)
            except Exception:
                pass


class _TcpdumpPcapSniffer(_BaseSniffer):
    """Capture ERSPAN GRE with tcpdump, in raw-pcap mode, with full inner decode.

    Same idea as _DumpcapSniffer: instead of tcpdump's human-readable -q text
    output (which only gives us packet lengths), tcpdump is told to write real
    pcap bytes to stdout (`-w -`). That's the identical wire format dumpcap
    produces, so it's fed through the same _parse_pcap_global_header() +
    decap_erspan() + parse_inner_frame() pipeline — full protocol
    classification (TCP/UDP/ARP/STP/LACP/EAPOL/etc.), per-source isolation for
    multi-switch setups, and the §12 pipeline counters, all identical to the
    dumpcap backend. Use this where tcpdump is available but dumpcap/Wireshark
    is not (e.g. tcpdump has cap_net_raw via setcap but the dumpcap binary
    isn't installed or isn't in the wireshark group).
    """
    name = "tcpdump-pcap"

    def available(self) -> bool:
        return shutil.which("tcpdump") is not None

    def _iface(self) -> str:
        iface = self.iface
        if not iface and self.analyzer_ip:
            try:
                iface = interface_for_ip(self.analyzer_ip) or ""
                if not iface:
                    owners = interfaces_for_ip(self.analyzer_ip)
                    iface = owners[0] if owners else ""
            except Exception:
                iface = ""
        return iface or "any"     # tcpdump (unlike dumpcap) supports "any" on macOS/BSD too

    def _build_cmd(self) -> list:
        bpf = "ip proto 47"
        if self.analyzer_ip:
            bpf += f" and dst host {self.analyzer_ip}"      # outer *destination*, not switch_ip
        # -s 0: full snaplen. -U: flush stdout per-packet so poll latency stays low.
        return ["tcpdump", "-i", self._iface(), "-n", "-s", "0", "-U",
                "-w", "-", bpf]

    _DROP_RE = re.compile(r"(\d+) packets? dropped by kernel")

    def _drain_stderr(self, proc) -> None:
        try:
            for raw in iter(proc.stderr.readline, b""):
                line = raw.decode("utf-8", "replace").strip()
                low = line.lower()
                m = self._DROP_RE.search(line)
                if m:
                    self.drops = int(m.group(1))
                    continue
                if line and not self.learned_src and (
                    "permission" in low or "permitted" in low
                    or "no such" in low or "failed" in low
                    or "couldn't" in low or "unknown" in low
                ):
                    self.note = f"tcpdump: {line}"
        except Exception:
            pass

    drops = None       # type: Optional[int]
    recv = None        # type: Optional[int]

    def _run(self) -> None:
        try:
            proc = subprocess.Popen(self._build_cmd(),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except FileNotFoundError:
            self.note = "tcpdump not found"
            return
        except Exception as e:
            self.note = f"tcpdump launch failed: {e}"
            return
        self._proc = proc
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, args=(proc,), daemon=True)
        self._stderr_thread.start()

        out = proc.stdout
        parsed = _parse_pcap_global_header(out)
        if parsed is None:
            if not self.note:
                self.note = (f"tcpdump produced no pcap stream (exit {proc.poll()}); "
                             "check capture permissions / interface (need sudo or "
                             "cap_net_raw,cap_net_admin on the tcpdump binary)")
            return
        rec_hdr, linktype = parsed
        self.note = self.note or f"tcpdump capturing (linktype {linktype})"

        try:
            while not self._stop.is_set():
                hdr = _read_exact(out, rec_hdr.size)
                if len(hdr) < rec_hdr.size:
                    break
                _s, _us, incl_len, orig_len = rec_hdr.unpack(hdr)
                if incl_len == 0 or incl_len > 0x40000:
                    break
                pkt = _read_exact(out, incl_len)
                if len(pkt) < incl_len:
                    break

                ipb = strip_link_to_ipv4(linktype, pkt)
                if ipb is None:
                    self._event("normalization_failures",
                                f"link strip failed (linktype {linktype})")
                    continue
                self._event("raw_gre_packets_received")
                d = decap_erspan(ipb, has_outer_eth=False)
                if d is None:
                    self._event("normalization_failures", "ERSPAN decode failed after GRE")
                    continue
                self._event("erspan_packets_decoded")
                if not self._accept_and_lock(d.get("outer_src")):
                    self._event("cross_capture_filtered")
                    continue
                inner = d.get("inner")
                if inner:
                    self._event("inner_frames_extracted")
                self.on_packet(d.get("length", orig_len), inner)
        except Exception as e:
            if not self.note or self.note.startswith("tcpdump capturing"):
                self.note = f"tcpdump read error: {e}"
        finally:
            try:
                proc.terminate()
            except Exception:
                pass

    def stop(self) -> None:
        super().stop()
        p = getattr(self, "_proc", None)
        if p is not None:
            try:
                p.terminate()
            except Exception:
                pass
            try:
                p.wait(timeout=2)
            except Exception:
                pass
        t = getattr(self, "_stderr_thread", None)
        if t is not None:
            try:
                t.join(timeout=1.5)
            except Exception:
                pass


class _TcpdumpTextSniffer(_BaseSniffer):
    """Last-resort fallback: shell out to tcpdump -q and count packets/bytes
    from its human-readable text output.

    Inner-flow classification is not available in this mode (would need to
    parse hex dumps line-by-line to reconstruct raw bytes), but pps/bps/totals
    remain accurate. Prefer _TcpdumpPcapSniffer above — this class only exists
    for environments where even `-w -` pcap-mode tcpdump can't be spawned.
    """
    name = "tcpdump-text"

    def available(self) -> bool:
        return shutil.which("tcpdump") is not None

    def _run(self) -> None:
        cmd = ["tcpdump", "-i", "any", "-n", "-l", "-q", "ip", "proto", "47"]
        if self.analyzer_ip:
            cmd += ["and", "dst", "host", self.analyzer_ip]   # Bug 1: dst, not src switch_ip
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1,
            )
        except Exception as e:
            self.note = f"tcpdump launch failed (need sudo?): {e}"
            return
        self._proc = proc
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                if self._stop.is_set():
                    break
                length = _tcpdump_length(line)
                if length is not None:
                    # tcpdump is GRE-filtered; inner isn't decoded in this mode
                    self._event("raw_gre_packets_received")
                    self.on_packet(length, None)
        except Exception as e:
            self.note = f"tcpdump read error: {e}"
        finally:
            try:
                proc.terminate()
            except Exception:
                pass

    def stop(self) -> None:
        super().stop()
        p = getattr(self, "_proc", None)
        if p is not None:
            try:
                p.terminate()
            except Exception:
                pass


def _tcpdump_length(line: str) -> Optional[int]:
    """Extract the packet length from a tcpdump -q line, e.g. '... length 1234'."""
    idx = line.rfind("length ")
    if idx == -1:
        return None
    tail = line[idx + 7:].strip()
    num = ""
    for ch in tail:
        if ch.isdigit():
            num += ch
        else:
            break
    if not num:
        return None
    try:
        # +14 to approximate the outer Ethernet header stripped by 'ip proto 47'
        return int(num) + 14
    except ValueError:
        return None


class _UnavailableSniffer(_BaseSniffer):
    name = "unavailable"

    def __init__(self, switch_ip, on_packet, reason="", analyzer_ip="", iface="",
                 on_event=None):
        super().__init__(switch_ip, on_packet, analyzer_ip, iface, on_event)
        self.note = reason or (
            "No packet-capture backend available. Install scapy "
            "(pip install scapy) or run the analyser with sudo/tcpdump access to "
            "count ERSPAN traffic. The switch mirror is still created and cleaned "
            "up correctly."
        )

    def available(self) -> bool:
        return True

    def _run(self) -> None:
        while not self._stop.is_set():
            time.sleep(0.3)


def _select_sniffer(switch_ip: str, on_packet, analyzer_ip: str = "",
                    iface: str = "", on_event=None,
                    expected_src: str = "") -> _BaseSniffer:
    """Return the first usable sniffer backend, else the graceful placeholder.

    analyzer_ip is the outer-destination address captured GRE is filtered on;
    iface, when set, targets a specific capture interface (scapy backend);
    on_event(stage, detail="") records pipeline-stage counters (§12).
    expected_src, when the caller already knows the switch's outer GRE source
    IP, locks multi-switch isolation in immediately (see _BaseSniffer docs)
    instead of bootstrapping on the first packet seen.
    """
    for cls in (_DumpcapSniffer, _TcpdumpPcapSniffer, _ScapySniffer,
                _AfPacketSniffer, _TcpdumpTextSniffer):
        try:
            inst = cls(switch_ip, on_packet, analyzer_ip, iface, on_event,
                      expected_src=expected_src)
            if inst.available():
                if inst.name == "tcpdump-text":
                    # text-mode only counts lengths from stdout; it never sees
                    # per-packet outer_src, so it cannot isolate one switch's
                    # traffic from another concurrently-running capture sharing
                    # this analyzer_ip. Counts stay accurate for a single switch.
                    inst.note = ("tcpdump text fallback: counts only, no per-source "
                                 "isolation — avoid running this backend for more "
                                 "than one switch at a time against this analyzer_ip")
                return inst
        except Exception:
            continue
    return _UnavailableSniffer(switch_ip, on_packet, analyzer_ip=analyzer_ip,
                               iface=iface, on_event=on_event)


# ═══════════════════════════════════════════════════════════════════════════════
#  Local analyzer-IP detection
# ═══════════════════════════════════════════════════════════════════════════════

def local_ip_toward(remote_ip: str) -> str:
    """This host's source IP for reaching `remote_ip` — the ERSPAN analyzer IP."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((remote_ip, 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return "0.0.0.0"


def _parse_ifconfig_ipv4_map(text: str) -> Dict[str, List[str]]:
    """Map IPv4 address -> [interface names] from macOS/BSD `ifconfig -a` output.

    Handles point-to-point interfaces (utun/tun) whose line reads
    `inet <local> --> <peer> ...`: the interface OWNS <local>, so we take the
    token immediately after `inet` and ignore the peer. Generic — no hard-coded
    interface names or addresses.
    """
    out: Dict[str, List[str]] = {}
    cur = ""
    for line in text.splitlines():
        if line and not line[0].isspace():
            cur = line.split(":", 1)[0].strip()
            continue
        s = line.strip()
        if cur and s.startswith("inet ") and not s.startswith("inet6"):
            parts = s.split()
            if len(parts) >= 2:
                out.setdefault(parts[1], []).append(cur)
    return out


def _parse_iproute_ipv4_map(text: str) -> Dict[str, List[str]]:
    """Map IPv4 address -> [interface names] from Linux `ip -o -4 addr` output.

    Each line looks like: `2: eth0    inet 10.0.0.5/24 brd ... scope global eth0`
    The interface name is field 2; the address is the token after `inet`,
    stripped of its CIDR suffix.
    """
    out: Dict[str, List[str]] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or "inet" not in fields:
            continue
        name = fields[1]
        addr = fields[fields.index("inet") + 1].split("/", 1)[0]
        out.setdefault(addr, []).append(name)
    return out


def _interfaces_for_ip_no_psutil(local_ip: str) -> List[str]:
    """psutil-free IP -> interface resolution via `ifconfig`/`ip` (never raises).

    Fallback for hosts where psutil isn't installed (it is optional). On macOS/BSD
    this is what keeps the dumpcap backend off the invalid `-i any` device.
    """
    try:
        import sys
        if sys.platform.startswith("linux"):
            cp = subprocess.run(["ip", "-o", "-4", "addr"],
                                capture_output=True, text=True, timeout=4)
            mapping = _parse_iproute_ipv4_map(cp.stdout)
        else:
            cp = subprocess.run(["ifconfig", "-a"],
                                capture_output=True, text=True, timeout=4)
            mapping = _parse_ifconfig_ipv4_map(cp.stdout)
    except Exception:
        return []
    return mapping.get(local_ip, [])


def interfaces_for_ip(local_ip: str) -> List[str]:
    """All local interface names that own `local_ip` (diagnostic; may be empty).

    Uses psutil if available; otherwise falls back to parsing `ifconfig`/`ip`
    output so resolution works on hosts without psutil (it is an optional dep).
    Returns [] when nothing matches, never raising. Callers use the count to
    decide how confidently to target.
    """
    if not local_ip:
        return []
    try:
        import psutil
    except Exception:
        return _interfaces_for_ip_no_psutil(local_ip)
    names: List[str] = []
    try:
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if getattr(a, "family", None) == socket.AF_INET and a.address == local_ip:
                    names.append(name)
    except Exception:
        return _interfaces_for_ip_no_psutil(local_ip)
    return names or _interfaces_for_ip_no_psutil(local_ip)


def interface_for_ip(local_ip: str) -> Optional[str]:
    """The single interface owning `local_ip`, or None when ambiguous (Bug 2).

    Returns a name only on an unambiguous one-to-one match. Zero matches or
    multiple matches return None so the caller falls back to default ('any')
    capture and logs the situation, rather than silently guessing.
    """
    names = interfaces_for_ip(local_ip)
    return names[0] if len(names) == 1 else None


# ═══════════════════════════════════════════════════════════════════════════════
#  Switch (EXOS) mirror command layer
# ═══════════════════════════════════════════════════════════════════════════════

def build_create_cmds(mirror_name: str, analyzer_ip: str,
                      source_port: str = "", direction: str = "ingress-and-egress",
                      vlans: Optional[List[str]] = None) -> List[str]:
    """The exact ERSPAN bring-up sequence for Extreme EXOS / Switch Engine.

    A mirror can take a port source, one or more VLAN sources, or both at once
    (EXOS mirrors support mixed sources on one instance). One
    'configure mirror <NAME> add ...' line is emitted per source, port first
    (if given) then each VLAN in the order supplied — exactly the sequence
    you'd type by hand:
        configure mirror <NAME> add port <SRC_PORT> <DIRECTION>
        configure mirror <NAME> add vlan <VLAN_NAME>      (once per VLAN)
    """
    cmds = [
        f"create mirror {mirror_name} to remote-ip {analyzer_ip} "
        f"from auto-source-ip ping-check on",
    ]
    if source_port:
        cmds.append(f"configure mirror {mirror_name} add port {source_port} {direction}")
    for vlan in (vlans or []):
        cmds.append(f"configure mirror {mirror_name} add vlan {vlan}")
    cmds.append(f"enable mirror {mirror_name}")
    return cmds


def build_teardown_cmds(mirror_name: str) -> List[str]:
    return [
        f"disable mirror {mirror_name}",
        f"delete mirror {mirror_name}",
    ]


def is_ipv4(value: str) -> bool:
    """Strict IPv4 dotted-quad check. Rejects anything socket.inet_aton would
    accept loosely (e.g. '1.2.3') plus any shell metacharacters — the gateway is
    fresh user input interpolated into an SSH command, so this gates injection."""
    if not value or not isinstance(value, str):
        return False
    parts = value.strip().split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or len(p) > 3 or not (0 <= int(p) <= 255):
            return False
    return True


def build_route_add_cmd(analyzer_ip: str, gateway: str, vr: str) -> str:
    """Static /32 host route toward the analyzer over the chosen VR (user-driven,
    opt-in reachability remediation). Values only — never assumes VR-Mgmt in logic."""
    return f"configure iproute add {analyzer_ip}/32 {gateway} vr {vr}"


def build_route_delete_cmd(analyzer_ip: str, gateway: str, vr: str) -> str:
    """Remove the /32 route this session added (teardown; only if we added it)."""
    return f"configure iproute delete {analyzer_ip}/32 {gateway} vr {vr}"


def build_ipforwarding_cmd(vlan: str = "") -> str:
    return "enable ipforwarding"


def build_ping_vr_cmd(vr: str, analyzer_ip: str) -> str:
    return f"ping vr {vr} {analyzer_ip}"


def mirror_present(show_output: str, mirror_name: str) -> bool:
    """Heuristic: does `show mirror` output indicate the named mirror still exists?

    EXOS reports something like 'Mirror <name> not found' / 'No mirrors' when a
    mirror is absent. If the name appears alongside real config keywords we treat
    it as present.
    """
    if not show_output:
        return False
    low = show_output.lower()
    name_low = mirror_name.lower()
    absent_markers = ("not found", "no such", "no mirror", "does not exist",
                      "invalid", "error")
    if name_low not in low:
        return False
    # name is mentioned — but an error line may echo the name back
    for m in absent_markers:
        if m in low:
            return False
    return True


def classify_mirror_status(show_output: str, mirror_name: str) -> str:
    """Classify 'show mirror <name>' output into an operational state (Stage 4).

    Returns one of: ABSENT, ERROR, DOWN, UP_ACTIVE, ENABLED, CREATED.
    (CAPTURE_CONFIRMED is layered on at the session level once packets actually
    arrive.) Never raises.
    """
    if not show_output or not show_output.strip():
        return "ABSENT"
    low = show_output.lower()
    if not mirror_present(show_output, mirror_name):
        return "ERROR" if any(w in low for w in ("error", "invalid", "fail")) else "ABSENT"
    # present: read the operational status line
    if "up. active" in low or "up, active" in low or "up active" in low:
        return "UP_ACTIVE"
    if "active" in low and "down" not in low and "inactive" not in low and "up" in low:
        return "UP_ACTIVE"
    if "down" in low:
        return "DOWN"
    if "enabled" in low:
        return "ENABLED"
    return "CREATED"


def mirror_needs_ip_forwarding(show_output: str) -> bool:
    """True if a DOWN mirror is blocked specifically on IP forwarding (Stage 5)."""
    low = (show_output or "").lower()
    return ("ip forwarding not enabled" in low
            or ("forwarding" in low and "not enabled" in low))


_MIRROR_DOWN_REASON_RE = re.compile(r"status\s*:\s*down\.?\s*(.+)", re.IGNORECASE)


def parse_mirror_down_reason(show_output: str) -> str:
    """Pull the switch's own stated reason off a 'Status : Down. <reason>' line
    in `show mirror` output, e.g. 'IP forwarding not enabled on VLAN to route'.
    Generic — not specific to the IP-forwarding case, so any Down reason the
    switch reports gets surfaced verbatim rather than only that one. Returns
    '' if the mirror isn't reported Down or no reason text follows it."""
    if not show_output:
        return ""
    m = _MIRROR_DOWN_REASON_RE.search(show_output)
    if not m:
        return ""
    reason = m.group(1).strip()
    reason = re.split(r"-->", reason)[0].strip().rstrip(".").strip()
    return reason


_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}")
_VLAN_RE = re.compile(r"^[A-Za-z][\w\-]*$")


def is_valid_vlan_name(name: str) -> bool:
    """EXOS VLAN names: start with a letter, then word chars/hyphens — same shape
    already used to spot VLAN names in `show iproute` output. Fresh user input
    goes straight into an SSH command, so this also gates injection."""
    return bool(name) and bool(_VLAN_RE.match(name.strip()))


def dedupe_preserve_order(items: List[str]) -> List[str]:
    """Drop repeats (e.g. the same VLAN entered twice) without reordering —
    EXOS refuses to add the same VLAN to a mirror twice."""
    seen = set()
    out = []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def parse_egress_vlan(iproute_output: str) -> str:
    """Best-effort egress-VLAN name from 'show iproute [<ip>]' output (Stage 5).

    EXOS route tables carry a VLAN-name column; find it via the header when
    present, else fall back to the last VLAN-looking token on a route row.
    Returns '' when nothing plausible is found. Never raises.
    """
    if not iproute_output:
        return ""
    try:
        lines = [ln.rstrip() for ln in iproute_output.splitlines() if ln.strip()]
        vlan_col = -1
        for ln in lines:
            toks = ln.split()
            low = [t.lower() for t in toks]
            if "vlan" in low:
                vlan_col = low.index("vlan")
                continue
            # a route row: contains a gateway/destination IP somewhere
            if not any(_IP_RE.match(t) for t in toks):
                continue
            if 0 <= vlan_col < len(toks) and _VLAN_RE.match(toks[vlan_col]) \
                    and not _IP_RE.match(toks[vlan_col]):
                return toks[vlan_col]
            # header-less fallback: last token that looks like a VLAN name
            for t in reversed(toks):
                if _VLAN_RE.match(t) and not _IP_RE.match(t) and t.lower() not in (
                        "up", "down", "active", "ug", "u"):
                    return t
    except Exception:
        return ""
    return ""


# ═══════════════════════════════════════════════════════════════════════════════
#  Built-in paramiko fallback (used only if the host app injects nothing)
# ═══════════════════════════════════════════════════════════════════════════════

def _fallback_ssh_connect(host: str, username: str, password: str):
    import paramiko
    from paramiko import RSAKey
    if hasattr(paramiko.Transport, "_key_info"):
        if "ssh-rsa" not in paramiko.Transport._key_info:
            paramiko.Transport._key_info["ssh-rsa"] = RSAKey
        pref = list(paramiko.Transport._preferred_keys)
        if "ssh-rsa" not in pref:
            pref.insert(0, "ssh-rsa")
            paramiko.Transport._preferred_keys = tuple(pref)
    sock = socket.create_connection((host, 22), timeout=15)
    t = paramiko.Transport(sock)
    t.connect()
    t.auth_password(username=username, password=password)
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c._transport = t
    return c


def _fallback_ssh_exec(client, cmd: str, timeout: int = 30):
    _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    rc = stdout.channel.recv_exit_status()
    out = stdout.read().decode("utf-8", "ignore")
    err = stderr.read().decode("utf-8", "ignore")
    return out, err, rc


# ═══════════════════════════════════════════════════════════════════════════════
#  The live session
# ═══════════════════════════════════════════════════════════════════════════════

class LiveErspanSession:
    """Owns one live ERSPAN capture: switch setup, sniffer, stats, teardown."""

    def __init__(self, switch_ip: str, user: str, password: str,
                 source_port: str = "",
                 direction: str = DEFAULT_DIRECTION,
                 mirror_name: str = DEFAULT_MIRROR_NAME,
                 analyzer_ip: str = "",
                 first_gre_timeout: float = 8.0,
                 enable_ip_forwarding: bool = False,
                 route_gateway: str = "",
                 routing_vr: str = "VR-Mgmt",
                 routing_vlan: str = "Mgmt",
                 source_ip_hint: str = "",
                 vlans: Optional[List[str]] = None,
                 ssh_connect: Optional[Callable] = None,
                 ssh_exec: Optional[Callable] = None) -> None:
        self.switch_ip = switch_ip
        self.user = user or "admin"
        self.password = password or ""
        # Mirror sources: a port, one-or-more VLANs, or both together. Dedupe the
        # VLAN list (EXOS refuses to add the same VLAN twice) but keep the order
        # the caller supplied, since we run one "add vlan" per name in that order.
        self.vlans = dedupe_preserve_order(
            [v.strip() for v in (vlans or []) if v and v.strip()])
        sp = (source_port or "").strip()
        if not sp and not self.vlans:
            # neither a port nor any VLANs were given — fall back to the original
            # single-port default so old callers/behaviour are unaffected.
            sp = DEFAULT_SOURCE_PORT
        self.source_port = sp
        self.direction = direction if direction in VALID_DIRECTIONS else DEFAULT_DIRECTION
        self.mirror_name = mirror_name or DEFAULT_MIRROR_NAME
        self.analyzer_ip = analyzer_ip or local_ip_toward(switch_ip)
        # Multi-switch isolation (up to 5 concurrent captures): if the caller
        # already knows this switch's outer ERSPAN/GRE source IP, pass it here so
        # the capture backend accepts only that source from the first packet,
        # instead of bootstrap-locking onto whichever source arrives first.
        self.source_ip_hint = (source_ip_hint or "").strip()
        self.sid = "ERSPAN-" + "".join(
            random.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(5))

        self._ssh_connect = ssh_connect or _fallback_ssh_connect
        self._ssh_exec = ssh_exec or _fallback_ssh_exec

        self.stats = LiveStats()
        self.sniffer: Optional[_BaseSniffer] = None
        self.capture_iface = ""       # interface targeted for capture (Bug 2), if any
        self.first_gre_timeout = max(float(first_gre_timeout), 0.0)
        self.capture_confirmed = False  # first real ERSPAN packet seen + decoded
        self.no_traffic = False         # mirror up but no packets within the timeout
        self.enable_ip_forwarding = bool(enable_ip_forwarding)   # Stage 5 opt-in
        # Opt-in reachability remediation (only fires when the user supplies a
        # gateway). VR/VLAN are user-supplied defaults, NOT an auto-detected Mgmt
        # assumption — the auto-detect path (parse_egress_vlan) is untouched.
        self.route_gateway = (route_gateway or "").strip()
        self.routing_vr = (routing_vr or "VR-Mgmt").strip()
        self.routing_vlan = (routing_vlan or "Mgmt").strip()
        self._added_route = ""          # route string this session added, for cleanup
        self.mirror_status = ""         # last classify_mirror_status() result
        self.mirror_down_reason = ""    # switch's own stated reason, e.g. "IP forwarding not enabled on VLAN to route"
        self._enabled_ip_forwarding_vlan = ""   # VLAN this session enabled fwding on
        self.phase = "idle"
        self.error: Optional[str] = None
        self.running = False            # session alive (True while paused, too)
        self.capturing = False          # sniffer actively receiving (False when paused)
        self.cleaned: Optional[bool] = None
        self.cleanup_report: Dict[str, Any] = {}
        self._log: List[str] = []
        self._log_lock = threading.Lock()
        self._started_at = time.time()

    # ── logging ──────────────────────────────────────────────────────────────
    def log(self, msg: str) -> None:
        with self._log_lock:
            self._log.append(f"{time.strftime('%H:%M:%S')}  {msg}")
            if len(self._log) > 200:
                self._log = self._log[-200:]

    def get_log(self) -> List[str]:
        with self._log_lock:
            return list(self._log)

    # ── switch helpers ───────────────────────────────────────────────────────
    def _exec(self, client, cmd: str, timeout: int = 30) -> Tuple[str, str, int]:
        try:
            out, err, rc = self._ssh_exec(client, cmd, timeout=timeout)
            return out or "", err or "", rc
        except Exception as e:
            return "", str(e), -1

    # ── startup helpers (Stage 1/2 + receiver management) ────────────────────
    def _validate_analyzer_ip(self) -> None:
        """Stage 1: sanity-check the auto-detected analyzer IP (warn, never fail).

        local_ip_toward() picks the source IP toward the switch's SSH address,
        which can differ from the interface the switch's auto-source-ip mirror
        traffic actually returns to. If the analyzer IP isn't on any local
        interface, say so clearly and suggest an explicit override.
        """
        ip = self.analyzer_ip
        if not ip or ip == "0.0.0.0":
            self.log("WARNING: analyzer IP could not be determined; pass analyzer_ip.")
            return
        try:
            import psutil  # noqa: F401
            can_enum = True
        except Exception:
            can_enum = False
        if can_enum and not interfaces_for_ip(ip):
            self.log(f"WARNING: analyzer IP {ip} is not on any local interface. The "
                     "switch's ERSPAN return path may differ from the SSH path; if no "
                     "packets arrive, restart with an explicit analyzer_ip.")

    def _discover_iface_and_start_sniffer(self) -> None:
        """Step 3 + 4: pick the capture interface, then start the receiver."""
        matches = interfaces_for_ip(self.analyzer_ip)
        self.capture_iface = interface_for_ip(self.analyzer_ip) or ""
        if self.capture_iface:
            self.log(f"Capture interface for {self.analyzer_ip}: {self.capture_iface}")
        elif not matches:
            self.log(f"No local interface owns {self.analyzer_ip}; capturing on any "
                     "(check the analyzer IP if no packets arrive)")
        else:
            self.log(f"Analyzer IP {self.analyzer_ip} matches {len(matches)} interfaces "
                     f"{matches}; capturing on any")
        self.sniffer = _select_sniffer(self.switch_ip, self.stats.record,
                                       self.analyzer_ip, self.capture_iface,
                                       self.stats.note_stage,
                                       expected_src=self.source_ip_hint)
        self.log(f"Capture backend: {self.sniffer.name}")
        try:
            self.sniffer.start()
        except Exception as e:
            self.log(f"Sniffer start error: {e}")
        if getattr(self.sniffer, "note", ""):
            self.log(self.sniffer.note)

    def _receiver_ready(self) -> bool:
        """Step 5: is a real capture backend actually running?"""
        s = self.sniffer
        if s is None:
            return False
        if s.name == "unavailable":
            return False   # placeholder: mirror still works, but nothing is counted
        t = getattr(s, "_thread", None)
        return bool(t is not None and t.is_alive())

    def _stop_sniffer(self) -> None:
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception:
                pass

    def _ping_from_switch(self, client) -> Tuple[bool, str]:
        """Stage 2: ping the analyzer from the switch over the existing SSH session.

        Returns (ok, output). Only a clear failure (100% loss / unreachable) blocks;
        inconclusive output proceeds with a warning rather than false-negativing.
        """
        ip = self.analyzer_ip
        if not ip or ip == "0.0.0.0":
            return True, ""   # nothing to ping; Stage 1 already warned
        cmd = f"ping count 3 {ip}"
        self.log(f"switch> {cmd}")
        out, err, _ = self._exec(client, cmd, timeout=20)
        text = (out + err)
        last = text.strip().splitlines()[-1][:160] if text.strip() else "(no output)"
        self.log(f"  {last}")
        low = text.lower()
        # Order matters: "0% packet loss" is a substring of "100% packet loss",
        # so test for clear failure first, then success, then treat as inconclusive.
        fail_markers = ("100% packet loss", "100.0% packet loss", "0 packets received",
                        "0 received", "host unreachable", "network is unreachable",
                        "no route to host")
        ok_markers = ("bytes from", "0% packet loss", "0.0% packet loss",
                      "round-trip", "reply from")
        if any(m in low for m in fail_markers):
            return False, text
        if any(m in low for m in ok_markers):
            return True, text
        self.log("  ping result inconclusive; continuing")
        return True, text

    def _ping_vr_from_switch(self, client, vr: str) -> bool:
        """Re-ping the analyzer over a specific VR (used after route remediation).

        Mirrors _ping_from_switch's failure/success/inconclusive logic; inconclusive
        counts as reachable (don't false-negative)."""
        ip = self.analyzer_ip
        if not ip or ip == "0.0.0.0":
            return True
        cmd = build_ping_vr_cmd(vr, ip)
        self.log(f"switch> {cmd}")
        out, err, _ = self._exec(client, cmd, timeout=20)
        low = (out + err).lower()
        fail_markers = ("100% packet loss", "100.0% packet loss", "0 packets received",
                        "0 received", "host unreachable", "network is unreachable",
                        "no route to host")
        if any(m in low for m in fail_markers):
            return False
        return True

    def _remediate_reachability(self, client) -> bool:
        """User-driven, opt-in fix for an unreachable analyzer: add a /32 host route
        over the chosen VR, enable IP forwarding on the routing VLAN, then re-ping
        over that VR. Only invoked when the user supplied a gateway. Returns True iff
        the analyzer becomes reachable. The route is tracked for teardown; IP
        forwarding is NOT auto-reverted (other traffic may depend on it)."""
        gw = self.route_gateway
        if not is_ipv4(gw):
            self.log(f"Reachability remediation skipped: gateway '{gw}' is not a "
                     "valid IPv4 address.")
            return False
        vr, vlan = self.routing_vr, self.routing_vlan
        self.log(f"Analyzer unreachable — attempting user-requested remediation via "
                 f"gateway {gw} (vr {vr}, vlan {vlan}).")

        route_cmd = build_route_add_cmd(self.analyzer_ip, gw, vr)
        self.log(f"switch> {route_cmd}")
        out, err, rc = self._exec(client, route_cmd, timeout=20)
        combined = (out + err).strip()
        if combined:
            self.log(f"  {combined.splitlines()[0][:160]}")
        low = combined.lower()
        already = "already exist" in low or "duplicate" in low
        if not already and (rc not in (0, -1)
                            or "error" in low or "invalid" in low or "fail" in low):
            self.log(f"Route add failed: {combined[:160]}")
            return False
        if not already:
            # only track (and later delete) a route we actually created
            self._added_route = route_cmd

        # Enable IP forwarding — coordinate with the Stage-5
        # tracker so we neither double-enable nor double-report.
        if self._enabled_ip_forwarding_vlan != "global":
            fwd_cmd = build_ipforwarding_cmd()
            self.log(f"switch> {fwd_cmd}")
            fout, ferr, frc = self._exec(client, fwd_cmd, timeout=20)
            fcomb = (fout + ferr).strip()
            if fcomb:
                self.log(f"  {fcomb.splitlines()[0][:160]}")
            flow = fcomb.lower()
            if frc in (0, -1) and not any(w in flow for w in ("error", "invalid", "fail")):
                self._enabled_ip_forwarding_vlan = "global"

        ok = self._ping_vr_from_switch(client, vr)
        self.log("Analyzer is now reachable after remediation." if ok
                 else "Analyzer still unreachable after remediation.")
        return ok

    def _delete_added_route(self, client) -> Optional[Dict[str, Any]]:
        """Remove the /32 route this session added (idempotent). Unlike IP
        forwarding, a host route we created toward the analyzer is ours to remove,
        so cleanup deletes it. Returns a small report dict or None if none added."""
        if not self._added_route:
            return None
        cmd = build_route_delete_cmd(self.analyzer_ip, self.route_gateway,
                                     self.routing_vr)
        self.log(f"switch> {cmd}")
        try:
            out, err, rc = self._exec(client, cmd, timeout=20)
            combined = (out + err).strip()
            if combined:
                self.log(f"  {combined.splitlines()[0][:160]}")
            ok = rc in (0, -1) and not any(
                w in combined.lower() for w in ("error", "invalid", "fail"))
        except Exception as e:
            combined, ok = str(e), False
        self._added_route = ""   # don't attempt twice
        return {"cmd": cmd, "output": combined, "removed": ok}

    def _show_and_classify(self, client) -> Tuple[str, str]:
        cmd = f"show mirror {self.mirror_name}"
        out, err, _ = self._exec(client, cmd, timeout=25)
        txt = (out + err).strip()
        return classify_mirror_status(txt, self.mirror_name), txt

    def _determine_egress_vlan(self, client) -> str:
        """Best-effort: which VLAN routes toward the analyzer (Stage 5, no guessing)."""
        for cmd in (f"show iproute {self.analyzer_ip}", "show iproute"):
            out, err, _ = self._exec(client, cmd, timeout=20)
            vlan = parse_egress_vlan(out + err)
            if vlan:
                return vlan
        return ""

    def _check_and_fix_mirror(self, client) -> bool:
        """Stage 4/5: confirm the mirror is Up. Active; if it's Down purely because
        IP forwarding is off, optionally enable it (opt-in) on the routed egress VLAN
        and re-check. Returns True iff the mirror ends up UP_ACTIVE. Never tears the
        mirror down — a Down mirror stays in place for diagnosis / a manual fix.
        """
        status, show_txt = self._show_and_classify(client)
        self.mirror_status = status
        self.mirror_down_reason = "" if status == "UP_ACTIVE" else parse_mirror_down_reason(show_txt)
        self.log(f"Mirror status: {status}"
                 + (f" ({self.mirror_down_reason})" if self.mirror_down_reason else ""))
        if status == "UP_ACTIVE":
            return True
        if not mirror_needs_ip_forwarding(show_txt):
            self.log(f"Mirror is {status}; leaving it in place for inspection.")
            return False
        # Stage 5: Down specifically because IP forwarding isn't enabled.
        self.log("Mirror DOWN: IP forwarding is not enabled on the switch.")
        if not self.enable_ip_forwarding:
            self.log("IP-forwarding change is opt-in and was not requested. Re-run "
                     "with enable_ip_forwarding=True, or enable it manually on the "
                     "switch, and the mirror will go Up. Active.")
            return False
        cmd = "enable ipforwarding"
        self.log(f"switch> {cmd}")
        out, err, rc = self._exec(client, cmd, timeout=20)
        combined = (out + err).strip()
        if combined:
            self.log(f"  {combined.splitlines()[0][:160]}")
        low = combined.lower()
        if rc not in (0, -1) or "error" in low or "invalid" in low or "fail" in low:
            self.log(f"enable ipforwarding failed: {combined[:160]}")
            return False
        self._enabled_ip_forwarding_vlan = "global"   # remember for cleanup awareness
        status2, show_txt2 = self._show_and_classify(client)
        self.mirror_status = status2
        self.mirror_down_reason = "" if status2 == "UP_ACTIVE" else parse_mirror_down_reason(show_txt2)
        self.log(f"Mirror status after enabling IP forwarding: {status2}")
        return status2 == "UP_ACTIVE"

    def enable_ipfwd_on_demand(self) -> Dict[str, Any]:
        """User-triggered IP-forwarding enable (from the dashboard UI).

        Unlike _check_and_fix_mirror (which runs at startup with an opt-in flag),
        this runs on-demand when the user clicks "Enable IP Forwarding" in the
        health banner. Opens a fresh SSH connection, determines the egress VLAN,
        enables forwarding, re-checks the mirror, and returns the result.
        """
        if not self.running:
            return {"ok": False, "error": "Session is not running"}
        self.log("User requested: enable IP forwarding on the switch.")
        try:
            client = self._ssh_connect(self.switch_ip, self.user, self.password)
        except Exception as e:
            self.log(f"SSH connect failed: {e}")
            return {"ok": False, "error": f"SSH connect failed: {e}"}
        try:
            # Re-check current mirror status
            status, show_txt = self._show_and_classify(client)
            if status == "UP_ACTIVE":
                self.mirror_status = status
                self.mirror_down_reason = ""
                self.log("Mirror is already UP_ACTIVE — no change needed.")
                return {"ok": True, "status": "UP_ACTIVE", "already_up": True}
            if not mirror_needs_ip_forwarding(show_txt):
                self.log(f"Mirror is {status} but not due to IP forwarding.")
                return {"ok": False, "error": f"Mirror is {status} — not an IP-forwarding issue",
                        "status": status}
            # Enable IP forwarding (global command on EXOS)
            cmd = "enable ipforwarding"
            self.log(f"switch> {cmd}")
            out, err, rc = self._exec(client, cmd, timeout=20)
            combined = (out + err).strip()
            if combined:
                self.log(f"  {combined.splitlines()[0][:160]}")
            low = combined.lower()
            if rc not in (0, -1) or "error" in low or "invalid" in low or "fail" in low:
                self.log(f"enable ipforwarding failed: {combined[:160]}")
                return {"ok": False, "error": f"Command failed: {combined[:160]}"}
            self._enabled_ip_forwarding_vlan = "global"
            # Re-check mirror status after enabling
            import time as _time
            _time.sleep(1.5)  # give the switch a moment to bring the mirror up
            status2, show_txt2 = self._show_and_classify(client)
            self.mirror_status = status2
            self.mirror_down_reason = "" if status2 == "UP_ACTIVE" else parse_mirror_down_reason(show_txt2)
            self.log(f"Mirror status after enabling IP forwarding: {status2}")
            if status2 == "UP_ACTIVE":
                return {"ok": True, "status": "UP_ACTIVE"}
            else:
                return {"ok": True, "status": status2,
                        "warning": "IP forwarding was enabled but mirror is still "
                                   f"{status2}. Please check the device — the mirror "
                                   "may not be configured correctly."}
        except Exception as e:
            self.log(f"enable_ipfwd_on_demand error: {e}")
            return {"ok": False, "error": str(e)}
        finally:
            try:
                client.close()
            except Exception:
                pass

    def _start_first_gre_watch(self) -> None:
        """Steps 12-14: without blocking, confirm the first real packet or, after a
        timeout with none, record a diagnosable no-traffic state (never tears down)."""
        if self.sniffer is None or self.sniffer.name == "unavailable":
            return
        if self.first_gre_timeout <= 0:
            return

        def _watch():
            deadline = time.monotonic() + self.first_gre_timeout
            while self.running and time.monotonic() < deadline:
                if self.stats.total_packets > 0:
                    self.capture_confirmed = True
                    # Ground truth: decoded ERSPAN traffic is arriving, so the mirror
                    # IS operationally up — correct a status latched at bring-up (a
                    # remote-ip mirror with ping-check often reads "Down" for a moment
                    # before the L3 path settles; that one-shot value is never re-polled).
                    if self.mirror_status in ("", "DOWN", "ENABLED", "CREATED"):
                        self.mirror_status = "UP_ACTIVE"
                    if self.running and self.phase == "capturing":
                        self.phase = "capture_confirmed"
                    src = getattr(self.sniffer, "learned_src", "") or "unknown source"
                    self.log(f"First ERSPAN packet received from {src}; "
                             "decap confirmed, capture active.")
                    return
                time.sleep(0.2)
            if self.running and self.stats.total_packets == 0:
                self.no_traffic = True
                if self.phase == "capturing":
                    self.phase = "no_traffic"
                self.log(f"Mirror active, but no ERSPAN packets received within "
                         f"{self.first_gre_timeout:.0f}s. Possible causes: no traffic "
                         "on the source port/VLAN; wrong source port or direction; "
                         "network path filtering the GRE; wrong analyzer IP; wrong "
                         "capture interface; or capture permissions "
                         "(need sudo + scapy/tcpdump).")
        threading.Thread(target=_watch, daemon=True).start()

    # ── lifecycle: START ─────────────────────────────────────────────────────
    def start(self) -> None:
        """Bring up the mirror and start the sniffer. Raises on switch failure."""
        self.running = True
        self.phase = "connecting"
        self.error = None
        self.log(f"Connecting to switch {self.switch_ip} as {self.user} (SSH)")
        try:
            client = self._ssh_connect(self.switch_ip, self.user, self.password)
        except Exception as e:
            self.running = False
            self.phase = "error"
            self.error = f"SSH connect failed: {e}"
            self.log(self.error)
            raise
        self._client_ref = client
        self._client = client

        try:
            self.log(f"Analyzer IP auto-detected as {self.analyzer_ip}")
            # Stage 1: validate the analyzer IP against local interfaces (warn only).
            self._validate_analyzer_ip()

            # Steps 3-5: start the packet receiver FIRST, before the mirror exists,
            # so no mirrored traffic can be missed during bring-up.
            self.phase = "starting_capture"
            self._discover_iface_and_start_sniffer()
            if not self._receiver_ready():
                if self.sniffer is not None and self.sniffer.name == "unavailable":
                    self.log("No capture backend — mirror will be created and cleaned "
                             "up, but packets won't be counted here.")
                else:
                    self.log("WARNING: capture backend did not confirm running; "
                             "continuing (packets may be missed).")

            # Step 6 / Stage 2: the switch must be able to reach the analyzer.
            self.phase = "validating_reachability"
            ok, pout = self._ping_from_switch(client)
            if not ok and self.route_gateway:
                # user supplied a gateway → attempt opt-in route/forwarding fix
                ok = self._remediate_reachability(client)
            if not ok:
                self.error = "ERSPAN destination is not reachable from the switch."
                self.log(self.error)
                self.phase = "error"
                self._stop_sniffer()
                self._delete_added_route(client)   # undo any route we added trying to fix it
                self.running = False
                try:
                    client.close()
                except Exception:
                    pass
                raise RuntimeError(self.error)

            # Step 1: best-effort clear any stale AI_CAPTURE mirror from a prior run.
            self.phase = "preparing"
            for cmd in build_teardown_cmds(self.mirror_name):
                self._exec(client, cmd, timeout=20)  # ignore errors — stale clear

            # Steps 7-8: bring up the mirror (create + add source(s) + enable).
            self.phase = "configuring"
            for cmd in build_create_cmds(self.mirror_name, self.analyzer_ip,
                                         self.source_port, self.direction,
                                         self.vlans):
                self.log(f"switch> {cmd}")
                out, err, rc = self._exec(client, cmd, timeout=30)
                combined = (out + err).strip()
                if combined:
                    self.log(f"  {combined.splitlines()[0][:160]}")
                # EXOS reports errors in stdout, so scan text as well as rc
                low = combined.lower()
                if rc not in (0, -1) or "error" in low or "invalid" in low or "fail" in low:
                    # a genuine failure on create/enable is fatal — tear down
                    self.error = f"Switch rejected: {cmd} -> {combined[:200]}"
                    self.log(self.error)
                    self.phase = "error"
                    self._stop_sniffer()
                    self._safe_teardown(client)
                    self.running = False
                    try:
                        client.close()
                    except Exception:
                        pass
                    raise RuntimeError(self.error)

            sources_desc = []
            if self.source_port:
                sources_desc.append(f"port {self.source_port} {self.direction}")
            if self.vlans:
                sources_desc.append("vlan " + ", ".join(self.vlans))
            self.log(f"Mirror '{self.mirror_name}' enabled — "
                     f"{' + '.join(sources_desc) or 'no sources?!'} -> {self.analyzer_ip}")

            # Steps 9-11 / Stage 4-5: confirm the mirror is operationally Up. Active,
            # optionally resolving an IP-forwarding block (opt-in). A Down mirror is
            # left in place and diagnosed rather than treated as fatal.
            if not self._check_and_fix_mirror(client):
                self.log("Proceeding with capture; mirror is not yet Up. Active "
                         "(see status above). Packets will start once it is.")
        finally:
            # keep the SSH client open for teardown; store it
            self._client = client

        # Steps 12-15: capture is live; watch (non-blocking) for the first packet
        # and, failing that within the timeout, record a diagnosable no-traffic state.
        self.phase = "capturing"
        self.capturing = True
        self._start_first_gre_watch()

    # ── lifecycle: STOP + verify cleanup ─────────────────────────────────────
    def _safe_teardown(self, client, max_attempts: int = 2) -> Dict[str, Any]:
        # NOTE: intentionally NOT `show mirror {name}`. On EXOS, once a mirror is
        # deleted its name drops out of the CLI's valid keyword set, so querying
        # it by name after deletion gets rejected outright:
        #   %% Unrecognized command: "show mirror AI_CAPTURE"
        #   %% Invalid input detected.
        # That text happens to satisfy mirror_present()'s "absent" heuristic (it
        # contains "invalid"), so teardown still *reports* success — but it never
        # actually verified anything. Plain `show mirror` (no name) always parses;
        # we just check whether our name shows up anywhere in the full listing.
        verify_cmd = "show mirror"
        attempts: List[Dict[str, Any]] = []
        present = True
        show_txt = ""
        last_cmds: List[Dict[str, Any]] = []
        for attempt in range(1, max_attempts + 1):
            cmds_run = []
            for cmd in build_teardown_cmds(self.mirror_name):
                self.log(f"switch> {cmd}")
                out, err, rc = self._exec(client, cmd, timeout=25)
                combined = (out + err).strip()
                if combined:
                    self.log(f"  {combined.splitlines()[0][:160]}")
                cmds_run.append({"cmd": cmd, "output": combined, "rc": rc})
            last_cmds = cmds_run

            # verification: show mirror <name>
            self.log(f"switch> {verify_cmd}")
            vout, verr, _ = self._exec(client, verify_cmd, timeout=25)
            show_txt = (vout + verr).strip()
            present = mirror_present(show_txt, self.mirror_name)
            attempts.append({"attempt": attempt, "commands": cmds_run,
                             "present_after": present})
            if not present:
                if attempt > 1:
                    self.log(f"Mirror '{self.mirror_name}' removed on retry {attempt}.")
                break
            if attempt < max_attempts:
                self.log(f"Mirror '{self.mirror_name}' still present — retrying "
                         f"teardown (attempt {attempt + 1}/{max_attempts}).")

        report = {
            "commands": last_cmds,          # last attempt (back-compat)
            "attempts": attempts,
            "verify_command": verify_cmd,
            "show_mirror_output": show_txt[:600],
            "present_after_delete": present,
            "cleaned": (not present),
        }
        if present:
            self.log(f"WARNING: mirror '{self.mirror_name}' STILL present after "
                     f"{max_attempts} teardown attempts — manual removal required: "
                     f"'disable mirror {self.mirror_name}' then "
                     f"'delete mirror {self.mirror_name}'.")
        else:
            self.log(f"Verified: mirror '{self.mirror_name}' fully removed from switch")
        # Remove the /32 route this session added toward the analyzer (ours to undo).
        route_report = self._delete_added_route(client)
        if route_report is not None:
            report["route_added"] = True
            report["route_removed"] = route_report.get("removed", False)
            report["route_cleanup"] = route_report
        # Stage 5 / §16: if this session enabled IP forwarding, record it but do not
        # auto-revert — other traffic on that VLAN may now depend on it.
        if self._enabled_ip_forwarding_vlan:
            vlan = self._enabled_ip_forwarding_vlan
            self.log(f"Note: this session enabled IP forwarding on VLAN {vlan}; leaving "
                     "it enabled (other traffic may depend on it). Disable it manually "
                     "with 'disable ipforwarding vlan " + vlan + "' if it was only for "
                     "this capture.")
            report["ip_forwarding_enabled_vlan"] = vlan
            report["ip_forwarding_reverted"] = False
        return report

    def pause_capture(self) -> Dict[str, Any]:
        """Stop the sniffer only — the dashboard keeps its captured data frozen and
        the mirror stays configured on the switch. Issues ZERO switch commands.
        The session stays alive (running=True) so resume_capture() can continue it."""
        if not self.running:
            return {"ok": False, "error": "No live capture running"}
        self.log("Capture paused (sniffer stopped; mirror left in place)")
        self._stop_sniffer()
        self.capturing = False
        self.phase = "paused"
        return {"ok": True, "phase": self.phase, "capturing": False,
                "capture_drops": self._capture_drops()}

    def resume_capture(self) -> Dict[str, Any]:
        """Restart the sniffer on a paused session. The mirror is already up, so this
        touches only the local capture — no switch commands. Preserves accumulated
        stats/feed and any confirmed-capture state."""
        if not self.running:
            return {"ok": False, "error": "No live session to resume"}
        if self.capturing:
            return {"ok": True, "phase": self.phase, "capturing": True}
        if self.phase == "done" or self.cleaned:
            return {"ok": False, "error": "Session was cleaned up; start a new capture"}
        self._stop_sniffer()          # ensure no stale sniffer thread lingers
        self.log("Resuming capture (restarting sniffer; mirror already in place)")
        self._discover_iface_and_start_sniffer()
        self.capturing = True
        self.phase = "capturing"
        # only (re)arm the first-packet watcher if we never confirmed traffic
        if not self.capture_confirmed:
            self.no_traffic = False
            self._start_first_gre_watch()
        return {"ok": True, "phase": self.phase, "capturing": True,
                "backend": self.sniffer.name if self.sniffer else None}

    def cleanup(self) -> Dict[str, Any]:
        """Stop the sniffer, tear down + verify the mirror (and any route this
        session added), return a report. Ends the session (running=False).

        Idempotent: if a previous cleanup() call already finished, this returns
        the cached report instead of re-running teardown commands. Without this
        guard, a second call (double-click Stop, a UI retry, etc.) would reuse
        the already-closed SSH client from the first call — client.close() sets
        paramiko's internal _transport to None, so exec_command() on it raises
        "'NoneType' object has no attribute 'open_session'". That exception gets
        caught and logged as if it were command output, and — by coincidence —
        still satisfies the "mirror absent" heuristic (the error text doesn't
        contain the mirror name), so it silently reports success without having
        touched the switch at all on that second call.
        """
        if self.phase == "done" and self.cleanup_report is not None:
            self.log("cleanup() called again after teardown already completed — "
                     "returning the cached result, not re-running switch commands.")
            return self.cleanup_report
        self.phase = "stopping"
        self.log("Cleaning up: stopping capture and removing mirror from switch")
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception as e:
                self.log(f"Sniffer stop error: {e}")
        self.capturing = False

        client = getattr(self, "_client", None)
        report: Dict[str, Any]
        if client is None:
            try:
                client = self._ssh_connect(self.switch_ip, self.user, self.password)
            except Exception as e:
                self.error = f"Teardown SSH connect failed: {e}"
                self.log(self.error)
                self.running = False
                self.phase = "error"
                self.cleaned = False
                self.cleanup_report = {"cleaned": False, "error": self.error}
                return self.cleanup_report
        try:
            report = self._safe_teardown(client)
        finally:
            try:
                client.close()
            except Exception:
                pass
            self._client = None      # never reuse a closed client on a repeat call

        self.cleaned = report.get("cleaned", False)
        report["capture_drops"] = self._capture_drops()
        self.cleanup_report = report
        self.running = False
        self.phase = "done"
        return report

    # back-compat alias: the original single "stop" == full cleanup
    def stop(self) -> Dict[str, Any]:
        return self.cleanup()

    def packet_raw(self, seq: int) -> Optional[Dict[str, Any]]:
        """Raw inner bytes for one captured packet (for the full-decode endpoint)."""
        return self.stats.raw_for_seq(seq)

    def export_pcap(self) -> bytes:
        """Export captured inner frames as a classic pcap file."""
        return self.stats.export_pcap()

    def _capture_drops(self) -> Optional[int]:
        """Kernel/dumpcap packets dropped this session (from the backend's exit
        summary). None when the backend can't report it. Not a live counter —
        dumpcap only emits the received/dropped line when it terminates."""
        s = self.sniffer
        d = getattr(s, "drops", None) if s is not None else None
        return d if isinstance(d, int) else None

    # ── status for the UI ────────────────────────────────────────────────────
    def snapshot(self, since_seq: int = 0) -> Dict[str, Any]:
        # Late-arrival correction: if packets arrived after the first-GRE watcher
        # timed out, the flags are stale. Fix them on every snapshot poll so the
        # dashboard updates as soon as traffic starts flowing.
        if self.stats.total_packets > 0 and not self.capture_confirmed:
            self.capture_confirmed = True
            self.no_traffic = False
            if self.mirror_status == "DOWN":
                self.mirror_status = "UP_ACTIVE"
                self.mirror_down_reason = ""
            if self.phase in ("no_traffic", "capturing"):
                self.phase = "capture_confirmed"
        snap = self.stats.snapshot(since_seq)
        snap.update({
            "running": self.running,
            "capturing": self.capturing,
            "capture_drops": self._capture_drops(),
            "phase": self.phase,
            "error": self.error,
            "sid": self.sid,
            "switch_ip": self.switch_ip,
            "analyzer_ip": self.analyzer_ip,
            "mirror_name": self.mirror_name,
            "source_port": self.source_port,
            "vlans": self.vlans,
            "direction": self.direction,
            "backend": self.sniffer.name if self.sniffer else None,
            "backend_note": getattr(self.sniffer, "note", "") if self.sniffer else "",
            "capture_iface": self.capture_iface,
            "outer_src": getattr(self.sniffer, "learned_src", "") if self.sniffer else "",
            "capture_confirmed": self.capture_confirmed,
            "no_traffic": self.no_traffic,
            "mirror_status": self.mirror_status,
            "mirror_down_reason": self.mirror_down_reason,
            "ip_forwarding_enabled_vlan": self._enabled_ip_forwarding_vlan,
            "route_added": bool(self._added_route),
            "cleaned": self.cleaned,
            "cleanup": self.cleanup_report,
            "log": self.get_log()[-40:],
        })
        return snap


# ═══════════════════════════════════════════════════════════════════════════════
#  Module-level session manager  (up to MAX_CONCURRENT_SESSIONS switches at once)
# ═══════════════════════════════════════════════════════════════════════════════
#
# Sessions are keyed by switch_ip in _SESSIONS. Each LiveErspanSession is fully
# self-contained (own sniffer/thread, own LiveStats, own log) — see the class
# above — so concurrent switches don't share mutable state except this table
# and its lock. A finished/cleaned-up session is left in the table (not
# deleted) so the UI can still read its final snapshot/log, exactly like the
# previous singleton kept `_SESSION` around after cleanup; starting a new
# capture for the same switch_ip simply replaces that slot.
#
# Every read/control function takes an optional switch_ip. Callers that omit it
# get the old single-switch behaviour for free: if there's exactly one running
# session (or exactly one session at all, once idle), that one is used;
# otherwise the caller must disambiguate by passing switch_ip.

_LOCK = threading.Lock()
# Keyed by (owner, switch_ip). `owner` is the authenticated app user (Phase 1L);
# it scopes every read/control call so one user can never see or touch another's
# capture — the same switch_ip under two users is two independent slots. The
# empty owner "" is the legacy/unscoped bucket used by the self-test and any
# caller that predates auth, so old single-user behaviour is unchanged.
_SESSIONS: Dict[Tuple[str, str], LiveErspanSession] = {}
MAX_CONCURRENT_SESSIONS = 5


def _get_session(owner: str = "", switch_ip: str = "") -> Optional[LiveErspanSession]:
    """Resolve which session a read/control call refers to, WITHIN this owner's
    sessions only (see module docstring). The omit-switch_ip convenience fallback
    is preserved but scoped to the owner: a user with exactly one (running, else
    total) session of their own needn't name it — but never resolves onto someone
    else's."""
    owner = owner or ""
    switch_ip = (switch_ip or "").strip()
    if switch_ip:
        return _SESSIONS.get((owner, switch_ip))
    mine = [s for (o, _ip), s in _SESSIONS.items() if o == owner]
    running = [s for s in mine if s.running]
    if len(running) == 1:
        return running[0]
    if not running and len(mine) == 1:
        return mine[0]
    return None


def start_live(switch_ip: str, user: str, password: str,
               source_port: str = "",
               direction: str = DEFAULT_DIRECTION,
               analyzer_ip: str = "",
               enable_ip_forwarding: bool = False,
               route_gateway: str = "",
               routing_vr: str = "VR-Mgmt",
               routing_vlan: str = "Mgmt",
               source_ip_hint: str = "",
               vlans: Optional[List[str]] = None,
               ssh_connect: Optional[Callable] = None,
               ssh_exec: Optional[Callable] = None,
               owner: str = "") -> Dict[str, Any]:
    """Start a live ERSPAN session for one switch.

    Up to MAX_CONCURRENT_SESSIONS switches can capture at the same time, each
    tracked independently by switch_ip. The mirror's source(s) can be a port,
    one or more VLANs, or both together — pass `vlans` as a list of VLAN names;
    each gets its own 'configure mirror <NAME> add vlan <name>' on the switch,
    in the order given. Leaving both source_port and vlans empty falls back to
    the original single-port default (DEFAULT_SOURCE_PORT) for backward
    compatibility. Returns a small status dict (never raises).
    """
    global _SESSIONS
    owner = owner or ""
    switch_ip = (switch_ip or "").strip()
    with _LOCK:
        if not switch_ip:
            return {"error": "switch_ip is required"}
        if direction not in VALID_DIRECTIONS:
            return {"error": f"direction must be one of {', '.join(VALID_DIRECTIONS)}"}
        if route_gateway and not is_ipv4(route_gateway.strip()):
            return {"error": "route_gateway must be a valid IPv4 address"}
        vlans_clean = dedupe_preserve_order(
            [v.strip() for v in (vlans or []) if v and v.strip()])
        for v in vlans_clean:
            if not is_valid_vlan_name(v):
                return {"error": f"invalid VLAN name: {v!r}"}
        if not (source_port or "").strip() and not vlans_clean:
            # neither a port nor a VLAN specified — same default as before
            source_port = DEFAULT_SOURCE_PORT
        existing = _SESSIONS.get((owner, switch_ip))
        if existing is not None and existing.running:
            return {"error": f"A live capture is already running for {switch_ip}. "
                              "Stop it first."}
        # Global cap (all owners) — matches the lease's global_cap and the original
        # single-table behaviour. Cross-owner contention for the SAME switch is
        # arbitrated upstream by switch_lease before start_live is ever called.
        running_count = sum(1 for s in _SESSIONS.values() if s.running)
        if running_count >= MAX_CONCURRENT_SESSIONS:
            return {"error": f"Maximum of {MAX_CONCURRENT_SESSIONS} simultaneous "
                              "switch captures reached. Stop one before starting "
                              "another."}
        sess = LiveErspanSession(
            switch_ip=switch_ip, user=user, password=password,
            source_port=source_port, direction=direction, analyzer_ip=analyzer_ip,
            enable_ip_forwarding=enable_ip_forwarding,
            route_gateway=route_gateway, routing_vr=routing_vr,
            routing_vlan=routing_vlan, source_ip_hint=source_ip_hint,
            vlans=vlans_clean,
            ssh_connect=ssh_connect, ssh_exec=ssh_exec,
        )
        if running_count > 0:
            sess.log(f"{running_count} other live capture(s) already running against "
                     "this analyzer; this session's counters are source-isolated once "
                     "its first ERSPAN packet arrives (pass source_ip_hint to lock "
                     "isolation in immediately instead of racing on first-packet).")
        try:
            sess.start()
        except Exception as e:
            _SESSIONS[(owner, switch_ip)] = sess  # keep it so the UI can read the error/log
            return {"error": str(e), "log": sess.get_log()}
        _SESSIONS[(owner, switch_ip)] = sess
        return {
            "ok": True,
            "switch_ip": switch_ip,
            "analyzer_ip": sess.analyzer_ip,
            "mirror_name": sess.mirror_name,
            "source_port": sess.source_port,
            "vlans": sess.vlans,
            "backend": sess.sniffer.name if sess.sniffer else None,
            "backend_note": getattr(sess.sniffer, "note", "") if sess.sniffer else "",
            "active_sessions": running_count + 1,
            "max_sessions": MAX_CONCURRENT_SESSIONS,
        }


def live_stats(switch_ip: str = "", since_seq: int = 0, owner: str = "") -> Dict[str, Any]:
    owner = owner or ""
    with _LOCK:
        sess = _get_session(owner, switch_ip)
        if sess is None:
            mine = [ip for (o, ip) in _SESSIONS if o == owner]
            if not switch_ip and len(mine) > 1:
                return {"running": False, "phase": "idle",
                        "error": "multiple live captures running; specify switch_ip",
                        "switch_ips": mine}
            return {"running": False, "phase": "idle"}
        return sess.snapshot(since_seq)


def list_live_sessions(owner: str = "") -> Dict[str, Any]:
    """Snapshot of THIS owner's tracked sessions — powers the multi-switch dashboard.
    Scoped so one user's tab strip never shows another user's captures."""
    owner = owner or ""
    with _LOCK:
        mine = [s for (o, _ip), s in _SESSIONS.items() if o == owner]
        sessions = [s.snapshot() for s in mine]
        running = sum(1 for s in mine if s.running)
    return {
        "sessions": sessions,
        "running_count": running,
        "max_sessions": MAX_CONCURRENT_SESSIONS,
    }


def pause_live(switch_ip: str = "", owner: str = "") -> Dict[str, Any]:
    """Stop the sniffer but keep the session + mirror alive (dashboard freezes)."""
    with _LOCK:
        sess = _get_session(owner, switch_ip)
        if sess is None:
            return {"ok": False, "error": "No matching live capture running"}
    return sess.pause_capture()


def resume_live(switch_ip: str = "", owner: str = "") -> Dict[str, Any]:
    """Restart the sniffer on a paused session (mirror already in place)."""
    with _LOCK:
        sess = _get_session(owner, switch_ip)
        if sess is None:
            return {"ok": False, "error": "No matching live session to resume"}
    return sess.resume_capture()


def cleanup_live(switch_ip: str = "", owner: str = "") -> Dict[str, Any]:
    """Tear down the mirror (and any added route) and end one switch's session."""
    with _LOCK:
        sess = _get_session(owner, switch_ip)
        if sess is None:
            return {"ok": False, "error": "No matching live capture running",
                    "cleaned": True}
    # run teardown outside the lock (it does network I/O)
    mirror_name = sess.mirror_name
    report = sess.cleanup()
    summary = sess.snapshot()
    return {
        "ok": True,
        "switch_ip": sess.switch_ip,
        "mirror_name": mirror_name,
        "cleaned": bool(report.get("cleaned", False)),
        "cleanup": report,
        "capture_drops": report.get("capture_drops"),
        "summary": {
            "total_packets": summary.get("total_packets"),
            "total_bytes": summary.get("total_bytes"),
            "elapsed": summary.get("elapsed"),
            "avg_pps": summary.get("avg_pps"),
            "unique_flows": summary.get("unique_flows"),
        },
        "log": sess.get_log(),
    }


def stop_live(switch_ip: str = "", owner: str = "") -> Dict[str, Any]:
    """Back-compat: the original single 'stop' == full cleanup."""
    return cleanup_live(switch_ip, owner=owner)


def forget_live(switch_ip: str, owner: str = "") -> Dict[str, Any]:
    """Drop a finished (non-running) session's slot entirely, e.g. so a dismissed
    tab disappears from list_live_sessions(). Refuses while still running."""
    owner = owner or ""
    switch_ip = (switch_ip or "").strip()
    with _LOCK:
        sess = _SESSIONS.get((owner, switch_ip))
        if sess is None:
            return {"ok": True}  # already gone
        if sess.running:
            return {"ok": False, "error": "capture still running; stop it first"}
        del _SESSIONS[(owner, switch_ip)]
        return {"ok": True}


def enable_ipfwd_live(switch_ip: str = "", owner: str = "") -> Dict[str, Any]:
    """User-triggered: enable IP forwarding on the switch for this session's mirror."""
    with _LOCK:
        sess = _get_session(owner, switch_ip)
        if sess is None:
            return {"ok": False, "error": "No matching live capture running"}
    return sess.enable_ipfwd_on_demand()


def export_pcap_live(switch_ip: str = "", owner: str = "") -> Optional[bytes]:
    """Export captured inner frames as a pcap file. Returns bytes or None."""
    with _LOCK:
        sess = _get_session(owner, switch_ip)
        if sess is None:
            return None
    return sess.export_pcap()


def live_packet(switch_ip: str, seq: int, owner: str = "") -> Optional[Dict[str, Any]]:
    """Raw inner bytes + metadata for one captured packet (on-demand full decode).
    Returns None if there is no matching session or the packet has rolled out of
    the window."""
    with _LOCK:
        sess = _get_session(owner, switch_ip)
        if sess is None:
            return None
    try:
        return sess.packet_raw(int(seq))
    except Exception:
        return None


def is_running(switch_ip: str = "", owner: str = "") -> bool:
    owner = owner or ""
    with _LOCK:
        if switch_ip:
            s = _SESSIONS.get((owner, switch_ip.strip()))
            return bool(s and s.running)
        return any(s.running for (o, _ip), s in _SESSIONS.items() if o == owner)


# ═══════════════════════════════════════════════════════════════════════════════
#  Self-test  (python3 live_erspan.py)
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import sys

    def _build_erspan_ii_packet() -> bytes:
        """Craft a synthetic outer-Ethernet ERSPAN Type II frame carrying an
        inner IPv4/TCP packet 10.0.0.1:1234 -> 10.0.0.2:80, for decap testing."""
        # inner: eth (dst,src,0x0800) + IPv4(TCP) + tcp ports
        inner_eth = (b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66"
                     + struct.pack("!H", _ETH_IPV4))
        # IPv4 header (20 bytes), proto 6 (TCP)
        ip = bytearray(20)
        ip[0] = 0x45
        ip[9] = 6
        ip[12:16] = socket.inet_aton("10.0.0.1")
        ip[16:20] = socket.inet_aton("10.0.0.2")
        tcp = struct.pack("!HH", 1234, 80) + b"\x00" * 16
        inner = inner_eth + bytes(ip) + tcp

        # ERSPAN II header (8 bytes) — contents don't matter for length-only strip
        erspan = b"\x10\x00" + b"\x00\x00" + b"\x00\x00\x00\x00"
        # GRE: flags with S bit (0x10) set, proto 0x88BE, + 4-byte seq
        gre = bytes([0x10, 0x00]) + struct.pack("!H", _GRE_PROTO_ERSPAN_II) + b"\x00\x00\x00\x01"
        gre_payload = gre + erspan + inner
        # outer IPv4, proto 47 (GRE), src=switch 192.168.1.1
        oip = bytearray(20)
        oip[0] = 0x45
        oip[9] = 47
        oip[12:16] = socket.inet_aton("192.168.1.1")
        oip[16:20] = socket.inet_aton("192.168.1.99")
        outer_ip = bytes(oip) + gre_payload
        outer_eth = (b"\x00\x00\x00\x00\x00\x01" + b"\x00\x00\x00\x00\x00\x02"
                     + struct.pack("!H", _ETH_IPV4))
        return outer_eth + outer_ip

    def _build_erspan_type_i_stp() -> bytes:
        """Craft an ERSPAN Type I frame (no shim) carrying an inner 802.3/LLC STP
        BPDU — the real §5 lab shape — starting at the outer IPv4 header."""
        inner_eth = (bytes.fromhex("0180c2000000")       # dst: STP multicast
                     + bytes.fromhex("0004969bc103")     # src: switch MAC (lab)
                     + struct.pack("!H", 0x0026)         # 802.3 length
                     + bytes([0x42, 0x42, 0x03])         # LLC DSAP/SSAP/ctrl = STP
                     + bytes([0x00, 0x00, 0x00, 0x00]))  # BPDU: protoId/ver/type=Config
        gre = bytes([0x10, 0x00]) + struct.pack("!H", _GRE_PROTO_ERSPAN_II) + b"\x00\x00\x00\x01"
        gre_payload = gre + inner_eth                    # Type I: Ethernet follows GRE directly
        oip = bytearray(20)
        oip[0] = 0x45
        oip[9] = 47
        oip[12:16] = socket.inet_aton("10.127.11.163")   # outer src (lab)
        oip[16:20] = socket.inet_aton("134.141.23.210")  # analyzer dst (lab)
        return bytes(oip) + gre_payload

    print("live_erspan self-test")
    print("-" * 50)

    pkt = _build_erspan_ii_packet()
    d = decap_erspan(pkt, has_outer_eth=True)
    assert d is not None, "decap returned None"
    assert d["outer_src"] == "192.168.1.1", d
    inner = d["inner"]
    assert inner["src"] == "10.0.0.1", inner
    assert inner["dst"] == "10.0.0.2", inner
    assert inner["l4"] == "TCP", inner
    assert inner["sport"] == 1234 and inner["dport"] == 80, inner
    print("  [ok] ERSPAN Type II decapsulation ->", inner["src"], "->", inner["dst"],
          inner["l4"], inner["sport"], inner["dport"])

    # Bug 3: outer framing auto-detection (raw IP / DLT_NULL / Ethernet)
    raw_ip = pkt[14:]                                  # same packet, no Ethernet header
    assert find_outer_ipv4(raw_ip) == raw_ip, "raw IPv4 not detected"
    dnull_le = b"\x02\x00\x00\x00" + raw_ip            # BSD loopback, little-endian AF_INET
    dnull_be = b"\x00\x00\x00\x02" + raw_ip            # big-endian AF_INET
    assert find_outer_ipv4(dnull_le) == raw_ip, "DLT_NULL (LE) not detected"
    assert find_outer_ipv4(dnull_be) == raw_ip, "DLT_NULL (BE) not detected"
    assert find_outer_ipv4(pkt) == raw_ip, "Ethernet outer not detected"
    assert find_outer_ipv4(b"\x00" * 8) is None, "garbage should not decode"
    for framed in (pkt, raw_ip, dnull_le, dnull_be):
        dd = decap_erspan(framed, auto_framing=True)
        assert dd is not None and dd["inner"]["src"] == "10.0.0.1", framed[:4]
    print("  [ok] Bug 3: raw-IP / DLT_NULL / Ethernet framing all decap correctly")

    # ── dumpcap cross-platform link-layer strip (macOS + Linux capture backend) ──
    import io as _io
    _ipfix = bytes([0x45, 0x00, 0x00, 0x28]) + bytes(16) + b"GREPAYLOAD..."

    def _eth(payload, vlan=0):
        h = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66"
        if vlan:
            h += b"\x81\x00" + vlan.to_bytes(2, "big")
        return h + b"\x08\x00" + payload

    _sll = (b"\x00\x00\x00\x01\x00\x06\xaa\xbb\xcc\xdd\xee\xff\x00\x00\x08\x00") + _ipfix
    _sll2 = (b"\x08\x00\x00\x00\x00\x00\x00\x02\x00\x01\x00\x06"
             b"\xaa\xbb\xcc\xdd\xee\xff\x00\x00") + _ipfix
    _pktap = (b"\x20\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00" + bytes(20)) + _eth(_ipfix)
    assert strip_link_to_ipv4(LINKTYPE_ETHERNET, _eth(_ipfix)) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_ETHERNET, _eth(_ipfix, 0x0A)) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_NULL, b"\x02\x00\x00\x00" + _ipfix) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_NULL, b"\x00\x00\x00\x02" + _ipfix) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_RAW, _ipfix) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_LINUX_SLL, _sll) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_LINUX_SLL2, _sll2) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_PKTAP, _pktap) == _ipfix
    assert strip_link_to_ipv4(LINKTYPE_ETHERNET,
                              _eth(_ipfix)[:12] + b"\x86\xdd" + _ipfix) is None
    _gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 0x40000, LINKTYPE_LINUX_SLL2)
    _rec = struct.pack("<IIII", 0, 0, len(_sll2), len(_sll2)) + _sll2
    _stm = _io.BytesIO(_gh + _rec + _rec)
    _parsed = _parse_pcap_global_header(_stm)
    assert _parsed is not None and _parsed[1] == LINKTYPE_LINUX_SLL2
    _rechdr = _parsed[0]
    _cnt = 0
    while True:
        _h = _read_exact(_stm, _rechdr.size)
        if len(_h) < _rechdr.size:
            break
        _incl = _rechdr.unpack(_h)[2]
        assert strip_link_to_ipv4(LINKTYPE_LINUX_SLL2, _read_exact(_stm, _incl)) == _ipfix
        _cnt += 1
    assert _cnt == 2
    print("  [ok] dumpcap link strip: Ethernet/VLAN/NULL/RAW/SLL/SLL2/PKTAP + pcap stream")

    # ── psutil-free IP -> interface resolution (macOS ifconfig + Linux `ip`) ──
    _ifc = (
        "en0: flags=8863<UP,BROADCAST> mtu 1500\n"
        "\tinet 10.0.0.142 netmask 0xffffff00 broadcast 10.0.0.255\n"
        "\tinet6 fe80::1%en0 prefixlen 64\n"
        "utun4: flags=8051<UP,POINTOPOINT> mtu 1400\n"
        "\tinet 134.141.23.210 --> 134.141.23.210 netmask 0xffffffff\n"
        "lo0: flags=8049<UP,LOOPBACK> mtu 16384\n"
        "\tinet 127.0.0.1 netmask 0xff000000\n"
    )
    _m = _parse_ifconfig_ipv4_map(_ifc)
    assert _m.get("10.0.0.142") == ["en0"], _m
    assert _m.get("134.141.23.210") == ["utun4"], _m   # point-to-point: local, not peer
    assert _m.get("127.0.0.1") == ["lo0"], _m
    assert "fe80::1%en0" not in _m                      # inet6 ignored
    _ipr = (
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n"
        "2: eth0    inet6 ::1/128 scope host\n"
    )
    _mr = _parse_iproute_ipv4_map(_ipr)
    assert _mr.get("10.0.0.5") == ["eth0"], _mr
    assert _mr.get("127.0.0.1") == ["lo"], _mr
    assert "::1" not in _mr
    print("  [ok] IP->iface resolution: ifconfig (incl. utun -->) + `ip -o -4 addr`")

    # Bug 4: ERSPAN Type I (no shim) vs Type II (8-byte shim) detection
    _eth_ii = (b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66"
               + struct.pack("!H", _ETH_IPV4) + b"\x45" + b"\x00" * 40)
    assert _detect_erspan_hdr(b"\x00" * 8 + _eth_ii) == 8, "Type II shim not detected"
    _eth_stp = (bytes.fromhex("0180c2000000") + bytes.fromhex("0004969bc103")
                + struct.pack("!H", 0x0026) + bytes([0x42, 0x42, 0x03, 0, 0, 0, 0]))
    assert _detect_erspan_hdr(_eth_stp) == 0, "Type I (no shim) not detected"
    # existing Type II packet must STILL decode (line above already proved it)
    ti = _build_erspan_type_i_stp()
    for framed in (ti, b"\x02\x00\x00\x00" + ti):          # raw IP and DLT_NULL
        dt = decap_erspan(framed, auto_framing=True)
        assert dt is not None, "Type I decap returned None"
        assert dt["inner"]["proto"] == "STP", dt["inner"]
        assert dt["inner"]["src"] == "00:04:96:9b:c1:03", dt["inner"]
    print("  [ok] Bug 4: Type I (no shim) -> inner STP", dt["inner"]["src"],
          "| Type II shim still detected")

    # Bug 2: interface discovery — zero/empty handled cleanly, no exceptions
    assert interface_for_ip("") is None
    assert interfaces_for_ip("") == []
    assert interfaces_for_ip("203.0.113.255") == [], "unroutable IP should match nothing"
    assert interface_for_ip("203.0.113.255") is None
    _lo = interfaces_for_ip("127.0.0.1")               # psutil present here -> ['lo'] etc.
    print("  [ok] Bug 2: interface discovery (zero/multi safe); 127.0.0.1 ->", _lo or "n/a")

    # stats engine
    st = LiveStats()
    for _ in range(500):
        st.record(d["length"], d["inner"])
    snap = st.snapshot()
    assert snap["total_packets"] == 500, snap
    assert snap["top_protocols"][0][0] == "TCP", snap
    assert snap["top_flows"][0]["flow"].startswith("10.0.0.1"), snap
    assert len(snap["pps_history"]) == _HISTORY_SECONDS, len(snap["pps_history"])
    assert len(snap["bps_history"]) == _HISTORY_SECONDS, len(snap["bps_history"])
    assert snap["decoded"] is True, snap
    assert snap["recent_packets"], "feed should not be empty"
    row = snap["recent_packets"][-1]
    assert row["proto"] == "TCP" and row["seq"] > 0, row
    assert "SYN" in row["info"] or "[" in row["info"], row
    assert isinstance(snap["protocol_counts"], dict) and snap["protocol_counts"], snap
    print("  [ok] stats engine: 500 pkts, top proto",
          snap["top_protocols"][0], "top flow", snap["top_flows"][0]["flow"])
    print("       feed tail:", row["proto"], row["src"], "->", row["dst"], row["info"])

    # L2 control-plane classification (STP BPDU + LACPDU)
    stp_eth = (bytes.fromhex("0180c2000000") + bytes.fromhex("001122334455")
               + struct.pack("!H", 0x0026)          # 802.3 length
               + bytes([0x42, 0x42, 0x03])          # LLC: DSAP/SSAP/ctrl
               + bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))  # BPDU hdr → Config
    stp = parse_inner_frame(stp_eth)
    assert stp["proto"] == "STP", stp
    # §8/§13: L2 frames carry the real src/dst MACs (dst = STP multicast)
    assert stp["src"] == "00:11:22:33:44:55", stp
    assert stp["dst"] == "01:80:c2:00:00:00", stp
    lacp_eth = (bytes.fromhex("0180c2000002") + bytes.fromhex("001122334455")
                + struct.pack("!H", _ETH_SLOW) + bytes([0x01]))  # subtype 1 = LACP
    lacp = parse_inner_frame(lacp_eth)
    assert lacp["proto"] == "LACP", lacp
    assert lacp["dst"] == "01:80:c2:00:00:02", lacp
    arp_eth = (bytes.fromhex("ffffffffffff") + bytes.fromhex("001122334455")
               + struct.pack("!H", _ETH_ARP)
               + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
               + bytes.fromhex("001122334455") + socket.inet_aton("10.10.1.5")
               + bytes(6) + socket.inet_aton("10.10.1.9"))
    arp = parse_inner_frame(arp_eth)
    assert arp["proto"] == "ARP" and arp["src"] == "10.10.1.5", arp
    # EAPOL (802.1X) classification
    eapol_eth = (bytes.fromhex("0180c2000003") + bytes.fromhex("001122334455")
                 + struct.pack("!H", _ETH_EAPOL) + bytes([0x02, 0x01]))  # type 1 = Start
    eapol = parse_inner_frame(eapol_eth)
    assert eapol["proto"] == "EAPOL" and eapol["info"] == "EAPOL-Start", eapol
    assert eapol["src"] == "00:11:22:33:44:55" and eapol["dst"] == "01:80:c2:00:00:03", eapol
    print("  [ok] L2 classification: STP/LACP/ARP/EAPOL ->", stp["info"], "|",
          lacp["info"], "|", arp["info"], "|", eapol["info"],
          "| STP dst", stp["dst"])

    # RADIUS classification (MAC / 802.1X auth control traffic) + L2 fallback
    def _mkmac(s): return bytes.fromhex(s.replace(":", ""))
    _eth_h = _mkmac("00:11:22:33:44:55") + _mkmac("aa:bb:cc:dd:ee:ff") + b"\x08\x00"
    # IPv4/UDP from the RADIUS server (1812) → NAS, code 2 = Access-Accept
    _ipu = (bytes([0x45, 0x00]) + struct.pack("!H", 60) + b"\x00\x00\x00\x00"
            + bytes([64, 17, 0, 0]) + socket.inet_aton("10.1.1.10")
            + socket.inet_aton("10.1.1.1"))
    _udp = struct.pack("!HH", 1812, 40000) + struct.pack("!HH", 40, 0)
    _radius = bytes([2, 7]) + struct.pack("!H", 32) + bytes(28)   # code=2 Access-Accept
    _rad = parse_inner_frame(_eth_h + _ipu + _udp + _radius)
    assert _rad["proto"] == "RADIUS", _rad
    assert "Access-Accept" in _rad["info"], _rad["info"]
    assert _rad["src"] == "10.1.1.10", _rad
    # synthetic/test frame: EtherType 0x0800 but payload is NOT valid IPv4 (the
    # incrementing-byte pattern from the field capture) → L2 fallback shows MACs
    _testf = _eth_h + bytes(range(0, 46))
    _tf = parse_inner_frame(_testf)
    assert _tf["proto"] == "IPv4?", _tf                       # not blank/OTHER
    assert _tf["src"] == "aa:bb:cc:dd:ee:ff", _tf             # source MAC surfaced
    assert _tf["dst"] == "00:11:22:33:44:55", _tf
    assert "not valid IPv4" in _tf["info"], _tf["info"]
    print("  [ok] RADIUS decode (Access-Accept) + L2 fallback shows MAC/EtherType, not blank")

    # command builders + cleanup heuristic
    cmds = build_create_cmds("AI_CAPTURE", "10.120.54.67", "1:1", "ingress-and-egress")
    assert cmds[0] == ("create mirror AI_CAPTURE to remote-ip 10.120.54.67 "
                       "from auto-source-ip ping-check on"), cmds[0]
    assert cmds[1] == "configure mirror AI_CAPTURE add port 1:1 ingress-and-egress"
    assert cmds[2] == "enable mirror AI_CAPTURE"
    assert build_teardown_cmds("AI_CAPTURE") == [
        "disable mirror AI_CAPTURE", "delete mirror AI_CAPTURE"]
    print("  [ok] EXOS command builders match the required syntax")

    assert mirror_present("Mirror AI_CAPTURE not found.", "AI_CAPTURE") is False
    assert mirror_present("", "AI_CAPTURE") is False
    assert mirror_present(
        "Mirror AI_CAPTURE\n  Destination: remote-ip 10.120.54.67\n  Enabled",
        "AI_CAPTURE") is True
    print("  [ok] cleanup verification heuristic")

    # tcpdump length parser
    assert _tcpdump_length("12:00:00.0 IP a > b: GREv0, length 1234") == 1248
    assert _tcpdump_length("no length here") is None
    print("  [ok] tcpdump length parser")

    # backend selection never crashes; analyzer_ip is plumbed through (Bug 1)
    snf = _select_sniffer("192.168.1.1", lambda l, i: None, "10.0.0.9")
    assert snf.analyzer_ip == "10.0.0.9", snf.analyzer_ip     # filter target
    assert snf.switch_ip == "192.168.1.1", snf.switch_ip      # kept for logging only
    assert snf.learned_src == "", snf.learned_src
    snf._note_first("10.127.11.163")                          # learn real outer src
    assert snf.learned_src == "10.127.11.163", snf.learned_src
    snf._note_first("10.9.9.9")                               # first-wins, not overwritten
    assert snf.learned_src == "10.127.11.163", snf.learned_src
    print("  [ok] Bug 1: sniffers filter on analyzer_ip, learn outer src ->",
          snf.learned_src)
    print("  [ok] sniffer backend selected on this host:", snf.name)
    if getattr(snf, "note", ""):
        print("       note:", snf.note[:80])

    # Phase 4: Stage 2 ping gating + §10 startup order + first-GRE watcher (mocked SSH)
    class _FakeSwitch:
        def __init__(self, ping_ok=True):
            self.ping_ok = ping_ok
            self.cmds = []
        def exec(self, cmd):
            self.cmds.append(cmd)
            c = cmd.lower()
            if c.startswith("ping"):
                return ("3 packets transmitted, 3 received, 0.0% packet loss\n"
                        "16 bytes from host" if self.ping_ok else
                        "3 packets transmitted, 0 packets received, 100% packet loss")
            if c.startswith("show mirror"):
                return "Mirror AI_CAPTURE not found."
            return "ok"

    def _mk(ping_ok, tmo):
        sw = _FakeSwitch(ping_ok)
        sess = LiveErspanSession(
            "192.0.2.1", "admin", "x", analyzer_ip="203.0.113.9",
            first_gre_timeout=tmo,
            ssh_connect=lambda h, u, p: object(),
            ssh_exec=lambda c, cmd, timeout=15: (sw.exec(cmd), "", 0))
        return sess, sw

    # (a) unreachable analyzer -> refuse before creating the mirror
    s1, sw1 = _mk(ping_ok=False, tmo=0.2)
    try:
        s1.start()
        raise AssertionError("start() should raise when the analyzer is unreachable")
    except RuntimeError as e:
        assert "not reachable" in str(e).lower(), e
    assert not any("create mirror" in c.lower() for c in sw1.cmds), sw1.cmds
    assert s1.phase == "error", s1.phase
    s1._stop_sniffer()
    print("  [ok] Stage 2: unreachable analyzer -> mirror never created")

    # (b) reachable -> ping precedes create; receiver exists; no-traffic watcher fires
    s2, sw2 = _mk(ping_ok=True, tmo=0.3)
    s2.start()
    order = [c.lower() for c in sw2.cmds]
    pi = next(i for i, c in enumerate(order) if c.startswith("ping"))
    ci = next(i for i, c in enumerate(order) if c.startswith("create mirror"))
    assert pi < ci, order                         # §10: validate reachability first
    assert s2.sniffer is not None                 # receiver was started pre-enable
    time.sleep(0.55)
    assert s2.no_traffic is True, "no-traffic watcher should have fired"
    assert s2.capture_confirmed is False, s2.capture_confirmed
    s2.running = False
    s2._stop_sniffer()
    print("  [ok] §10 order: ping before create; no-traffic diagnostic set")

    # (c) a first packet flips capture_confirmed
    s3, sw3 = _mk(ping_ok=True, tmo=1.5)
    s3.start()
    s3.stats.record(64, parse_inner_frame(_eth_stp))   # simulate first ERSPAN packet
    time.sleep(0.4)
    assert s3.capture_confirmed is True, "capture should confirm on first packet"
    assert s3.no_traffic is False, s3.no_traffic
    s3.running = False
    s3._stop_sniffer()
    print("  [ok] first-GRE watcher confirms capture on first packet")

    # Reachability remediation (opt-in, user-supplied gateway) — command builders
    assert is_ipv4("10.10.1.1") and is_ipv4("0.0.0.0") and is_ipv4("255.255.255.255")
    assert not is_ipv4("10.10.1") and not is_ipv4("10.10.1.256")
    assert not is_ipv4("10.10.1.1; delete vlan Default") and not is_ipv4("")
    assert (build_route_add_cmd("203.0.113.9", "10.10.1.1", "VR-Mgmt")
            == "configure iproute add 203.0.113.9/32 10.10.1.1 vr VR-Mgmt")
    assert build_ipforwarding_cmd() == "enable ipforwarding"
    assert build_ping_vr_cmd("VR-Mgmt", "203.0.113.9") == "ping vr VR-Mgmt 203.0.113.9"
    assert (build_route_delete_cmd("203.0.113.9", "10.10.1.1", "VR-Mgmt")
            == "configure iproute delete 203.0.113.9/32 10.10.1.1 vr VR-Mgmt")

    class _ReachSwitch:
        """ping count fails; `ping vr` succeeds only after a route has been added."""
        def __init__(self, fixable=True):
            self.fixable = fixable
            self.route_added = False
            self.cmds = []
        def exec(self, cmd):
            self.cmds.append(cmd)
            c = cmd.lower()
            if c.startswith("configure iproute add"):
                self.route_added = True
                return "route added"
            if c.startswith("ping vr"):
                ok = self.route_added and self.fixable
                return ("0.0% packet loss\n16 bytes from host" if ok else
                        "100% packet loss")
            if c.startswith("ping"):                    # initial ping count 3 -> fail
                return "0 packets received, 100% packet loss"
            if c.startswith("show mirror"):
                return "Mirror AI_CAPTURE not found."
            return "ok"

    def _mk_reach(fixable):
        sw = _ReachSwitch(fixable)
        sess = LiveErspanSession(
            "192.0.2.1", "admin", "x", analyzer_ip="203.0.113.9",
            first_gre_timeout=0.0, route_gateway="10.10.1.1",
            ssh_connect=lambda h, u, p: object(),
            ssh_exec=lambda c, cmd, timeout=15: (sw.exec(cmd), "", 0))
        return sess, sw

    # (d) unreachable + gateway -> remediate -> reachable -> mirror proceeds
    sr, swr = _mk_reach(fixable=True)
    sr.start()
    low = [c.lower() for c in swr.cmds]
    ri = next(i for i, c in enumerate(low) if c.startswith("configure iproute add"))
    fi = next(i for i, c in enumerate(low) if c.startswith("enable ipforwarding"))
    vi = next(i for i, c in enumerate(low) if c.startswith("ping vr"))
    ci = next(i for i, c in enumerate(low) if c.startswith("create mirror"))
    assert ri < fi < vi < ci, low                       # route -> fwd -> re-ping -> create
    assert sr._added_route and sr._enabled_ip_forwarding_vlan == "global"
    sr.running = False
    sr._stop_sniffer()
    # teardown removes the route but does NOT revert ip forwarding
    rep = sr.stop()
    assert rep.get("route_removed") is True, rep
    assert any(c.lower().startswith("configure iproute delete") for c in swr.cmds)
    assert rep.get("ip_forwarding_enabled_vlan") == "global"
    assert rep.get("ip_forwarding_reverted") is False, rep
    print("  [ok] remediation: route+fwd+re-ping -> mirror; teardown deletes route, keeps fwd")

    # (e) unreachable + gateway -> remediation still fails -> abort, route cleaned up
    sf, swf = _mk_reach(fixable=False)
    try:
        sf.start()
        raise AssertionError("start() should raise when remediation cannot fix reachability")
    except RuntimeError as e:
        assert "not reachable" in str(e).lower(), e
    assert not any("create mirror" in c.lower() for c in swf.cmds), swf.cmds
    assert any(c.lower().startswith("configure iproute delete") for c in swf.cmds), swf.cmds
    assert sf._added_route == "", "route tracker should be cleared after cleanup"
    sf._stop_sniffer()
    print("  [ok] remediation fails -> mirror never created; added route rolled back")

    # (f) unreachable + NO gateway -> behavior unchanged (no remediation attempted)
    sn, swn = _mk(ping_ok=False, tmo=0.2)
    try:
        sn.start()
        raise AssertionError("should still abort without a gateway")
    except RuntimeError:
        pass
    assert not any("iproute" in c.lower() for c in swn.cmds), swn.cmds
    sn._stop_sniffer()
    print("  [ok] no gateway -> unreachable path unchanged (no route/fwd touched)")

    # Lifecycle: Stop Capture (pause) vs Cleanup — the correctness core is that
    # pause/resume issue ZERO switch commands and cleanup issues the teardown.
    sp, swp = _mk(ping_ok=True, tmo=1.5)
    sp.start()
    n_after_start = len(swp.cmds)
    rp = sp.pause_capture()
    assert rp["ok"] and sp.running is True and sp.capturing is False, rp
    assert sp.phase == "paused", sp.phase
    assert len(swp.cmds) == n_after_start, "pause must issue NO switch commands"
    rr = sp.resume_capture()
    assert rr["ok"] and sp.capturing is True and sp.phase == "capturing", rr
    assert len(swp.cmds) == n_after_start, "resume must issue NO switch commands"
    n_before_cleanup = len(swp.cmds)
    rep = sp.cleanup()
    assert sp.running is False and sp.phase == "done", sp.phase
    teardown = [c.lower() for c in swp.cmds[n_before_cleanup:]]   # only cleanup's cmds
    assert any(c.startswith("disable mirror") for c in teardown), teardown
    assert any(c.startswith("delete mirror") for c in teardown), teardown
    assert sp.resume_capture()["ok"] is False, "resume after cleanup must be refused"
    sp._stop_sniffer()
    print("  [ok] lifecycle: pause/resume touch no switch; cleanup tears down; resume-after-cleanup refused")

    # dumpcap drop-summary parsing (kernel drops surfaced at stop). Use the macOS
    # label form 'Wi-Fi: en0' whose INTERNAL colon previously truncated the match.
    _dl = ("Packets received/dropped on interface 'Wi-Fi: en0': 1234/5 "
           "(pcap:3/dumpcap:0/flushed:0/ps_ifdrop:2) (0.4%)")
    _dm = _DumpcapSniffer._DROP_RE.search(_dl)
    assert _dm and int(_dm.group(1)) == 1234 and int(_dm.group(2)) == 5, _dl
    _pm = _DumpcapSniffer._PSIFDROP_RE.search(_dl)
    assert _pm and int(_pm.group(1)) == 2, _dl
    # end-to-end: after stop(), .drops is a settled int (not None), proving the
    # stderr-drain thread was joined before the counter is read (no race).
    class _FakeProc:
        def __init__(self):
            self.stderr = _io.BytesIO(_dl.encode())
            self.stdout = _io.BytesIO(b"")
        def terminate(self): pass
        def wait(self, timeout=None): return 0
        def poll(self): return 0
    _snf = _DumpcapSniffer("1.1.1.1", lambda *a: None, iface="en0")
    _snf._proc = _fp = _FakeProc()
    _snf._stderr_thread = threading.Thread(target=_snf._drain_stderr, args=(_fp,))
    _snf._stderr_thread.start()
    _snf.stop()
    assert _snf.drops == 7 and _snf.recv == 1234, (_snf.drops, _snf.recv)  # 5 + ps_ifdrop 2
    print("  [ok] dumpcap drop-summary parse (colon-safe) + settled after stop: recv=1234 drops=7")

    # false-DOWN fix: decoded ERSPAN traffic corrects a status latched at bring-up
    sd, _swd = _mk(ping_ok=True, tmo=1.5)
    sd.running = True
    sd.phase = "capturing"
    sd.mirror_status = "DOWN"                 # transient bring-up value, never re-polled
    class _FakeSn:
        name = "dumpcap"; learned_src = "10.0.0.9"
    sd.sniffer = _FakeSn()
    sd.stats.record(64, parse_inner_frame(_eth_stp))   # a real decoded ERSPAN packet
    sd._start_first_gre_watch()
    time.sleep(0.4)
    assert sd.capture_confirmed is True, "traffic should confirm capture"
    assert sd.mirror_status == "UP_ACTIVE", ("stale DOWN not corrected", sd.mirror_status)
    sd.running = False
    print("  [ok] confirmed traffic corrects a false-DOWN mirror status -> UP_ACTIVE")

    # Phase 5: Stage 4 status classifier + Stage 5 IP-forwarding (mocked SSH)
    up_txt = ("AI_CAPTURE (Enabled)\nMirror to remote IP: 203.0.113.9\n"
              "Ping check: On\nStatus: Up. Active\n")
    down_txt = ("AI_CAPTURE (Enabled)\nMirror to remote IP: 203.0.113.9\n"
                "Status: Down. IP forwarding not enabled on VLAN to route\n")
    assert classify_mirror_status(up_txt, "AI_CAPTURE") == "UP_ACTIVE"
    assert classify_mirror_status(down_txt, "AI_CAPTURE") == "DOWN"
    assert classify_mirror_status("Mirror AI_CAPTURE not found.", "AI_CAPTURE") == "ABSENT"
    assert mirror_needs_ip_forwarding(down_txt) is True
    assert mirror_needs_ip_forwarding(up_txt) is False
    _iproute = ("Ori Destination     Gateway    Mtr Flags     VLAN     Duration\n"
                "#s  203.0.113.0/24  10.9.9.1   1   UG-------  corpVR   0d:1h\n")
    assert parse_egress_vlan(_iproute) == "corpVR", parse_egress_vlan(_iproute)
    print("  [ok] Stage 4: status classifier + egress-VLAN parse")

    class _FwSwitch:
        def __init__(self):
            self.ipfwd = False
            self.created = False
            self.cmds = []
        def exec(self, cmd):
            self.cmds.append(cmd)
            c = cmd.lower()
            if c.startswith("ping"):
                return "0.0% packet loss\n16 bytes from host"
            if c.startswith("create mirror"):
                self.created = True
                return "created"
            if c.startswith("delete mirror"):
                self.created = False
                return "ok"
            if c.startswith("enable ipforwarding"):
                self.ipfwd = True
                return "ok"
            if c.startswith("show iproute"):
                return _iproute
            if c.startswith("show mirror"):
                if not self.created:
                    return "Mirror AI_CAPTURE not found."
                return up_txt if self.ipfwd else down_txt
            return "ok"

    def _mk5(opt_in):
        sw = _FwSwitch()
        sess = LiveErspanSession(
            "192.0.2.1", "admin", "x", analyzer_ip="203.0.113.9",
            first_gre_timeout=0.1, enable_ip_forwarding=opt_in,
            ssh_connect=lambda h, u, p: object(),
            ssh_exec=lambda c, cmd, timeout=15: (sw.exec(cmd), "", 0))
        return sess, sw

    # opt-in OFF: detect DOWN + IP-forwarding, report the VLAN, but don't enable it
    sA, swA = _mk5(False)
    sA.start()
    assert sA.mirror_status == "DOWN", sA.mirror_status
    assert not any("enable ipforwarding" in c.lower() for c in swA.cmds), swA.cmds
    assert sA._enabled_ip_forwarding_vlan == ""
    sA.running = False
    sA._stop_sniffer()
    print("  [ok] Stage 5: DOWN + IP-forwarding detected; not changed without opt-in")

    # opt-in ON: enable IP forwarding on the resolved VLAN -> mirror goes Up. Active
    sB, swB = _mk5(True)
    sB.start()
    assert any("enable ipforwarding" == c.lower().strip() for c in swB.cmds), swB.cmds
    assert sB.mirror_status == "UP_ACTIVE", sB.mirror_status
    assert sB._enabled_ip_forwarding_vlan == "global", sB._enabled_ip_forwarding_vlan
    rep = sB._safe_teardown(sB._client)
    assert rep.get("cleaned") is True, rep
    assert rep.get("ip_forwarding_enabled_vlan") == "global", rep
    assert rep.get("ip_forwarding_reverted") is False, rep
    sB.running = False
    sB._stop_sniffer()
    print("  [ok] Stage 5: opt-in enables fwding on corpVR -> Up. Active; cleanup notes "
          "it, no auto-revert")

    # Phase 7: §12 pipeline counters, §16 teardown retry, snapshot exposure
    stx = LiveStats()
    stx.note_stage("raw_gre_packets_received")
    stx.note_stage("erspan_packets_decoded")
    stx.note_stage("inner_frames_extracted")
    stx.note_stage("normalization_failures", "bad frame")
    csnap = stx.snapshot()
    assert csnap["counters"]["raw_gre_packets_received"] == 1, csnap["counters"]
    assert csnap["counters"]["normalization_failures"] == 1, csnap["counters"]
    assert csnap["last_decode_failure"] == "bad frame", csnap
    snf2 = _select_sniffer("1.1.1.1", stx.record, "2.2.2.2", "", stx.note_stage)
    assert snf2._event == stx.note_stage      # sniffers get the counter hook
    print("  [ok] §12: pipeline counters + sniffer event hook")

    class _Sticky:
        def __init__(self, needed):
            self.d = 0
            self.needed = needed
            self.cmds = []
        def exec(self, cmd):
            self.cmds.append(cmd)
            c = cmd.lower()
            if c.startswith("delete mirror"):
                self.d += 1
            if c.startswith("show mirror"):
                return ("Mirror AI_CAPTURE not found." if self.d >= self.needed
                        else "Mirror AI_CAPTURE\n  Enabled")
            return "ok"

    def _mk7(needed):
        sk = _Sticky(needed)
        s = LiveErspanSession(
            "192.0.2.1", "admin", "x", analyzer_ip="203.0.113.9",
            ssh_connect=lambda h, u, p: object(),
            ssh_exec=lambda c, cmd, timeout=15: (sk.exec(cmd), "", 0))
        return s, sk

    s7, sk7 = _mk7(2)                                   # gone after the 2nd delete
    rep7 = s7._safe_teardown(object())
    assert rep7["cleaned"] is True and len(rep7["attempts"]) == 2, rep7
    s8, sk8 = _mk7(99)                                  # never goes away
    rep8 = s8._safe_teardown(object(), max_attempts=2)
    assert rep8["cleaned"] is False and len(rep8["attempts"]) == 2, rep8
    print("  [ok] §16: teardown retries once then escalates (recovers vs stuck)")

    snp = s7.snapshot()
    for k in ("capture_iface", "outer_src", "capture_confirmed", "no_traffic",
              "mirror_status", "counters", "phase"):
        assert k in snp, k
    assert set(snp["counters"]) == {
        "raw_gre_packets_received", "erspan_packets_decoded",
        "inner_frames_extracted", "normalization_failures"}, snp["counters"]
    print("  [ok] §9/§11/§12: snapshot exposes iface/outer_src/confirmed/status/counters")

    # ── Multi-switch: up to MAX_CONCURRENT_SESSIONS simultaneous captures ───────
    class _MultiSwitch:
        """Always-clean, always-reachable fake switch keyed only by call count."""
        def exec(self, cmd):
            c = cmd.lower()
            if c.startswith("ping"):
                return "3 packets transmitted, 3 received, 0.0% packet loss"
            if c.startswith("show mirror"):
                return "Mirror AI_CAPTURE not found."
            return "ok"

    def _fake_ssh_connect(host, user, pw):
        return object()

    def _fake_ssh_exec(client, cmd, timeout=15):
        return (_MultiSwitch().exec(cmd), "", 0)

    assert not is_running(), "manager should start with nothing running"
    started = []
    for i in range(MAX_CONCURRENT_SESSIONS):
        ip = f"198.51.100.{i+1}"
        res = start_live(ip, "admin", "x", analyzer_ip="203.0.113.9",
                         ssh_connect=_fake_ssh_connect, ssh_exec=_fake_ssh_exec)
        assert res.get("ok"), res
        started.append(ip)
    assert is_running(), "manager should report running with active sessions"

    # a 6th switch is refused once MAX_CONCURRENT_SESSIONS are running
    over = start_live("198.51.100.99", "admin", "x", analyzer_ip="203.0.113.9",
                      ssh_connect=_fake_ssh_connect, ssh_exec=_fake_ssh_exec)
    assert not over.get("ok") and "maximum" in over.get("error", "").lower(), over

    # starting again for an already-running switch_ip is refused too
    dup = start_live(started[0], "admin", "x", analyzer_ip="203.0.113.9",
                     ssh_connect=_fake_ssh_connect, ssh_exec=_fake_ssh_exec)
    assert not dup.get("ok") and "already running" in dup.get("error", "").lower(), dup

    # each switch's stats are independently addressable and don't collide
    for ip in started:
        snap = live_stats(ip)
        assert snap.get("switch_ip") == ip, snap
    all_sessions = list_live_sessions()
    assert len(all_sessions["sessions"]) == MAX_CONCURRENT_SESSIONS, all_sessions
    assert all_sessions["running_count"] == MAX_CONCURRENT_SESSIONS, all_sessions

    # with several sessions running, an un-keyed live_stats() can't guess which
    ambiguous = live_stats()
    assert ambiguous.get("error"), "ambiguous read without switch_ip should error"

    # stop them all; slots free up and a new capture can start again
    for ip in started:
        cres = cleanup_live(ip)
        assert cres.get("ok") and cres.get("switch_ip") == ip, cres
    assert not is_running(), "everything should be stopped after cleanup"
    refill = start_live("198.51.100.99", "admin", "x", analyzer_ip="203.0.113.9",
                        ssh_connect=_fake_ssh_connect, ssh_exec=_fake_ssh_exec)
    assert refill.get("ok"), refill
    cleanup_live("198.51.100.99")
    print(f"  [ok] multi-switch manager: {MAX_CONCURRENT_SESSIONS} concurrent switches, "
          "6th refused, duplicate refused, per-switch stats, cleanup frees slots")

    # ── Multi-switch source isolation: two switches sharing one analyzer_ip ─────
    def _mk_switch_sniffer(cls, expected_src=""):
        events = []
        return cls("192.0.2.1", lambda length, inner: events.append((length, inner)),
                   analyzer_ip="203.0.113.9", on_event=lambda *a, **k: events.append(a),
                   expected_src=expected_src), events

    snfA, evA = _mk_switch_sniffer(_ScapySniffer)
    # switch A's traffic arrives first and locks the session onto its source
    assert snfA._accept_and_lock("10.1.1.1") is True
    assert snfA.learned_src == "10.1.1.1"
    # switch B's traffic (a second concurrent capture's switch) must be rejected
    assert snfA._accept_and_lock("10.2.2.2") is False
    assert snfA.learned_src == "10.1.1.1", "must not be overwritten by the other switch"
    # more of switch A's own traffic keeps flowing normally
    assert snfA._accept_and_lock("10.1.1.1") is True

    # with an explicit hint (caller already knows the source), isolation is
    # immediate — no bootstrap race even before any packet has arrived
    snfB, evB = _mk_switch_sniffer(_ScapySniffer, expected_src="10.2.2.2")
    assert snfB._accept_and_lock("10.1.1.1") is False, "hinted session rejects others"
    assert snfB.learned_src == "", "must not lock onto a rejected source"
    assert snfB._accept_and_lock("10.2.2.2") is True
    assert snfB.learned_src == "10.2.2.2"
    print("  [ok] multi-switch source isolation: bootstrap-lock rejects other "
          "switches' traffic; source_ip_hint isolates immediately")

    # ── VLAN mirror sources (single + multiple), alongside/instead of a port ────
    # port only (back-compat: identical to the original two-arg call)
    cmds = build_create_cmds("AI_CAPTURE", "10.120.54.67", "1:1", "ingress-and-egress")
    assert cmds == [
        "create mirror AI_CAPTURE to remote-ip 10.120.54.67 from auto-source-ip ping-check on",
        "configure mirror AI_CAPTURE add port 1:1 ingress-and-egress",
        "enable mirror AI_CAPTURE",
    ], cmds

    # a single VLAN, no port
    cmds = build_create_cmds("AI_CAPTURE", "10.120.54.67", "", "ingress-and-egress",
                             vlans=["Sales"])
    assert cmds == [
        "create mirror AI_CAPTURE to remote-ip 10.120.54.67 from auto-source-ip ping-check on",
        "configure mirror AI_CAPTURE add vlan Sales",
        "enable mirror AI_CAPTURE",
    ], cmds

    # multiple VLANs, no port — one "add vlan" per name, in order given
    cmds = build_create_cmds("AI_CAPTURE", "10.120.54.67", "", "ingress-and-egress",
                             vlans=["Sales", "Engineering", "Guest"])
    assert cmds == [
        "create mirror AI_CAPTURE to remote-ip 10.120.54.67 from auto-source-ip ping-check on",
        "configure mirror AI_CAPTURE add vlan Sales",
        "configure mirror AI_CAPTURE add vlan Engineering",
        "configure mirror AI_CAPTURE add vlan Guest",
        "enable mirror AI_CAPTURE",
    ], cmds

    # port AND VLANs mixed on one mirror instance — port line first, then VLANs
    cmds = build_create_cmds("AI_CAPTURE", "10.120.54.67", "1:1", "ingress-and-egress",
                             vlans=["Sales", "Engineering"])
    assert cmds == [
        "create mirror AI_CAPTURE to remote-ip 10.120.54.67 from auto-source-ip ping-check on",
        "configure mirror AI_CAPTURE add port 1:1 ingress-and-egress",
        "configure mirror AI_CAPTURE add vlan Sales",
        "configure mirror AI_CAPTURE add vlan Engineering",
        "enable mirror AI_CAPTURE",
    ], cmds
    print("  [ok] build_create_cmds: single VLAN, multiple VLANs, VLAN+port mixed, "
          "port-only back-compat")

    assert is_valid_vlan_name("Sales") and is_valid_vlan_name("VLAN-100") \
        and is_valid_vlan_name("v_1")
    assert not is_valid_vlan_name("") and not is_valid_vlan_name("1Sales") \
        and not is_valid_vlan_name("Sales;drop") and not is_valid_vlan_name("Sa les")
    assert dedupe_preserve_order(["a", "b", "a", "c", "b"]) == ["a", "b", "c"]
    print("  [ok] VLAN name validation + dedupe-preserving-order")

    # start_live end-to-end with VLANs: validation, session wiring, snapshot
    bad = start_live("198.51.100.201", "admin", "x", vlans=["1bad"],
                     ssh_connect=_fake_ssh_connect, ssh_exec=_fake_ssh_exec)
    assert not bad.get("ok") and "invalid vlan" in bad.get("error", "").lower(), bad

    res = start_live("198.51.100.202", "admin", "x", analyzer_ip="203.0.113.9",
                     vlans=["Sales", "Sales", "Engineering"],   # duplicate on purpose
                     ssh_connect=_fake_ssh_connect, ssh_exec=_fake_ssh_exec)
    assert res.get("ok"), res
    assert res.get("vlans") == ["Sales", "Engineering"], res   # deduped
    assert res.get("source_port") == "", res   # VLAN-only: no port fallback applied
    snap = live_stats("198.51.100.202")
    assert snap.get("vlans") == ["Sales", "Engineering"], snap
    cleanup_live("198.51.100.202")

    # neither port nor vlans given -> old single-port default still applies
    res2 = start_live("198.51.100.203", "admin", "x", analyzer_ip="203.0.113.9",
                      ssh_connect=_fake_ssh_connect, ssh_exec=_fake_ssh_exec)
    assert res2.get("ok") and res2.get("source_port") == DEFAULT_SOURCE_PORT, res2
    assert res2.get("vlans") == [], res2
    cleanup_live("198.51.100.203")
    print("  [ok] start_live: rejects invalid VLAN name, dedupes VLANs, VLAN-only "
          "skips port default, no-port-no-vlan keeps old default")

    # ── Larger live feed buffer + incremental since_seq fetch ───────────────────
    assert LIVE_FEED_MAXLEN >= 2000, "feed window should be well above the old 256 cap"
    st = LiveStats()
    for i in range(LIVE_FEED_MAXLEN + 50):
        st.record(64, {"proto": "TCP", "src": "10.0.0.1", "dst": "10.0.0.2",
                       "sport": 1000, "dport": 80, "raw_hex": "aa"})
    snap_full = st.snapshot()
    assert snap_full["total_packets"] == LIVE_FEED_MAXLEN + 50, "totals count everything"
    assert len(snap_full["recent_packets"]) == LIVE_FEED_MAXLEN, \
        "feed itself is still bounded to LIVE_FEED_MAXLEN"
    last_seq = snap_full["feed_seq"]
    # incremental poll: ask for only what's newer than what we've already seen
    snap_inc = st.snapshot(since_seq=last_seq - 5)
    assert len(snap_inc["recent_packets"]) == 5, snap_inc["recent_packets"]
    assert all(p["seq"] > last_seq - 5 for p in snap_inc["recent_packets"])
    snap_none = st.snapshot(since_seq=last_seq)
    assert snap_inc["total_packets"] == snap_none["total_packets"] == LIVE_FEED_MAXLEN + 50
    assert snap_none["recent_packets"] == [], "nothing newer than the latest seq"
    print(f"  [ok] live feed buffer raised to {LIVE_FEED_MAXLEN} packets; since_seq "
          "returns only new rows without shrinking the counted totals")

    print("-" * 50)
    print("ALL SELF-TESTS PASSED")
    sys.exit(0)
