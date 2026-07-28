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
#  Paste into live_erspan.py before _TcpdumpSniffer; add _DumpcapSniffer to the
#  front of the _select_sniffer tuple. Requires `import struct` at module top
#  (subprocess / shutil / threading are already imported). When pasted in, the
#  real _BaseSniffer / decap_erspan / interface_for_ip are used; the small
#  standalone shim below only activates when this file is run on its own.
# ─────────────────────────────────────────────────────────────────────────────
import shutil
import struct
import subprocess
import threading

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
            while etype in (0x8100, 0x88A8):                            # 802.1Q / QinQ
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
            if pkt[:4] in (b"\x02\x00\x00\x00", b"\x00\x00\x00\x02"):    # AF_INET, either endian
                ip = pkt[4:]
            else:                                                       # some utun emit bare IP
                return pkt if _looks_like_ipv4(pkt) else None

        elif linktype in (LINKTYPE_RAW, 12, 14):
            ip = pkt

        elif linktype == LINKTYPE_LINUX_SLL:                            # Linux `-i any`
            if len(pkt) < 16 or int.from_bytes(pkt[14:16], "big") != 0x0800:
                return None
            ip = pkt[16:]

        elif linktype == LINKTYPE_LINUX_SLL2:                           # Linux `-i any` (newer)
            if len(pkt) < 20 or int.from_bytes(pkt[0:2], "big") != 0x0800:
                return None
            ip = pkt[20:]

        elif linktype in (LINKTYPE_PKTAP, 149):                         # macOS `-i any`
            # pktap: pth_length (LE u32) @0, pth_dlt (LE u32) @8, then inner frame.
            if _depth or len(pkt) < 12:
                return pkt if _looks_like_ipv4(pkt) else None
            pth_len = int.from_bytes(pkt[0:4], "little")
            pth_dlt = int.from_bytes(pkt[8:12], "little")
            if 12 <= pth_len <= len(pkt):
                return strip_link_to_ipv4(pth_dlt, pkt[pth_len:], _depth + 1)
            return pkt if _looks_like_ipv4(pkt) else None

        else:                                                           # unknown → sniff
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


# ── Standalone shim: only used when this file is run on its own (self-test). ──
#    Inside live_erspan.py these names already exist and the shim is skipped.
try:
    _BaseSniffer  # type: ignore  # noqa: B018
except NameError:
    class _BaseSniffer:                        # minimal stand-in for self-test only
        name = "base"

        def __init__(self, switch_ip="", on_packet=None, analyzer_ip="",
                     iface="", on_event=None):
            self.switch_ip = switch_ip
            self.analyzer_ip = analyzer_ip
            self.iface = iface
            self.on_packet = on_packet or (lambda *a, **k: None)
            self._event = on_event or (lambda *a, **k: None)
            self._stop = threading.Event()
            self.note = ""
            self.learned_src = ""

        def _note_first(self, src):
            if src and not self.learned_src:
                self.learned_src = src

    def interface_for_ip(_ip):                 # noqa: E306
        return ""

    def decap_erspan(*_a, **_k):               # noqa: E306
        return None


class _DumpcapSniffer(_BaseSniffer):
    """Capture ERSPAN GRE with dumpcap (no root) and decode inner frames fully."""
    name = "dumpcap"

    def available(self) -> bool:
        return shutil.which("dumpcap") is not None

    def _iface(self) -> str:
        iface = self.iface
        if not iface and self.analyzer_ip:
            try:
                iface = interface_for_ip(self.analyzer_ip) or ""
            except Exception:
                iface = ""
        return iface or "any"          # `any` is now safe: SLL / SLL2 / PKTAP handled

    def _build_cmd(self) -> list:
        bpf = "ip proto 47"
        if self.analyzer_ip:
            bpf += f" and dst host {self.analyzer_ip}"      # Bug 1: outer DEST
        return ["dumpcap", "-i", self._iface(),
                "-f", bpf, "-P", "-w", "-", "-s", "0", "-q"]

    def _drain_stderr(self, proc) -> None:
        try:
            for raw in iter(proc.stderr.readline, b""):
                line = raw.decode("utf-8", "replace").strip()
                low = line.lower()
                if line and not self.learned_src and (
                    "permission" in low or "you don't have" in low
                    or "no such" in low or "failed" in low
                ):
                    self.note = f"dumpcap: {line}"
        except Exception:
            pass

    def _run(self) -> None:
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
        threading.Thread(target=self._drain_stderr, args=(proc,), daemon=True).start()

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
                self._note_first(d.get("outer_src"))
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
        self._stop.set()
        p = getattr(self, "_proc", None)
        if p is not None:
            try:
                p.terminate()
            except Exception:
                pass


# ── _select_sniffer: try dumpcap first (no root, full decode, macOS + Linux) ──
#   for cls in (_DumpcapSniffer, _ScapySniffer, _AfPacketSniffer, _TcpdumpSniffer):


# ═════════════════════════════════════════════════════════════════════════════
#  Self-test — synthetic fixtures for every linktype dumpcap can hand us on
#  macOS and Linux. No hardware, no root.  Run: python3 dumpcap_sniffer.py
# ═════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    import io

    IP = bytes([0x45, 0x00, 0x00, 0x28]) + bytes(16) + b"GREPAYLOAD..."   # fake outer IPv4
    assert _looks_like_ipv4(IP)

    def eth(payload, vlan=0):
        hdr = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66"
        if vlan:
            hdr += b"\x81\x00" + vlan.to_bytes(2, "big")
        return hdr + b"\x08\x00" + payload

    ETH    = eth(IP)
    ETHV   = eth(IP, vlan=0x000A)
    NULLLE = b"\x02\x00\x00\x00" + IP
    NULLBE = b"\x00\x00\x00\x02" + IP
    SLL    = (b"\x00\x00\x00\x01\x00\x06\xaa\xbb\xcc\xdd\xee\xff\x00\x00\x08\x00") + IP
    SLL2   = (b"\x08\x00\x00\x00\x00\x00\x00\x02\x00\x01\x00\x06"
              b"\xaa\xbb\xcc\xdd\xee\xff\x00\x00") + IP
    PKTAP  = (b"\x20\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00" + bytes(20)) + ETH

    cases = [
        ("Ethernet",         LINKTYPE_ETHERNET,   ETH),
        ("Ethernet+VLAN",    LINKTYPE_ETHERNET,   ETHV),
        ("DLT_NULL (LE)",    LINKTYPE_NULL,       NULLLE),
        ("DLT_NULL (BE)",    LINKTYPE_NULL,       NULLBE),
        ("DLT_RAW",          LINKTYPE_RAW,        IP),
        ("Linux SLL  (any)", LINKTYPE_LINUX_SLL,  SLL),
        ("Linux SLL2 (any)", LINKTYPE_LINUX_SLL2, SLL2),
        ("macOS PKTAP(any)", LINKTYPE_PKTAP,      PKTAP),
    ]
    for label, lt, framed in cases:
        got = strip_link_to_ipv4(lt, framed)
        assert got == IP, f"{label}: strip mismatch -> {got!r}"
        print(f"  [ok] {label:<18} linktype {lt:<4} -> outer IPv4 located")

    def make_pcap_stream(linktype, packets, endian="<"):
        gh = struct.pack(endian + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 0x40000, linktype)
        body = b"".join(struct.pack(endian + "IIII", 0, 0, len(p), len(p)) + p
                        for p in packets)
        return gh + body

    for endian in ("<", ">"):
        stream = io.BytesIO(make_pcap_stream(LINKTYPE_LINUX_SLL2, [SLL2, SLL2], endian))
        parsed = _parse_pcap_global_header(stream)
        assert parsed is not None, f"global header parse failed ({endian})"
        rec_hdr, lt = parsed
        assert lt == LINKTYPE_LINUX_SLL2
        n = 0
        while True:
            hdr = _read_exact(stream, rec_hdr.size)
            if len(hdr) < rec_hdr.size:
                break
            _s, _u, incl, orig = rec_hdr.unpack(hdr)
            assert strip_link_to_ipv4(lt, _read_exact(stream, incl)) == IP
            n += 1
        assert n == 2, f"expected 2 records, parsed {n} ({endian})"
        print(f"  [ok] pcap stream parse ({'little' if endian=='<' else 'big'}-endian): "
              f"{n} records, IPv4 located in each")

    assert strip_link_to_ipv4(LINKTYPE_ETHERNET, eth(IP)[:12] + b"\x86\xdd" + IP) is None
    print("  [ok] non-IPv4 ethertype rejected")
    print("\nAll dumpcap cross-platform framing self-tests passed.")
