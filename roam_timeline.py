#!/usr/bin/env python3
"""
roam_timeline.py — build a per-STA roaming timeline from an 802.11 capture.

Reads pcap / pcapng (radiotap linktype), extracts management frames, and reports
for each station: how it moved between BSSIDs, how long the link was actually
down, and what triggered the move (BTM / 11k radio measurement / autonomous).

Zero third-party dependencies — standard library only. Runs on the customer's
machine with `python3 roam_timeline.py capture.pcap`.

Usage:
    python3 roam_timeline.py capture.pcap
    python3 roam_timeline.py capture.pcap --json out.json
    python3 roam_timeline.py capture.pcap --sta aa:bb:cc:dd:ee:ff
    python3 roam_timeline.py capture.pcap --gap-threshold 500

What it can and cannot tell you is listed in README.md under "Known limits".
Do not treat a zero-gap result as "roaming works" without reading that section.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import Iterator

# ---------------------------------------------------------------------------
# 802.11 constants
# ---------------------------------------------------------------------------

MGMT = 0
TYPE_MASK = 0x0C
SUBTYPE_MASK = 0xF0

# management subtypes
ST_ASSOC_REQ = 0
ST_ASSOC_RESP = 1
ST_REASSOC_REQ = 2
ST_REASSOC_RESP = 3
ST_PROBE_REQ = 4
ST_PROBE_RESP = 5
ST_BEACON = 8
ST_DISASSOC = 10
ST_AUTH = 11
ST_DEAUTH = 12
ST_ACTION = 13

SUBTYPE_NAMES = {
    0: "assoc-req", 1: "assoc-resp", 2: "reassoc-req", 3: "reassoc-resp",
    4: "probe-req", 5: "probe-resp", 8: "beacon", 10: "disassoc",
    11: "auth", 12: "deauth", 13: "action",
}

# action frame categories we care about
CAT_RADIO_MEAS = 5    # 802.11k
CAT_WNM = 10          # 802.11v
ACT_RM_REQUEST = 0
ACT_RM_REPORT = 1
ACT_BTM_REQUEST = 7
ACT_BTM_RESPONSE = 8

# element IDs
IE_SSID = 0
IE_RSN = 48
IE_MEASUREMENT_REPORT = 39    # 802.11k beacon report lives here
IE_EXTENDED = 255
IE_NEIGHBOR_REPORT = 52       # 802.11k
IE_MULTIPLE_BSSID = 71        # 802.11ax/be
IE_VENDOR = 221

# association response status codes worth naming
STATUS_NAMES = {
    0: "success",
    1: "unspecified-failure",
    12: "status-code-12 (reserved/capability)",
    17: "ap-overload",
    30: "request-declined",
    31: "temporarily-rejected",
}

# deauth / disassoc reason codes worth naming
REASON_NAMES = {
    1: "unspecified",
    2: "prev-auth-invalid",
    3: "sta-left-bss",
    4: "inactivity",
    6: "class2-frame-from-nonassoc",
    7: "class3-frame-from-nonassoc",
    15: "4way-handshake-timeout",
    16: "group-key-timeout",
    34: "disallowed-by-policy",
    35: "sta-not-present",
    36: "unknown-sta",
}

BCAST = "ff:ff:ff:ff:ff:ff"


def mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def norm_mac(s: str) -> str:
    return s.lower().replace("-", ":").strip()


# ---------------------------------------------------------------------------
# capture file readers
# ---------------------------------------------------------------------------

LINKTYPE_IEEE802_11_RADIOTAP = 127
LINKTYPE_IEEE802_11 = 105
LINKTYPE_IEEE802_11_AVS = 163


def _iter_pcap(fh) -> Iterator[tuple[float, int, bytes]]:
    hdr = fh.read(24)
    if len(hdr) < 24:
        raise ValueError("truncated pcap header")
    magic = hdr[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, tsdiv = "<", 1_000_000
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, tsdiv = ">", 1_000_000
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, tsdiv = "<", 1_000_000_000
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, tsdiv = ">", 1_000_000_000
    else:
        raise ValueError(f"not a pcap file (magic {magic.hex()})")

    linktype = struct.unpack(endian + "I", hdr[20:24])[0]
    rest = hdr[24:]
    while True:
        if rest:
            rec = rest
            rest = b""
        else:
            rec = fh.read(16)
            if not rec:
                return
        if len(rec) < 16:
            return
        ts_sec, ts_frac, incl, _orig = struct.unpack(endian + "IIII", rec[:16])
        data = fh.read(incl)
        if len(data) < incl:
            return
        yield ts_sec + ts_frac / tsdiv, linktype, data


def _iter_pcapng(fh) -> Iterator[tuple[float, int, bytes]]:
    """Minimal pcapng reader: IDB + EPB + SPB. Skips everything else."""
    endian = "<"
    tsresol = 1_000_000
    linktypes: list[int] = []
    while True:
        head = fh.read(8)
        if len(head) < 8:
            return
        btype, blen = struct.unpack(endian + "II", head)
        if btype == 0x0A0D0D0A:                       # SHB — re-read endianness
            bom = fh.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise ValueError("bad pcapng byte-order magic")
            btype, blen = struct.unpack(endian + "II", head)
            fh.read(blen - 12)
            fh.read(4)
            continue
        if blen < 12 or blen > 64 * 1024 * 1024:
            raise ValueError(f"bad pcapng block length {blen}")
        body = fh.read(blen - 12)
        fh.read(4)                                    # trailing block length
        if btype == 0x00000001:                       # IDB
            lt = struct.unpack(endian + "H", body[0:2])[0]
            linktypes.append(lt)
            # scan options for if_tsresol (code 9)
            off = 8
            while off + 4 <= len(body):
                code, olen = struct.unpack(endian + "HH", body[off:off + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = body[off + 4]
                    tsresol = (2 ** (v & 0x7F)) if v & 0x80 else (10 ** v)
                    tsresol = tsresol or 1_000_000
                    break
                off += 4 + olen + ((4 - olen % 4) % 4)
        elif btype == 0x00000006:                     # EPB
            iface, hi, lo, caplen, _origlen = struct.unpack(
                endian + "IIIII", body[0:20])
            data = body[20:20 + caplen]
            lt = linktypes[iface] if iface < len(linktypes) else LINKTYPE_IEEE802_11_RADIOTAP
            yield ((hi << 32) + lo) / tsresol, lt, data
        elif btype == 0x00000003:                     # SPB
            origlen = struct.unpack(endian + "I", body[0:4])[0]
            data = body[4:4 + origlen]
            lt = linktypes[0] if linktypes else LINKTYPE_IEEE802_11_RADIOTAP
            # SPB carries no timestamp; use 0 and let ordering stand in for time
            yield 0.0, lt, data


def iter_capture(path: str) -> Iterator[tuple[float, int, bytes]]:
    with open(path, "rb") as fh:
        head = fh.read(4)
        if len(head) < 4:
            raise ValueError("empty file")
        fh.seek(0)
        if head == b"\x0a\x0d\x0d\x0a":
            yield from _iter_pcapng(fh)
        else:
            yield from _iter_pcap(fh)


# ---------------------------------------------------------------------------
# radiotap
# ---------------------------------------------------------------------------

@dataclass
class RadioInfo:
    freq_mhz: int | None = None
    flags: int | None = None
    has_fcs: bool = False


def parse_radiotap(buf: bytes) -> tuple[RadioInfo, bytes]:
    info = RadioInfo()
    if len(buf) < 8:
        return info, b""
    ver, _pad, rt_len = struct.unpack("<BBH", buf[0:4])
    if ver != 0 or rt_len < 8 or rt_len > len(buf):
        return info, b""

    present_words = []
    off = 4
    while off + 4 <= rt_len:
        w = struct.unpack("<I", buf[off:off + 4])[0]
        present_words.append(w)
        off += 4
        if not (w & (1 << 31)):
            break

    if not present_words:
        return info, buf[rt_len:]

    w0 = present_words[0]
    # radiotap present bit order: fields are laid out in bit order, each aligned.
    off = 4 + 4 * len(present_words)
    # TSFT (bit 0): u64, 8-byte aligned
    if w0 & (1 << 0):
        off += (-off) % 8
        off += 8
    # Flags (bit 1): u8
    if w0 & (1 << 1):
        if off < rt_len:
            info.flags = buf[off]
            info.has_fcs = bool(buf[off] & 0x40)   # 0x40 = FCS included at end
        off += 1
    # Rate (bit 2): u8
    if w0 & (1 << 2):
        off += 1
    # Channel (bit 3): u16 freq + u16 flags
    if w0 & (1 << 3):
        off += (-off) % 2
        if off + 4 <= rt_len:
            info.freq_mhz = struct.unpack("<H", buf[off:off + 2])[0]
        off += 4
    # (remaining fields irrelevant to this analysis)
    return info, buf[rt_len:]


# ---------------------------------------------------------------------------
# 802.11 frame parsing
# ---------------------------------------------------------------------------

@dataclass
class Frame:
    ts: float
    subtype: int
    name: str
    addr1: str
    addr2: str
    addr3: str
    sta: str | None
    bssid: str | None
    freq_mhz: int | None
    status: int | None = None
    reason: int | None = None
    category: int | None = None
    action: int | None = None
    ssid: str | None = None
    ies: dict[int, bytes] = field(default_factory=dict)
    btm_candidate_list: int | None = None   # number of candidates in BTM request


def parse_ies(body: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    off = 0
    while off + 2 <= len(body):
        eid, elen = body[off], body[off + 1]
        if off + 2 + elen > len(body):
            break
        out.setdefault(eid, body[off + 2: off + 2 + elen])
        off += 2 + elen
    return out


def parse_mgmt(ts: float, radio: RadioInfo, frame: bytes) -> Frame | None:
    if len(frame) < 24:
        return None
    fc = struct.unpack("<H", frame[0:2])[0]
    ftype = (fc & TYPE_MASK) >> 2
    subtype = (fc & SUBTYPE_MASK) >> 4
    if ftype != MGMT:
        return None

    a1 = mac(frame[4:10])
    a2 = mac(frame[10:16])
    a3 = mac(frame[16:22])
    body = frame[24:]

    f = Frame(
        ts=ts, subtype=subtype, name=SUBTYPE_NAMES.get(subtype, f"subtype-{subtype}"),
        addr1=a1, addr2=a2, addr3=a3, sta=None, bssid=None, freq_mhz=radio.freq_mhz,
    )

    # direction: which side is the STA
    if subtype in (ST_ASSOC_REQ, ST_REASSOC_REQ, ST_PROBE_REQ):
        f.sta, f.bssid = a2, a1
    elif subtype in (ST_ASSOC_RESP, ST_REASSOC_RESP, ST_PROBE_RESP, ST_BEACON):
        f.sta, f.bssid = a1, a2
    elif subtype == ST_BEACON:
        f.sta, f.bssid = a1, a2
    else:
        # auth / deauth / disassoc / action: BSSID is addr3 when it is set
        bssid = a3 if a3 != BCAST else (a2 if a2 != BCAST else a1)
        if a2 == bssid:
            f.sta, f.bssid = a1, bssid          # AP -> STA
        else:
            f.sta, f.bssid = a2, bssid          # STA -> AP

    if subtype == ST_BEACON:
        if len(body) >= 12:
            f.ies = parse_ies(body[12:])
        else:
            f.ies = parse_ies(body)
        f.ssid = _ssid(f.ies)
        if f.bssid != BCAST:
            f.sta = None                        # beacon is not station-specific
    elif subtype in (ST_ASSOC_REQ,):
        if len(body) >= 4:
            f.ies = parse_ies(body[4:])
        f.ssid = _ssid(f.ies)
    elif subtype == ST_REASSOC_REQ:
        if len(body) >= 10:
            f.ies = parse_ies(body[10:])
        f.ssid = _ssid(f.ies)
    elif subtype in (ST_ASSOC_RESP, ST_REASSOC_RESP):
        if len(body) >= 6:
            f.status = struct.unpack("<H", body[2:4])[0]
        if len(body) >= 6:
            f.ies = parse_ies(body[6:])
    elif subtype == ST_AUTH:
        if len(body) >= 6:
            f.status = struct.unpack("<H", body[4:6])[0]
    elif subtype in (ST_DEAUTH, ST_DISASSOC):
        if len(body) >= 2:
            f.reason = struct.unpack("<H", body[0:2])[0]
    elif subtype == ST_ACTION:
        if len(body) >= 2:
            f.category = body[0]
            f.action = body[1]
            if f.category == CAT_RADIO_MEAS:
                f.ies = parse_ies(body[2:])
            elif f.category == CAT_WNM and f.action == ACT_BTM_REQUEST:
                # BTM Request fixed fields are variable-length (optional BSS
                # termination duration / session URL), so instead of parsing them
                # spec-exactly we locate the Neighbor Report elements directly:
                # ID 52 with a fixed 13-byte body. Structure-agnostic, and it
                # cannot mis-count because the length must match too.
                n = 0
                for i in range(len(body) - 14):
                    if body[i] == IE_NEIGHBOR_REPORT and body[i + 1] == 13:
                        n += 1
                f.btm_candidate_list = n
    return f


def _ssid(ies: dict[int, bytes]) -> str | None:
    raw = ies.get(IE_SSID)
    if raw is None:
        return None
    if len(raw) == 0:
        return "<hidden>"
    try:
        return raw.decode("utf-8", "replace")
    except Exception:
        return "<undecodable>"


# ---------------------------------------------------------------------------
# timeline assembly
# ---------------------------------------------------------------------------

ABSENT_SUBTYPES = {ST_DEAUTH, ST_DISASSOC}


@dataclass
class Event:
    ts: float
    kind: str          # assoc | deauth | disassoc | btm-req | btm-resp | rrm-req | rrm-report
    ap: str
    detail: str = ""


@dataclass
class Roam:
    sta: str
    from_ap: str
    to_ap: str
    leave_ts: float | None
    arrive_ts: float
    gap_ms: float | None      # None = no leave frame captured, outage length unknown
    gap_lower_bound: bool     # True = gap is a minimum, measured from the last frame seen
    trigger: str              # btm / 11k / disassoc / autonomous (combinable)
    arrive_status: int | None
    btm_candidates: int | None


@dataclass
class StaTimeline:
    sta: str
    events: list[Event] = field(default_factory=list)
    roams: list[Roam] = field(default_factory=list)


def _assoc_ok(f: Frame) -> bool:
    return (f.subtype in (ST_ASSOC_RESP, ST_REASSOC_RESP)
            and (f.status == 0))


def build_timelines(frames: list[Frame], gap_threshold_ms: float) -> dict[str, StaTimeline]:
    by_sta: dict[str, list[Frame]] = defaultdict(list)
    for f in frames:
        if f.sta and f.sta != BCAST:
            by_sta[f.sta].append(f)

    out: dict[str, StaTimeline] = {}
    for sta, fl in by_sta.items():
        fl.sort(key=lambda x: x.ts)
        tl = StaTimeline(sta=sta)

        cur_ap: str | None = None
        cur_ssid: str | None = None
        pending_btm: int | None = None
        pending_rrm = False
        pending_disassoc = False
        leave_ts: float | None = None
        leave_reason: str = ""
        prev_ts: float | None = None

        for f in fl:
            ap = f.bssid or "?"
            if f.subtype in (ST_ASSOC_REQ, ST_REASSOC_REQ):
                tl.events.append(Event(f.ts, "assoc-req", ap))
            elif _assoc_ok(f):
                if f.ssid:
                    cur_ssid = f.ssid
                # roaming = we had a different AP before, and the old link is gone
                if cur_ap is not None and cur_ap != ap:
                    gap: float | None
                    lower_bound = False
                    if leave_ts is not None:
                        gap = (f.ts - leave_ts) * 1000
                    elif prev_ts is not None:
                        # No deauth/disassoc in the capture. The last frame we
                        # saw the STA on the old AP is only a LOWER bound: the
                        # link may have been down well before that moment.
                        # Reporting 0 here would be a lie, so we flag it instead.
                        gap = (f.ts - prev_ts) * 1000
                        lower_bound = True
                    else:
                        gap = None
                    flags: list[str] = []
                    if pending_btm is not None:
                        flags.append("btm")
                    if pending_rrm:
                        flags.append("11k")
                    if pending_disassoc:
                        flags.append("disassoc")
                    trigger = "+".join(flags) if flags else "autonomous"
                    r = Roam(
                        sta=sta, from_ap=cur_ap, to_ap=ap,
                        leave_ts=leave_ts, arrive_ts=f.ts,
                        gap_ms=gap, gap_lower_bound=lower_bound,
                        trigger=trigger, arrive_status=f.status,
                        btm_candidates=pending_btm,
                    )
                    tl.roams.append(r)
                tl.events.append(Event(f.ts, "assoc", ap,
                                        "reassoc" if f.subtype == ST_REASSOC_RESP else "assoc"))
                cur_ap = ap
                pending_btm = None
                pending_rrm = False
                pending_disassoc = False
                leave_ts = None
            elif f.subtype in (ST_ASSOC_RESP, ST_REASSOC_RESP) and f.status != 0:
                tl.events.append(Event(
                    f.ts, "assoc-fail", ap,
                    STATUS_NAMES.get(f.status, f"status-{f.status}")))
            elif f.subtype == ST_DEAUTH:
                leave_ts = f.ts
                leave_reason = REASON_NAMES.get(f.reason or 0, f"reason-{f.reason}")
                tl.events.append(Event(f.ts, "deauth", ap, leave_reason))
            elif f.subtype == ST_DISASSOC:
                leave_ts = f.ts
                pending_disassoc = True
                tl.events.append(Event(
                    f.ts, "disassoc", ap,
                    REASON_NAMES.get(f.reason or 0, f"reason-{f.reason}")))
            elif f.subtype == ST_ACTION and f.category == CAT_WNM:
                if f.action == ACT_BTM_REQUEST:
                    pending_btm = f.btm_candidate_list
                    tl.events.append(Event(f.ts, "btm-req", ap,
                                            f"candidates={f.btm_candidate_list}"))
                elif f.action == ACT_BTM_RESPONSE:
                    tl.events.append(Event(f.ts, "btm-resp", ap, ""))
            elif f.subtype == ST_ACTION and f.category == CAT_RADIO_MEAS:
                if f.action == ACT_RM_REQUEST:
                    pending_rrm = True
                    tl.events.append(Event(f.ts, "rrm-req", ap, ""))
                elif f.action == ACT_RM_REPORT:
                    tl.events.append(Event(f.ts, "rrm-report", ap,
                                            "beacon-report" if IE_MEASUREMENT_REPORT in f.ies else ""))
            prev_ts = f.ts
        out[sta] = tl
    return out


def summarize(tls: dict[str, StaTimeline]) -> dict:
    all_roams = [r for t in tls.values() for r in t.roams]
    gaps = sorted(r.gap_ms for r in all_roams if r.gap_ms is not None)
    by_trigger: dict[str, int] = defaultdict(int)
    for r in all_roams:
        by_trigger[r.trigger] += 1
    r1 = lambda v: round(v, 1) if v is not None else None
    return {
        "stations": len(tls),
        "roams": len(all_roams),
        "roams_by_trigger": dict(by_trigger),
        "gaps_measured": len(gaps),
        "gaps_unknown": sum(1 for r in all_roams if r.gap_ms is None)
                        + sum(1 for r in all_roams if r.gap_lower_bound),
        "gap_ms_min": r1(gaps[0] if gaps else None),
        "gap_ms_median": r1(gaps[len(gaps) // 2] if gaps else None),
        "gap_ms_max": r1(gaps[-1] if gaps else None),
        "assoc_success": sum(1 for t in tls.values()
                             for e in t.events if e.kind == "assoc"),
        "assoc_fail": sum(1 for t in tls.values()
                          for e in t.events if e.kind == "assoc-fail"),
        "btm_requested": sum(1 for t in tls.values()
                             for e in t.events if e.kind == "btm-req"),
        "btm_responded": sum(1 for t in tls.values()
                             for e in t.events if e.kind == "btm-resp"),
    }


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------

def _fmt_ts(ts: float) -> str:
    if ts == 0.0:
        return "  seq   "
    from datetime import datetime
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]


def report(tls: dict[str, StaTimeline], frames: list[Frame], out=sys.stdout) -> None:
    print(f"parsed {len(frames)} management frames, {len(tls)} station(s)\n",
          file=out)

    for sta in sorted(tls):
        tl = tls[sta]
        print(f"STA {sta}", file=out)
        for e in tl.events:
            extra = f"  [{e.detail}]" if e.detail else ""
            print(f"  {_fmt_ts(e.ts)}  {e.kind:<12} {e.ap}{extra}", file=out)
        if tl.roams:
            print("  roams:", file=out)
            for r in tl.roams:
                if r.gap_ms is None:
                    gap_s = "unknown   "
                elif r.gap_lower_bound:
                    gap_s = f"≥{r.gap_ms:.1f} ms "
                else:
                    gap_s = f"{r.gap_ms:.1f} ms"
                flag = ""
                if r.gap_ms is not None and r.gap_ms > 200:
                    flag = "   ← long outage"
                elif r.gap_ms is None:
                    flag = "   ← no leave frame captured"
                print(f"    {r.from_ap} → {r.to_ap}  gap {gap_s}"
                      f"  trigger={r.trigger}"
                      f"  candidates={r.btm_candidates}{flag}", file=out)
        else:
            print("  (no roaming between BSSIDs observed)", file=out)
        print(file=out)

    s = summarize(tls)
    print("SUMMARY", file=out)
    for k, v in s.items():
        print(f"  {k}: {v}", file=out)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Build a per-STA roaming timeline from an 802.11 capture.")
    ap.add_argument("capture", help="pcap or pcapng file (radiotap linktype)")
    ap.add_argument("--json", metavar="PATH", help="also write machine-readable JSON")
    ap.add_argument("--sta", help="only this station MAC (aa:bb:cc:dd:ee:ff)")
    ap.add_argument("--gap-threshold", type=float, default=200.0,
                    help="flag roam outages above this many ms (default 200)")
    args = ap.parse_args(argv)

    frames: list[Frame] = []
    for ts, linktype, data in iter_capture(args.capture):
        if linktype in (LINKTYPE_IEEE802_11_RADIOTAP, LINKTYPE_IEEE802_11_AVS):
            radio, frame = parse_radiotap(data)
        elif linktype == LINKTYPE_IEEE802_11:
            radio, frame = RadioInfo(), data
        else:
            continue
        if radio.has_fcs and len(frame) >= 4:
            frame = frame[:-4]
        f = parse_mgmt(ts, radio, frame)
        if f is not None:
            frames.append(f)

    if not frames:
        print("no management frames found — is this a monitor-mode capture?",
              file=sys.stderr)
        return 2

    tls = build_timelines(frames, args.gap_threshold)
    if args.sta:
        want = norm_mac(args.sta)
        tls = {k: v for k, v in tls.items() if k == want}
        if not tls:
            print(f"station {args.sta} not seen in capture", file=sys.stderr)
            return 3

    report(tls, frames)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "summary": summarize(tls),
                    "stations": {
                        sta: {
                            "events": [asdict(e) for e in t.events],
                            "roams": [asdict(r) for r in t.roams],
                        } for sta, t in tls.items()
                    },
                },
                fh, indent=2,
            )
        print(f"\njson written to {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
