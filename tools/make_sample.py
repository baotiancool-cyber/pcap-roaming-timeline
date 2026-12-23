#!/usr/bin/env python3
"""
make_sample.py — build a synthetic monitor-mode capture for testing roam_timeline.py.

This is a TEST TOOL. It needs scapy. The deliverable (roam_timeline.py) does not.

The capture it produces is a deliberate story, three roaming scenarios in ~6 seconds:

  1. BTM-driven roam, 180 ms outage  — AP receives a BTM request, STA accepts,
     deauths, reassociates to the second AP. This is the "worked correctly" case.
  2. 802.11k + autonomous roam, 420 ms outage — radio measurement exchange, then
     a disassoc from the STA itself, then reassociation to a third AP. This is the
     "steering never fired, client wandered on its own" case.
  3. Roam with no management support at all — deauth, then reassoc 60 ms later.
     This is the "client decided by itself in a hurry" case.

Every frame here is fabricated. It exists to exercise the parser, not to represent
any real device or any real driver behaviour.

Usage:
    python3 tools/make_sample.py sample/roam-sample.pcap
"""

import os
import sys

from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11AssoReq,
                       Dot11AssoResp, Dot11ReassoReq, Dot11ReassoResp,
                       Dot11Deauth, Dot11Disas, Raw, wrpcap)

BCAST = "ff:ff:ff:ff:ff:ff"
STA = "aa:00:00:00:00:01"

AP1 = "02:00:00:00:01:00"
AP2 = "02:00:00:00:02:00"
AP3 = "02:00:00:00:03:00"

APS = {AP1: ("HomeNet", 6), AP2: ("HomeNet", 44), AP3: ("HomeNet", 149)}


def beacon(ap: str, ts: float):
    ssid, chan = APS[ap]
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1=BCAST, addr2=ap, addr3=ap)
        / Dot11Beacon(cap=0x0411)
        / Dot11Elt(ID="SSID", info=ssid.encode())
        / Dot11Elt(ID="DSset", info=b"\x06")
    )
    pkt.time = ts
    return pkt


def neighbor_report_ie(bssid: str, channel: int) -> bytes:
    """802.11k Neighbor Report element (ID 52), 13-byte body."""
    body = (
        bytes.fromhex(bssid.replace(":", ""))
        + b"\x00\x00\x00\x00"        # BSSID info (4 bytes)
        + b"\x33"                    # operating class (placeholder)
        + bytes([channel])           # channel number
        + b"\x07"                    # PHY type
    )
    return bytes([52, len(body)]) + body


def btm_request(sta: str, ap: str, targets: list[tuple[str, int]], ts: float):
    """802.11v BSS Transition Management Request (category 10, action 7)."""
    body = (
        b"\x0a\x07"          # category=WNM, action=BTM-request
        b"\x01"              # dialog token
        b"\x03"              # request mode: candidate list included + prefer list
        b"\x01"              # disassoc imminent + timer
        + b"".join(neighbor_report_ie(b, c) for b, c in targets)
    )
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=13, addr1=sta, addr2=ap, addr3=ap)
        / Raw(body)
    )
    pkt.time = ts
    return pkt


def btm_response(sta: str, ap: str, ts: float):
    body = b"\x0a\x08\x01\x00"      # category=WNM, action=BTM-response, token, status 0
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=13, addr1=ap, addr2=sta, addr3=ap)
        / Raw(body)
    )
    pkt.time = ts
    return pkt


def rm_request(ap: str, sta: str, ts: float):
    """802.11k Radio Measurement Request (category 5, action 0) with a beacon request IE."""
    body = (
        b"\x05\x00\x01"      # category=RM, action=request, dialog token
        + bytes([38, 3]) + b"\x00\x00\x00"   # Measurement Request element (beacon)
    )
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=13, addr1=sta, addr2=ap, addr3=ap)
        / Raw(body)
    )
    pkt.time = ts
    return pkt


def rm_report(sta: str, ap: str, ts: float):
    body = (
        b"\x05\x01\x01"      # category=RM, action=report, token
        + bytes([39, 4]) + b"\x00\x00\x00\x00"   # Measurement Report element
    )
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=13, addr1=ap, addr2=sta, addr3=ap)
        / Raw(body)
    )
    pkt.time = ts
    return pkt


def assoc_req(sta: str, ap: str, ts: float, reassoc: bool = False, prev_ap: str | None = None):
    ssid = APS[ap][0].encode()
    if reassoc:
        sub = (Dot11(type=0, subtype=2, addr1=ap, addr2=sta, addr3=ap)
               / Dot11ReassoReq(current_AP=prev_ap or ap, cap=0x0411)
               / Dot11Elt(ID="SSID", info=ssid))
    else:
        sub = (Dot11(type=0, subtype=0, addr1=ap, addr2=sta, addr3=ap)
               / Dot11AssoReq(cap=0x0411))
    pkt = RadioTap() / sub
    pkt.time = ts
    return pkt


def assoc_resp(ap: str, sta: str, ts: float, status: int = 0, reassoc: bool = False):
    st = 3 if reassoc else 1
    cls = Dot11ReassoResp if reassoc else Dot11AssoResp
    pkt = (RadioTap()
           / Dot11(type=0, subtype=st, addr1=sta, addr2=ap, addr3=ap)
           / cls(status=status))
    pkt.time = ts
    return pkt


def deauth(ap: str, sta: str, ts: float, reason: int = 6):
    pkt = (RadioTap()
           / Dot11(type=0, subtype=12, addr1=sta, addr2=ap, addr3=ap)
           / Dot11Deauth(reason=reason))
    pkt.time = ts
    return pkt


def disassoc(sta: str, ap: str, ts: float, reason: int = 3):
    """STA-initiated disassociation (labeled subtype-10 with reason 3: STA left BSS)."""
    pkt = (RadioTap()
           / Dot11(type=0, subtype=10, addr1=ap, addr2=sta, addr3=ap)
           / Dot11Disas(reason=reason))
    pkt.time = ts
    return pkt


def build() -> list:
    t0 = 1_767_000_000.0     # fixed base time so output is reproducible
    pkts = []

    # --- background beacons so the capture looks like a real monitor dump ---
    for t in (0.0, 0.5, 1.0):
        for ap in (AP1, AP2, AP3):
            pkts.append(beacon(ap, t0 + t + 0.0003 * list(APS).index(ap)))

    # --- scenario 1: BTM-driven roam, target ~180 ms outage ---
    base = t0 + 1.0
    pkts += [
        assoc_req(STA, AP1, base + 0.010),
        assoc_resp(AP1, STA, base + 0.020),
        btm_request(STA, AP1, [(AP2, APS[AP2][1]), (AP3, APS[AP3][1])], base + 0.500),
        btm_response(STA, AP1, base + 0.512),
        deauth(AP1, STA, base + 0.560, reason=6),
        assoc_req(STA, AP2, base + 0.700, reassoc=True, prev_ap=AP1),
        assoc_resp(AP2, STA, base + 0.740, reassoc=True),
    ]

    # --- scenario 2: 11k measurement, then the STA wanders off by itself ---
    base = t0 + 2.5
    pkts += [
        rm_request(AP2, STA, base + 0.100),
        rm_report(STA, AP2, base + 0.240),
        disassoc(STA, AP2, base + 0.600, reason=3),
        assoc_req(STA, AP3, base + 1.000, reassoc=True, prev_ap=AP2),
        assoc_resp(AP3, STA, base + 1.020, reassoc=True),
    ]

    # --- scenario 3: no management support, fast autonomous return to AP1 ---
    base = t0 + 4.2
    pkts += [
        deauth(AP3, STA, base + 0.300, reason=3),
        assoc_req(STA, AP1, base + 0.355, reassoc=True, prev_ap=AP3),
        assoc_resp(AP1, STA, base + 0.360, reassoc=True),
    ]

    # --- one failed association, so the summary has a non-zero fail count ---
    base = t0 + 5.0
    pkts += [
        assoc_req(STA, AP2, base + 0.100, reassoc=True, prev_ap=AP1),
        assoc_resp(AP2, STA, base + 0.120, status=17, reassoc=True),   # AP overload
    ]

    pkts.sort(key=lambda p: p.time)
    return pkts


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: make_sample.py <output.pcap>", file=sys.stderr)
        return 2
    out = argv[0]
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    pkts = build()
    wrpcap(out, pkts)
    print(f"wrote {len(pkts)} packets to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
