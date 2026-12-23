#!/usr/bin/env python3
"""
Unit tests for roam_timeline.py — standard library only, no scapy needed.

Run:  python3 -m unittest discover -s tests -v
"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import roam_timeline as rt


def mb(s: str) -> bytes:
    return bytes(int(x, 16) for x in s.split(":"))


def mgmt(subtype: int, a1: str, a2: str, a3: str, body: bytes = b"") -> bytes:
    fc = (0 << 2) | (subtype << 4)
    return (struct.pack("<H", fc) + b"\x00\x00"
            + mb(a1) + mb(a2) + mb(a3) + b"\x00\x00" + body)


def radiotap(present: int = 0, fields: bytes = b"", total_len: int | None = None) -> bytes:
    if total_len is None:
        total_len = 8 if not fields else 8 + max(4, len(fields))
    return b"\x00\x00" + struct.pack("<H", total_len) + struct.pack("<I", present) + fields


def ie(eid: int, body: bytes) -> bytes:
    return bytes([eid, len(body)]) + body


def neighbor_report(bssid: str, channel: int) -> bytes:
    body = mb(bssid) + b"\x00\x00\x00\x00" + b"\x33" + bytes([channel]) + b"\x07"
    assert len(body) == 13
    return ie(52, body)


class TestRadiotap(unittest.TestCase):
    def test_plain_header(self):
        rad = radiotap(0)
        info, frame = rt.parse_radiotap(rad + b"FRAMEDATA")
        self.assertEqual(frame, b"FRAMEDATA")
        self.assertFalse(info.has_fcs)

    def test_fcs_flag(self):
        # radiotap length is the real header length; 9 = 8 + one flags byte
        rad = radiotap(present=0x02, fields=bytes([0x40]), total_len=9)
        info, frame = rt.parse_radiotap(rad + b"FRAMEDATA")
        self.assertTrue(info.has_fcs)
        self.assertEqual(frame, b"FRAMEDATA")

    def test_channel_field(self):
        # present bits 1 (flags u8) and 3 (channel u16+u16), aligned at 2
        rad = radiotap(present=0x0A, fields=bytes([0x00]) + b"\x00"
                       + struct.pack("<HH", 5180, 0x00A0) + b"\x00\x00")
        info, frame = rt.parse_radiotap(rad + b"X")
        self.assertEqual(info.freq_mhz, 5180)

    def test_garbage_returns_empty(self):
        info, frame = rt.parse_radiotap(b"\x01\x02")
        self.assertEqual(frame, b"")


class TestElementParsing(unittest.TestCase):
    def test_ies_and_ssid(self):
        ies = rt.parse_ies(ie(0, b"HomeNet") + ie(3, b"\x06"))
        self.assertEqual(ies[rt.IE_SSID], b"HomeNet")
        self.assertEqual(rt._ssid(ies), "HomeNet")

    def test_truncated_ie_is_ignored(self):
        # claims 20 bytes of body but only 2 supplied
        ies = rt.parse_ies(bytes([0, 20]) + b"ab")
        self.assertEqual(ies, {})

    def test_hidden_ssid(self):
        self.assertEqual(rt._ssid({rt.IE_SSID: b""}), "<hidden>")


class TestMgmtParsing(unittest.TestCase):
    STA = "aa:00:00:00:00:01"
    AP = "02:00:00:00:01:00"

    def test_beacon(self):
        body = struct.pack("<QHH", 0, 100, 0x0411) + ie(0, b"HomeNet")
        f = rt.parse_mgmt(1.0, rt.RadioInfo(), mgmt(8, rt.BCAST, self.AP, self.AP, body))
        self.assertIsNotNone(f)
        self.assertEqual(f.bssid, self.AP)
        self.assertEqual(f.ssid, "HomeNet")
        self.assertIsNone(f.sta)            # beacons are not station-specific

    def test_assoc_resp_status(self):
        body = struct.pack("<HHH", 0x0411, 17, 1)
        f = rt.parse_mgmt(1.0, rt.RadioInfo(),
                          mgmt(1, self.STA, self.AP, self.AP, body))
        self.assertEqual(f.sta, self.STA)
        self.assertEqual(f.bssid, self.AP)
        self.assertEqual(f.status, 17)      # ap-overload

    def test_deauth_reason(self):
        f = rt.parse_mgmt(1.0, rt.RadioInfo(),
                          mgmt(12, self.STA, self.AP, self.AP, struct.pack("<H", 6)))
        self.assertEqual(f.reason, 6)
        self.assertEqual(f.sta, self.STA)

    def test_btm_request_candidate_count(self):
        body = (b"\x0a\x07" + b"\x01" + b"\x03" + b"\x01"
                + neighbor_report("02:00:00:00:02:00", 44)
                + neighbor_report("02:00:00:00:03:00", 149))
        f = rt.parse_mgmt(1.0, rt.RadioInfo(),
                          mgmt(13, self.STA, self.AP, self.AP, body))
        self.assertEqual(f.category, rt.CAT_WNM)
        self.assertEqual(f.action, rt.ACT_BTM_REQUEST)
        self.assertEqual(f.btm_candidate_list, 2)

    def test_action_with_short_body_does_not_crash(self):
        f = rt.parse_mgmt(1.0, rt.RadioInfo(), mgmt(13, self.STA, self.AP, self.AP, b"\x0a"))
        self.assertIsNotNone(f)

    def test_non_mgmt_is_skipped(self):
        data_frame = struct.pack("<H", (2 << 2)) + b"\x00\x00" + mb(self.STA) * 3 + b"\x00\x00"
        self.assertIsNone(rt.parse_mgmt(1.0, rt.RadioInfo(), data_frame))

    def test_short_frame_is_skipped(self):
        self.assertIsNone(rt.parse_mgmt(1.0, rt.RadioInfo(), b"\x80\x00"))


class TestTimeline(unittest.TestCase):
    STA = "aa:00:00:00:00:01"
    AP1 = "02:00:00:00:01:00"
    AP2 = "02:00:00:00:02:00"

    def _f(self, sub, a1, a2, ts, body=b""):
        return rt.parse_mgmt(ts, rt.RadioInfo(), mgmt(sub, a1, a2, a2, body))

    def test_btm_roam_gap(self):
        frames = [
            self._f(1, self.STA, self.AP1, 1.000, struct.pack("<HHH", 0x11, 0, 1)),
            self._f(13, self.STA, self.AP1, 1.500, b"\x0a\x07\x01\x03\x01"
                    + neighbor_report(self.AP2, 44)),
            self._f(12, self.STA, self.AP1, 1.560, struct.pack("<H", 6)),
            self._f(3, self.STA, self.AP2, 1.740, struct.pack("<HHH", 0x11, 0, 1)),
        ]
        tls = rt.build_timelines(frames, 200)
        tl = tls[self.STA]
        self.assertEqual(len(tl.roams), 1)
        r = tl.roams[0]
        self.assertEqual((r.from_ap, r.to_ap), (self.AP1, self.AP2))
        self.assertAlmostEqual(r.gap_ms, 180.0, places=1)
        self.assertEqual(r.trigger, "btm")
        self.assertEqual(r.btm_candidates, 1)

    def test_no_roam_when_same_ap(self):
        frames = [
            self._f(1, self.STA, self.AP1, 1.000, struct.pack("<HHH", 0x11, 0, 1)),
            self._f(1, self.STA, self.AP1, 2.000, struct.pack("<HHH", 0x11, 0, 1)),
        ]
        tl = rt.build_timelines(frames, 200)[self.STA]
        self.assertEqual(tl.roams, [])

    def test_failed_assoc_not_counted_as_arrival(self):
        frames = [
            self._f(1, self.STA, self.AP1, 1.000, struct.pack("<HHH", 0x11, 0, 1)),
            self._f(3, self.STA, self.AP2, 2.000, struct.pack("<HHH", 0x11, 17, 1)),
        ]
        tl = rt.build_timelines(frames, 200)[self.STA]
        self.assertEqual(tl.roams, [])
        self.assertEqual(
            [e.kind for e in tl.events], ["assoc", "assoc-fail"])

    def test_summary_counts(self):
        frames = [
            self._f(1, self.STA, self.AP1, 1.000, struct.pack("<HHH", 0x11, 0, 1)),
            self._f(3, self.STA, self.AP2, 1.200, struct.pack("<HHH", 0x11, 0, 1)),
        ]
        s = rt.summarize(rt.build_timelines(frames, 200))
        self.assertEqual(s["roams"], 1)
        self.assertEqual(s["assoc_success"], 2)
        self.assertEqual(s["assoc_fail"], 0)
        # no deauth captured: the gap must NOT be reported as 0
        self.assertEqual(s["gap_ms_max"], 200.0)
        self.assertEqual(s["gaps_measured"], 1)
        tl = rt.build_timelines(frames, 200)[self.STA]
        self.assertTrue(tl.roams[0].gap_lower_bound)

    def test_no_leave_frame_gives_unknown_gap(self):
        frames = [
            self._f(3, self.STA, self.AP1, 1.000, struct.pack("<HHH", 0x11, 0, 1)),
            self._f(3, self.STA, self.AP2, 2.000, struct.pack("<HHH", 0x11, 0, 1)),
        ]
        tl = rt.build_timelines(frames, 200)[self.STA]
        self.assertEqual(len(tl.roams), 1)
        self.assertIsNotNone(tl.roams[0].gap_ms)
        self.assertTrue(tl.roams[0].gap_lower_bound)


class TestCaptureReader(unittest.TestCase):
    def test_pcap_roundtrip(self):
        import tempfile, os
        path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as fh:
                path = fh.name
            with open(path, "wb") as fh:
                fh.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 127))
                payload = b"PAYLOAD"
                fh.write(struct.pack("<IIII", 100, 500000, len(payload), len(payload)))
                fh.write(payload)
            got = list(rt.iter_capture(path))
            self.assertEqual(len(got), 1)
            ts, lt, data = got[0]
            self.assertAlmostEqual(ts, 100.5)
            self.assertEqual(data, payload)
        finally:
            if path and os.path.exists(path):
                os.unlink(path)

    def test_rejects_non_pcap(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as fh:
            fh.write(b"NOPE" + b"\x00" * 32)
            path = fh.name
        try:
            with self.assertRaises(ValueError):
                list(rt.iter_capture(path))
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
