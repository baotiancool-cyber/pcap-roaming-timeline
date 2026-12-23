# roam_timeline — 802.11 roaming forensics from a capture

Turns a monitor-mode capture into a per-station roaming timeline: which AP the
station was on, when it left, how long the link was actually down, and what
triggered the move (an 802.11v BTM request, an 802.11k radio measurement, or the
client wandering off on its own).

Built for the case where "it roams badly" is the whole bug report and you need
something better to go on than a support ticket.

```
$ python3 roam_timeline.py sample/roam-sample.pcap

STA aa:00:00:00:00:01
  17:20:01.010  assoc-req    02:00:00:00:01:00
  17:20:01.020  assoc        02:00:00:00:01:00  [assoc]
  17:20:01.500  btm-req      02:00:00:00:01:00  [candidates=2]
  17:20:01.512  btm-resp     02:00:00:00:01:00
  17:20:01.560  deauth       02:00:00:00:01:00  [class2-frame-from-nonassoc]
  17:20:01.700  assoc-req    02:00:00:00:02:00
  17:20:01.740  assoc        02:00:00:00:02:00  [reassoc]
  17:20:02.600  rrm-req      02:00:00:00:02:00
  17:20:02.740  rrm-report   02:00:00:00:02:00
  17:20:03.100  disassoc     02:00:00:00:02:00  [sta-left-bss]
  17:20:03.500  assoc-req    02:00:00:00:03:00
  17:20:03.520  assoc        02:00:00:00:03:00  [reassoc]
  17:20:04.500  deauth       02:00:00:00:03:00  [sta-left-bss]
  17:20:04.555  assoc-req    02:00:00:00:01:00
  17:20:04.560  assoc        02:00:00:00:01:00  [reassoc]
  17:20:05.100  assoc-req    02:00:00:00:02:00
  17:20:05.120  assoc-fail   02:00:00:00:02:00  [ap-overload]
  roams:
    02:00:00:00:01:00 → 02:00:00:00:02:00  gap 180.0 ms  trigger=btm  candidates=2
    02:00:00:00:02:00 → 02:00:00:00:03:00  gap 420.0 ms  trigger=11k+disassoc  candidates=None   ← long outage
    02:00:00:00:03:00 → 02:00:00:00:01:00  gap 60.0 ms  trigger=autonomous  candidates=None
```

The `SUMMARY` block at the end gives the numbers you would otherwise compute by
hand: roam count, gap min/median/max, association successes and failures, and
how many BTM requests were sent versus answered.

## Usage

```
python3 roam_timeline.py capture.pcap
python3 roam_timeline.py capture.pcapng --json out.json
python3 roam_timeline.py capture.pcap --sta aa:bb:cc:dd:ee:ff
```

Exit codes: `0` ok, `2` no management frames found (usually not a monitor-mode
capture), `3` the requested station never appears.

## What the trigger field means

| trigger | Meaning |
|---|---|
| `btm` | An 802.11v BTM request preceded the move. Steering actually ran |
| `btm+disassoc` | BTM request sent, then the client disassociated on its own |
| `11k+disassoc` | Radio measurement exchange, no BTM, then the client left |
| `11k` | Measurement exchange, no BTM, no explicit disassoc |
| `disassoc` | The client disassociated itself, no steering involvement |
| `autonomous` | No management support at all — the client just left |

This is the distinction that matters when you are arguing about whose bug it is.
`btm` with a 400 ms gap means steering fired but the client did not move quickly.
`11k+disassoc` means nothing tried to steer it — the client made up its own mind.

## Known limits — read before trusting a result

This is a diagnostic tool, and every number in it has a condition attached. The
honest list:

1. **Protected management frames hide the evidence.** With 802.11w (PMF) enabled,
   unicast deauth, disassoc, and BTM frames are encrypted. A monitor-mode capture
   without the keys will show the frame header and nothing else. **"No BTM seen"
   does not mean "no BTM sent."** This is the single most important caveat here,
   and any analysis that ignores it is guessing.

2. **Missing leave frames give a lower bound, not a measurement.** If a roam
   happens without a captured deauth or disassoc, the gap is reported as `≥N ms`
   and flagged, because the real outage may have started earlier. It is never
   reported as `0 ms` — a zero would be a lie.

3. **Management frames only.** Data frames are skipped, so this says nothing
   about throughput, retransmission, or packet loss. A short roam gap does not
   prove the user experienced a short outage; the association may have succeeded
   while traffic still stalled.

4. **Link types.** Radiotap and raw 802.11 are supported. Prism headers and other
   link types are skipped silently.

5. **MLO is imperfect.** On multi-link devices the per-link MAC and the MLD MAC
   can both appear. A link switch between two links of the *same* AP may be
   reported as a roam between two BSSIDs. Verify against your platform's MLD
   addressing before drawing conclusions from an 802.11be capture.

6. **pcapng limited to IDB / EPB / SPB.** Simple Packet Blocks carry no timestamp,
   so those frames are ordered but not timed.

7. **No compliance judgement.** It reports what happened. It does not decide
   whether that is correct per 802.11, per the Wi-Fi Alliance certification, or
   per any operator requirement. Those are different questions with different
   evidence.

8. **Timestamps are local time** of the machine running the tool.

## Why zero dependencies

`roam_timeline.py` uses only the Python standard library. No scapy, no dpkt, no
pyshark, no tshark.

That is a deliberate delivery decision, not an accident: it runs on the customer's
machine, on their Python, inside their air-gapped lab, without a package index.
A parser that needs `pip install` in a customer environment is a parser that
half the time does not get run at all.

The one place third-party code appears is `tools/make_sample.py`, which fabricates
the test capture and needs scapy. It is a test fixture, not part of the tool.

## Figures

`tools/make_figures.py` renders two figures from a capture — for a report or a
portfolio entry, not part of the tool (it needs matplotlib):

```
figures/roam-timeline.png    association intervals per AP, outage windows,
                             and which mechanism triggered each move
figures/terminal-output.png  the tool's real output, rendered as a terminal
```

The timeline picture is the fastest way to show a client what the tool does.
Two things it makes obvious that a log dump does not: which roam was slow
(420 ms against 60 ms), and whether steering was even involved.

## Tests

```
python3 -m unittest discover -s tests -v
```

21 tests, standard library only. They cover the radiotap header (including
FCS-present flags), IE parsing, truncated elements, association status codes,
deauth reasons, BTM candidate counting, the gap calculation, and the pcap reader
(both valid and malformed input).

The tool was also run against a real public capture (Wireshark's
`wpa-Induction.pcap`, 448 management frames, 6 stations) to confirm it does not
fall over on encrypted data frames and unknown elements. See
`SAMPLE-REAL-CAPTURE.txt`.

## Privacy

Runs entirely locally. Nothing is uploaded anywhere. Captures contain MAC
addresses, SSIDs, and in some cases handshake material — treat them accordingly.

## What this is not

It is not a fix. It narrows a vague roaming complaint to one of: steering never
ran, steering ran and the client ignored it, or the client moved on its own. That
narrowing is what makes a firmware patch possible; the patch is a separate job.
