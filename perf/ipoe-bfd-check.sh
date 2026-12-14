#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0
#
# Runs INSIDE the builder container: the behaviour of bng_ipoe's BFD
# (osvbng ADR 0109), case by case, on VPP's packet generator. The
# plugins have no unit harness, so this is where the state machine, the
# discards, the timers and the gate are exercised without a lab: a
# hand-built BFD Control packet goes into pg0 as the subscriber's, and
# what the plugin does is read from its show commands, its node
# counters and a capture of what leaves pg0. Unlike the baselines
# beside it this script judges: each case prints ok or FAIL and the
# last line counts them. The osvbng lab's Robot suite proves the same
# against a real BFD speaker.
#
#   PERF_SCENARIO=ipoe-bfd-check.sh make vpp-perf
#   WORKERS=2 PERF_SCENARIO=ipoe-bfd-check.sh make vpp-perf
#
# Sessions, all on pg0 with the local MAC 02:00:5e:00:01:01 (a group's
# virtual MAC, not the port's):
#   10.1.1.10  BFD, discriminator 1001, group g1
#   10.1.1.11  no BFD
#   10.1.1.12  BFD, discriminator 1003, group g2
# Each case names the ledger rows of osvbng
# research/ipoe-subscriber-bfd.md it covers.

set -uo pipefail

B=/work/vpp/build-root/build-vpp-native/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

# With WORKERS=N the packet generator's streams run on a worker, so the
# receiving nodes are on one thread and the state machine on another:
# the same cases through the frame queue and the shared lines for real.
CPU="cpu { main-core 0 }"
[ "${WORKERS:-0}" -gt 0 ] && CPU="cpu { main-core 0 workers $WORKERS }"

cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
$CPU
memory { main-heap-size 512M }
buffers { buffers-per-numa 16384 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin dpdk_plugin.so { disable }
  plugin bng_ipoe_plugin.so { enable }
}
bng_ipoe { bfd-max-stints 2 }
CONF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

# One Ethernet frame holding a BFD Control packet, as hex, every field
# settable: the cases below break one at a time.
cat > /tmp/bfdframe.py <<'EOF'
import sys
f = dict(dmac="", smac="02:00:00:00:00:02", sip="10.1.1.10", dip="10.1.1.1",
         ttl=255, sport=49200, dport=3784, vers=1, diag=0, sta=3, flags=0,
         mult=3, len=24, my=777, your=0, tx=1000000, rx=1000000, echo=0,
         udplen=-1, csum="ok", payload=24)
for a in sys.argv[1:]:
    k, v = a.split("=", 1)
    f[k] = v if isinstance(f[k], str) else int(v, 0)
mac = lambda m: bytes.fromhex(m.replace(":", ""))
ip = lambda a: bytes(int(x) for x in a.split("."))
def csum(data):
    if len(data) % 2: data += b"\0"
    s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
bfd = (bytes([(f["vers"] << 5) | f["diag"], (f["sta"] << 6) | f["flags"],
              f["mult"], f["len"]])
       + f["my"].to_bytes(4, "big") + f["your"].to_bytes(4, "big")
       + f["tx"].to_bytes(4, "big") + f["rx"].to_bytes(4, "big")
       + f["echo"].to_bytes(4, "big"))
bfd = (bfd + bytes(64))[:f["payload"]]
ulen = 8 + len(bfd) if f["udplen"] < 0 else f["udplen"]
udp = bytearray(f["sport"].to_bytes(2, "big") + f["dport"].to_bytes(2, "big")
                + ulen.to_bytes(2, "big") + b"\0\0" + bfd)
if f["csum"] != "zero":
    pseudo = ip(f["sip"]) + ip(f["dip"]) + bytes([0, 17]) + ulen.to_bytes(2, "big")
    c = csum(pseudo + bytes(udp)) or 0xffff
    if f["csum"] == "bad": c ^= 0x5555
    udp[6:8] = c.to_bytes(2, "big")
iph = bytearray(bytes([0x45, 0]) + (20 + len(udp)).to_bytes(2, "big")
                + bytes([0, 0, 0x40, 0, f["ttl"], 17, 0, 0]) + ip(f["sip"]) + ip(f["dip"]))
iph[10:12] = csum(bytes(iph)).to_bytes(2, "big")
print((mac(f["dmac"]) + mac(f["smac"]) + b"\x08\x00" + bytes(iph) + bytes(udp)).hex())
EOF

# What left pg0, one line a UDP frame, BFD decoded.
cat > /tmp/bfdpcap.py <<'EOF'
import sys, struct
d = open(sys.argv[1], "rb").read()
o, t0 = 24, None
while o + 16 <= len(d):
    s, us, n, _ = struct.unpack("<IIII", d[o:o+16])
    p, o = d[o+16:o+16+n], o + 16 + n
    if p[12:14] != b"\x08\x00" or p[23] != 17: continue
    t = s + us / 1e6
    t0 = t if t0 is None else t0
    u = p[34:]
    sport, dport = struct.unpack(">HH", u[:4])
    line = "t=%.2f smac=%s sip=%s dip=%s ttl=%d sport=%d dport=%d" % (
        t - t0, p[6:12].hex(":"), ".".join(map(str, p[26:30])),
        ".".join(map(str, p[30:34])), p[22], sport, dport)
    if dport == 3784:
        b = u[8:]
        my, your, tx, rx, echo = struct.unpack(">IIIII", b[4:24])
        line += " vers=%d diag=%d sta=%d flags=0x%02x mult=%d len=%d my=%d your=%d tx=%d rx=%d echo=%d" % (
            b[0] >> 5, b[0] & 31, b[1] >> 6, b[1] & 63, b[2], b[3], my, your, tx, rx, echo)
    print(line)
EOF

cli create packet-generator interface pg0
cli create packet-generator interface pg1
cli set interface state pg0 up
cli set interface state pg1 up
cli set interface ip address pg0 10.1.1.1/24
cli set interface ip address pg1 10.0.0.1/24
cli set ip neighbor pg1 10.0.0.2 02:00:00:00:00:03 static
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
VMAC=02:00:5e:00:01:01
cli bng_ipoe interface pg0 enable

S1="interface pg0 client-ip 10.1.1.10 client-mac 02:00:00:00:00:02 local-mac $VMAC group g1"
S2="interface pg0 client-ip 10.1.1.11 client-mac 02:00:00:00:00:0b local-mac $VMAC"
S3="interface pg0 client-ip 10.1.1.12 client-mac 02:00:00:00:00:0c local-mac $VMAC group g2"
G3="smac=02:00:00:00:00:0c sip=10.1.1.12"
cli bng_ipoe session $S1 bfd 1001 10.1.1.1
cli bng_ipoe session $S2
cli bng_ipoe session $S3 bfd 1003 10.1.1.1

PASS=0
FAIL=0
check() { # label pattern text
  if grep -qE -- "$2" <<<"$3"; then
    PASS=$((PASS + 1)); echo "ok    $1"
  else
    FAIL=$((FAIL + 1)); echo "FAIL  $1"; echo "      wanted: $2"
    sed 's/^/      | /' <<<"$3" | head -24
  fi
}
check_not() { # label pattern text
  if grep -qE -- "$2" <<<"$3"; then
    FAIL=$((FAIL + 1)); echo "FAIL  $1"; echo "      not wanted: $2"
    sed 's/^/      | /' <<<"$3" | head -24
  else
    PASS=$((PASS + 1)); echo "ok    $1"
  fi
}
check_n() { # label want got
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1)); echo "ok    $1"
  else
    FAIL=$((FAIL + 1)); echo "FAIL  $1: wanted $2, got $3"
  fi
}

N=0
stream() { # name pg-options key=value...
  local name=$1 opts=$2 hex; shift 2
  hex=$(python3 /tmp/bfdframe.py dmac=$MAC0 "$@")
  cli packet-generator new "name $name $opts node ethernet-input source pg0 size $((${#hex} / 2))-$((${#hex} / 2)) data { hex 0x$hex }" >/dev/null
  cli packet-generator enable >/dev/null
}
inject() { # key=value...: one packet, then long enough for the main thread
  N=$((N + 1))
  stream "one$N" "limit 1" "$@"
  sleep 0.3
  cli packet-generator delete "one$N" >/dev/null
}
sess() { cli show bng_ipoe sessions | awk -v ip=" $1 " '/^\[/ { p = index($0, ip) } p'; }
errs() { cli show errors | grep -E "bng-ipoe" || true; }
# show errors prints the first 35 characters of a counter's text.
err_count() { errs | awk -v d="${1:0:35}" 'index($0, d) { n += $1 } END { print n + 0 }'; }
field() { sed -n "s/.*$1 \([0-9]*\).*/\1/p" <<<"$2" | head -1; }
tx_on() { rm -f /tmp/bfdtx.pcap; cli pcap trace tx max 20000 intfc pg0 file bfdtx.pcap >/dev/null; }
tx_off() {
  cli pcap trace tx off >/dev/null
  TX=$(python3 /tmp/bfdpcap.py /tmp/bfdtx.pcap 2>/dev/null || true)
}
bfd_lines() { grep -c "dport=3784" <<<"$1" || true; }
# The session comes Up the long way: Down, then Init.
bring_up() { # my-discriminator local-discriminator [frame fields]
  local my=$1 your=$2; shift 2
  inject sta=1 my=$my "$@"
  inject sta=2 my=$my your=$your "$@"
}

echo "===== passive: nothing is sent before the gateway speaks (BFD-1, BFD-5, BFD-8)"
tx_on
sleep 2.5
tx_off
check_n "no BFD frame leaves in 2.5 s" 0 "$(bfd_lines "$TX")"
check "the session starts Down with no remote discriminator" "bfd Down diag 0, remote Down diag 0, discriminator 1001 remote 0" "$(sess 10.1.1.10)"
check "nothing is in use while the gateway is unknown" "tx interval 0 us, detection 0 us" "$(sess 10.1.1.10)"

echo "===== establishment (BFD-21, BFD-25, BFD-41, BFD-42, BFD-43, BFD-50, BFD-51, BFD-53, BFD-55, BFD-67)"
tx_on
inject sta=1 my=777
check "Down and a received Down is Init" "bfd Init diag 0, remote Down diag 0, discriminator 1001 remote 777" "$(sess 10.1.1.10)"
inject sta=2 my=777 your=1001
check "Init and a received Init is Up" "bfd Up diag 0, remote Init" "$(sess 10.1.1.10)"
tx_off
echo "$TX" | sed 's/^/    /'
check "the answer is from the virtual MAC and the gateway address, TTL 255, to 3784" "smac=$VMAC sip=10.1.1.1 dip=10.1.1.10 ttl=255 sport=50153 dport=3784" "$TX"
check "the first answer is Init, at once, with the C bit alone and Length 24" "t=0.00 .* vers=1 diag=0 sta=2 flags=0x08 mult=3 len=24 my=1001 your=777 tx=1000000 rx=1000000 echo=0" "$TX"
check "Up is sent when the state changes" "sta=3 flags=0x08 mult=3 len=24 my=1001 your=777" "$TX"
check_n "every frame has the one source port, 49152 + 1001" "$(bfd_lines "$TX")" "$(grep -c "sport=50153" <<<"$TX")"

echo "===== the steady state is absorbed where it arrives (BFD-28, BFD-37, BFD-38)"
# The gateway from here on: Up, twice a second, until a case stops it.
keep() { stream keep "limit 0 rate 2" sta=3 my=777 your=1001 "$@"; }
unkeep() { cli packet-generator delete keep >/dev/null; }
cli clear errors >/dev/null
tx_on
keep
sleep 10.2
tx_off
E=$(errs)
echo "$E" | sed 's/^/    /'
check "one packet published the steady state on the main thread" " 1 +bng-ipoe-bfd-main +BFD taken by the state machine" "$E"
check "the rest were absorbed by the node that received them" "(1[89]|20) +bng-ipoe-bfd +BFD of an Up session, unchanged, ab" "$E"
check "the session stayed Up" "bfd Up diag 0, remote Up diag 0" "$(sess 10.1.1.10)"
check "the intervals in use are the negotiated ones" "tx interval 1000000 us, detection 3000000 us" "$(sess 10.1.1.10)"
GAPS=$(grep "dport=3784" <<<"$TX" | sed 's/^t=\([0-9.]*\).*/\1/' | awk 'NR > 1 { printf "%.2f ", $1 - p } { p = $1 }')
echo "    transmit gaps: $GAPS"
check_n "every gap between periodic packets is 75 to 100 percent of the interval" 0 "$(tr ' ' '\n' <<<"$GAPS" | awk 'NF && ($1 < 0.74 || $1 > 1.01)' | wc -l)"
check "the gaps differ: the jitter is per packet" "." "$(tr ' ' '\n' <<<"$GAPS" | awk 'NF' | sort -u | sed -n 2p)"

echo "===== a Poll is answered with a Final at once (BFD-27, BFD-36)"
tx_on
inject sta=3 my=777 your=1001 flags=0x20
tx_off
check "the answer has Final and not Poll" "sta=3 flags=0x18 " "$TX"

echo "===== reception discards, one each, the session untouched (BFD-11 to BFD-20, BFD-54)"
discard() { # label counter-text frame-fields...
  local label=$1 text=$2 before after d0 d1; shift 2
  before=$(err_count "$text")
  d0=$(field dropped "$(sess 10.1.1.10)")
  inject my=777 your=1001 "$@"
  after=$(err_count "$text")
  d1=$(field dropped "$(sess 10.1.1.10)")
  check_n "$label is discarded and counted" "$((before + 1)) $((d0 + 1))" "$after $d1"
}
discard "TTL 254" "BFD dropped, TTL is not 255" ttl=254
discard "version 0" "BFD dropped, version is not 1" vers=0
discard "Length 23" "BFD dropped, Length under 24" len=23
discard "Length over the payload" "BFD dropped, Length over the UDP payload" len=30
discard "a payload under 24 bytes" "BFD dropped, Length over the UDP payload" payload=20
discard "Detect Mult 0" "BFD dropped, Detect Mult is zero" mult=0
discard "the Multipoint bit" "BFD dropped, Multipoint bit set" flags=0x01
discard "My Discriminator 0" "BFD dropped, My Discriminator is zero" my=0
discard "another session's discriminator" "BFD dropped, Your Discriminator is not the session's" your=1003
discard "Your Discriminator 0 in state Up" "BFD dropped, Your Discriminator zero in state Init or Up" your=0
discard "the Authentication bit" "BFD dropped, Authentication bit set" flags=0x04
discard "a wrong UDP checksum" "BFD dropped, wrong UDP checksum or length" csum=bad
discard "a UDP length past the datagram" "BFD dropped, wrong UDP checksum or length" udplen=60 csum=zero
check "the session is still Up after all of them" "bfd Up diag 0, remote Up diag 0, discriminator 1001 remote 777" "$(sess 10.1.1.10)"

echo "===== a flood of Polls is limited to one in flight (BFD-27, BFD-72)"
N=$((N + 1))
tx_on
stream "flood$N" "limit 200" sta=3 my=777 your=1001 flags=0x20
sleep 0.5
cli packet-generator delete "flood$N" >/dev/null
tx_off
FINALS=$(grep -c "flags=0x18" <<<"$TX" || true)
LIMITED=$(err_count "BFD dropped, one of the session is with the main thread already")
echo "    200 Polls in a burst drew $FINALS Finals; $LIMITED dropped as limited"
check "fewer Finals than Polls" "^([1-9]|[1-9][0-9]|1[0-9][0-9])$" "$FINALS"
check_n "the rest are counted" 200 "$((FINALS + LIMITED))"

echo "===== the gateway's values negotiate ours (BFD-21, BFD-29, BFD-34, BFD-37)"
unkeep
keep tx=3000000 rx=2000000 mult=5
sleep 0.6
check "its Required Min RX sets our transmit interval, its Desired Min TX and Detect Mult our Detection Time" "remote mult 5, tx interval 2000000 us, detection 15000000 us" "$(sess 10.1.1.10)"
tx_on
sleep 6.5
tx_off
GAPS=$(grep "dport=3784" <<<"$TX" | sed 's/^t=\([0-9.]*\).*/\1/' | awk 'NR > 1 { printf "%.2f ", $1 - p } { p = $1 }')
echo "    transmit gaps at 2 s: $GAPS"
check_n "the gaps follow the slower interval" 0 "$(tr ' ' '\n' <<<"$GAPS" | awk 'NF && ($1 < 1.49 || $1 > 2.01)' | wc -l)"
unkeep
keep
tx_on
sleep 1.2
tx_off
check "a shorter interval from the gateway is honoured at once (rfc5880 6.8.3)" "tx interval 1000000 us, detection 3000000 us" "$(sess 10.1.1.10)"
check "and a packet leaves without waiting out the old one" "dport=3784" "$TX"

echo "===== the gateway's Demand mode is honoured (BFD-26)"
unkeep
keep flags=0x02
sleep 1.5
tx_on
sleep 3
inject sta=3 my=777 your=1001 flags=0x22
tx_off
check_n "no periodic packet while Demand is active; the Poll is still answered" "1 1" "$(bfd_lines "$TX") $(grep -c "flags=0x18" <<<"$TX")"
unkeep
keep
tx_on
sleep 1.5
tx_off
check "periodic packets return when Demand ends" "sta=3 flags=0x08" "$TX"

echo "===== the add is an upsert (rfc5880 6.8.3, 6.8.12; BFD-31, BFD-32, BFD-33, BFD-35)"
BEFORE=$(sess 10.1.1.10 | grep -E "bfd Up|local 10")
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 >/dev/null
check_n "an identical add changes nothing of the BFD session" "$BEFORE" "$(sess 10.1.1.10 | grep -E "bfd Up|local 10")"
check_n "nor does it count a Down" 0 "$(field down "$(sess 10.1.1.10)")"
tx_on
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 bfd-timers 2000 1000 3 >/dev/null
sleep 2.4
check "a raised Desired Min TX starts a Poll Sequence and stays out of use until its Final" "tx 2000 ms rx 1000 ms mult 3, remote mult 3, tx interval 1000000 us, detection 3000000 us, poll" "$(sess 10.1.1.10)"
tx_off
check "the periodic packets carry the Poll bit and the new value" "sta=3 flags=0x28 .* tx=2000000 rx=1000000" "$TX"
check "no packet is added for the Poll Sequence: two or three in 2.4 s" "^[23]$" "$(bfd_lines "$TX")"
inject sta=3 my=777 your=1001 flags=0x10
check "the Final brings the new interval into use" "tx 2000 ms rx 1000 ms mult 3, remote mult 3, tx interval 2000000 us, detection 3000000 us" "$(sess 10.1.1.10)"
check_not "and ends the Poll Sequence" ", poll" "$(sess 10.1.1.10)"
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 bfd-timers 2000 1000 4 >/dev/null
tx_on
sleep 2.2
tx_off
check "a new Detect Mult is in the next packet with no Poll" "sta=3 flags=0x08 mult=4" "$TX"
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 bfd-timers 1000 1000 3 >/dev/null
inject sta=3 my=777 your=1001 flags=0x10
check "a lowered Desired Min TX is in use at once" "tx interval 1000000 us" "$(sess 10.1.1.10)"
unkeep
cli bng_ipoe session $S1 bfd 1002 10.1.1.1 >/dev/null
check "a new discriminator starts the session again from Down" "bfd Down diag 7, remote Down diag 0, discriminator 1002 remote 0" "$(sess 10.1.1.10)"
check_n "and that is one leaving of Up" 1 "$(field down "$(sess 10.1.1.10)")"
cli bng_ipoe session $S1 >/dev/null
check_not "an add without BFD removes the BFD state" "bfd " "$(sess 10.1.1.10)"
check "the session itself is as it was" "client 02:00:00:00:00:02 10.1.1.10" "$(sess 10.1.1.10)"
refused() { # label error session-args...
  local label=$1 want=$2 out; shift 2
  out=$(cli bng_ipoe session "$@" 2>&1)
  check "$label is refused" "$want" "$out"
}
refused "a zero discriminator" "nvalid" $S1 bfd 0 10.1.1.1
refused "a zero local address" "nvalid" $S1 bfd 1001 0.0.0.0
refused "an interval under 1000 ms" "nvalid" $S1 bfd 1001 10.1.1.1 bfd-timers 999 1000 3
refused "a receive interval under 1000 ms" "nvalid" $S1 bfd 1001 10.1.1.1 bfd-timers 1000 999 3
refused "BFD without an IPv4 address" "nvalid" interface pg0 client-ip6 2001:db8::10 client-mac 02:00:00:00:00:0d local-mac $VMAC bfd 1009 10.1.1.1
refused "a discriminator another session holds" "exist" $S1 bfd 1003 10.1.1.1
check_not "a refused add changed nothing" "bfd " "$(sess 10.1.1.10)"
check_n "and left no session behind" 3 "$(cli show bng_ipoe sessions summary | grep -oE "^[0-9]+")"
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 >/dev/null

echo "===== the Detection Time, and the Passive end's quiet after it (BFD-7, BFD-10, BFD-30, BFD-48)"
bring_up 778 1001
inject sta=3 my=778 your=1001
check "Up again, with the gateway's new discriminator" "bfd Up diag 0, remote Up diag 0, discriminator 1001 remote 778" "$(sess 10.1.1.10)"
sleep 2.2
check "still Up inside the Detection Time" "bfd Up" "$(sess 10.1.1.10)"
sleep 1.6
check "Down with Diag 1 after it, the remote discriminator zero" "bfd Down diag 1, remote Up diag 0, discriminator 1001 remote 0" "$(sess 10.1.1.10)"
check "nothing is in use again" "tx interval 0 us, detection 0 us" "$(sess 10.1.1.10)"
tx_on
sleep 3
tx_off
check_n "and nothing is sent: the Down is never announced" 0 "$(bfd_lines "$TX")"

echo "===== recovery, and the gateway's own Down and AdminDown (BFD-24, BFD-25)"
tx_on
inject sta=1 my=779
tx_off
check "the first packet after a failure carries its diagnostic" "diag=1 sta=2 .* your=779" "$TX"
inject sta=2 my=779 your=1001
check "Up clears it" "bfd Up diag 0" "$(sess 10.1.1.10)"
inject sta=0 my=779 your=1001 diag=7
check "a received AdminDown is Down with Diag 3" "bfd Down diag 3, remote AdminDown diag 7, discriminator 1001 remote 779" "$(sess 10.1.1.10)"
tx_on
sleep 2.2
tx_off
check "Down is announced while the gateway is known" "diag=3 sta=1 .* your=779" "$TX"
sleep 1.5
check "until a Detection Time passes without it" "discriminator 1001 remote 0" "$(sess 10.1.1.10)"
bring_up 780 1001
inject sta=1 my=780 your=1001
check "a received Down takes Up to Down with Diag 3" "bfd Down diag 3, remote Down" "$(sess 10.1.1.10)"
inject sta=1 my=780 your=1001
inject sta=2 my=780 your=1001
check "and the session comes back" "bfd Up diag 0" "$(sess 10.1.1.10)"
EV=$(cli show bng_ipoe groups | grep "^bfd:")
echo "    $EV"
check "every change was an event, with nobody registered here" "events 0 sent [1-9][0-9]* unconsumed" "$EV"

echo "===== the backup gate (ADR 0109 point 4; BFD-73)"
bring_up 880 1003 $G3
inject sta=3 my=880 your=1003 $G3
check "the second session is Up" "bfd Up diag 0, remote Up diag 0, discriminator 1003 remote 880" "$(sess 10.1.1.12)"
keep my=780
events() { cli show bng_ipoe groups | grep -oE "events [0-9]+ sent [0-9]+ unconsumed"; }
EV0=$(events)
cli bng_ipoe group g2 backup
cli bng_ipoe group g2 backup
check "show bng_ipoe groups has the gate" "g2 backup, 1 sessions" "$(cli show bng_ipoe groups)"
check "and the other group is untouched" "g1 active, 1 sessions" "$(cli show bng_ipoe groups)"
B0=$(err_count "BFD dropped, the session's group is backup")
R0=$(field "rx" "$(sess 10.1.1.12 | grep "rx .* tx .* dropped")")
tx_on
stream bk "limit 8 rate 2" sta=3 my=880 your=1003 $G3
sleep 4.5
cli packet-generator delete bk >/dev/null
tx_off
check_n "a backup sends nothing for the session" 0 "$(grep -c "dip=10.1.1.12" <<<"$TX")"
check_n "what arrives for it is dropped and counted" "$((B0 + 8))" "$(err_count "BFD dropped, the session's group is backup")"
check_n "its received count stays" "$R0" "$(field "rx" "$(sess 10.1.1.12 | grep "rx .* tx .* dropped")")"
sleep 1
check "no Detection Time ran: the session is at its initial values, not Down with Diag 1" "bfd Down diag 0, remote Down diag 0, discriminator 1003 remote 0" "$(sess 10.1.1.12)"
check_n "and no event was raised from the backup" "$EV0" "$(events)"
check "the other group's session ran on" "bfd Up" "$(sess 10.1.1.10)"

echo "===== the resume (ADR 0109 point 4; BFD-74)"
cli bng_ipoe group g2 active
cli bng_ipoe group g2 active
sleep 0.3
check "an activated session waits to be resumed" "resuming" "$(sess 10.1.1.12)"
tx_on
sleep 1.5
inject sta=3 my=880 your=1003 $G3
tx_off
check_n "nothing is sent until the gateway is heard" 1 "$(grep -c "dip=10.1.1.12" <<<"$TX")"
check "the first packet, Up with our discriminator, is the session being Up" "bfd Up diag 0, remote Up diag 0, discriminator 1003 remote 880" "$(sess 10.1.1.12)"
check "and it is answered at once with Up" "dip=10.1.1.12 .* sta=3 flags=0x08 .* my=1003 your=880" "$TX"
check "with the gateway's timers learned from it" "tx interval 1000000 us, detection 3000000 us" "$(sess 10.1.1.12)"
cli bng_ipoe group g2 backup
cli bng_ipoe group g2 active
sleep 0.3
inject sta=1 my=881 $G3
check "any other first packet runs the state machine from Down" "bfd Init diag 0, remote Down diag 0, discriminator 1003 remote 881" "$(sess 10.1.1.12)"
cli bng_ipoe group g2 backup
cli bng_ipoe group g2 active
sleep 3.6
check_not "the resume is offered for one Detection Time of the session's own" "resuming" "$(sess 10.1.1.12)"
tx_on
inject sta=3 my=882 your=1003 $G3
tx_off
check "after it an Up is taken by the state machine as written: Down stays Down" "bfd Down diag 0, remote Up diag 0, discriminator 1003 remote 882" "$(sess 10.1.1.12)"
check "and the gateway is told Down" "dip=10.1.1.12 .* sta=1 .* your=882" "$TX"

echo "===== AdminDown when a session is deleted (ADR 0109 point 6; BFD-45, BFD-46, BFD-69)"
unkeep
check "the session to delete is Up" "bfd Up" "$(sess 10.1.1.10)"
tx_on
cli bng_ipoe session del interface pg0 client-ip 10.1.1.10
check_n "the session is gone at once" 2 "$(cli show bng_ipoe sessions summary | grep -oE "^[0-9]+")"
sleep 3.4
tx_off
echo "$TX" | grep "dip=10.1.1.10" | sed 's/^/    /'
check_n "three AdminDown packets with Diag 7 follow it" 3 "$(grep -c "dip=10.1.1.10 .* diag=7 sta=0 flags=0x08 .* my=1001 your=780" <<<"$TX")"
GAPS=$(grep "dip=10.1.1.10" <<<"$TX" | sed 's/^t=\([0-9.]*\).*/\1/' | awk 'NR > 1 { printf "%.2f ", $1 - p } { p = $1 }')
check "a second apart" "^(0.9[5-9]|1.0[0-5]) (0.9[5-9]|1.0[0-5]) $" "$GAPS"
check "from the virtual MAC, the gateway address and the session's port" "smac=$VMAC sip=10.1.1.1 dip=10.1.1.10 ttl=255 sport=50153" "$TX"
check "and the record is gone after them" "notices 1 started 0 running" "$(cli show bng_ipoe groups)"
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 >/dev/null
bring_up 781 1001
tx_on
cli bng_ipoe session del interface pg0 client-ip 10.1.1.10
sleep 0.4
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 >/dev/null
sleep 3
tx_off
check_n "a re-add of the subscriber ends the notice after its first packet" 1 "$(grep -c "dip=10.1.1.10 .* sta=0" <<<"$TX")"
check "and the new session starts Down, from nothing" "bfd Down diag 0, remote Down diag 0, discriminator 1001 remote 0" "$(sess 10.1.1.10)"
ST0=$(cli show bng_ipoe groups | grep -oE "notices [0-9]+ started")
cli bng_ipoe session del interface pg0 client-ip 10.1.1.10
check_n "a session whose gateway was never heard gets no notice" "$ST0" "$(cli show bng_ipoe groups | grep -oE "notices [0-9]+ started")"
cli bng_ipoe session del interface pg0 client-ip 10.1.1.10
check_n "deleting it again succeeds and changes nothing" 2 "$(cli show bng_ipoe sessions summary | grep -oE "^[0-9]+")"
cli bng_ipoe group g2 backup
sleep 0.2
cli bng_ipoe group g2 active
sleep 0.3
inject sta=3 my=883 your=1003 $G3
cli bng_ipoe group g2 backup
tx_on
cli bng_ipoe session del interface pg0 client-ip 10.1.1.12
sleep 1.5
tx_off
check_n "a session of a backup group gets none either" 0 "$(bfd_lines "$TX")"
cli bng_ipoe group g2 active
# The bound on notices (startup.conf bfd-max-stints 2 here): three
# sessions Up, deleted together.
for n in 1 2 3; do
  cli bng_ipoe session interface pg0 client-ip 10.1.2.$n client-mac 02:00:00:00:01:0$n local-mac $VMAC bfd 300$n 10.1.1.1 >/dev/null
  bring_up 90$n 300$n smac=02:00:00:00:01:0$n sip=10.1.2.$n
done
for n in 1 2 3; do cli bng_ipoe session del interface pg0 client-ip 10.1.2.$n; done
check "the notices kept at once are bounded, and the one refused is counted" "2 running 1 refused" "$(cli show bng_ipoe groups)"
sleep 3.5

echo "===== the reflected probe is counted and still forwarded (BFD-59, BFD-60, BFD-77)"
cli bng_ipoe session $S1 bfd 1001 10.1.1.1 >/dev/null
P2="smac=02:00:00:00:00:0b sip=10.1.1.11"
tx_on
inject $P2 dip=10.1.1.11 dport=3785
inject $P2 dip=10.1.1.11 dport=3785
inject dip=10.1.1.10 dport=3785
inject $P2 dip=10.0.0.2 dport=3785
tx_off
echo "$TX" | sed 's/^/    /'
check_n "a probe to the session's own address comes back, TTL 254" 2 "$(grep -c "smac=$VMAC sip=10.1.1.11 dip=10.1.1.11 ttl=254 sport=49200 dport=3785" <<<"$TX")"
check "and is counted on the session without BFD" "probes reflected 2" "$(sess 10.1.1.11)"
check "and on the session with BFD" "probes reflected 1" "$(sess 10.1.1.10)"
check_n "the BFD session with it is untouched by 3785" 0 "$(field "rx" "$(sess 10.1.1.10 | grep "rx .* tx .* dropped")")"

echo "===== what is not BFD's is left alone (ADR 0109 points 2 and 3; BFD-66, BFD-77)"
TAKEN="BFD Control of a session handed to bng-ipoe-bfd"
A0=$(err_count "$TAKEN")
check "the count of packets taken as BFD so far is not zero" "^[1-9]" "$A0"
inject dip=10.0.0.2 sta=1 my=777
inject sip=10.1.1.10 dip=10.1.1.10 sta=1 my=777
check_n "BFD of a BFD session to any other address is forwarded, not taken" "$A0" "$(err_count "$TAKEN")"
check "and made no state" "bfd Down diag 0, remote Down diag 0, discriminator 1001 remote 0" "$(sess 10.1.1.10)"
inject sip=10.1.1.99 sta=1 my=777
check "BFD from an address with no session is dropped by the filter as before" "IPv4 dropped, no session for the so" "$(errs)"
echo "--- a session without BFD sends UDP 3784 to the gateway address: the path it had before"
cli clear trace >/dev/null
cli trace add pg-input 4 >/dev/null
inject $P2 sta=1 my=777
T=$(cli show trace)
# The nodes each traced packet passed, a line a packet.
path() {
  awk '/^Packet/ { if (p) print p; p = "" }
       /^[0-9:]+: [a-z0-9-]+/ { p = p " " $2 }
       END { if (p) print p }' <<<"$1" | sed 's/^/   /'
}
path "$T"
echo "$T" | grep -E "ipoe-input|unreach|No listener" | sed 's/^/    /'
check "bng-ipoe-input forwards it" "ipoe-input .* session 1: forwarded" "$T"
check "ip4-local has no listener on 3784 and answers ICMP port unreachable" "ip4-icmp-error" "$T"
check_n "bng-ipoe-bfd never saw it" "$A0" "$(err_count "$TAKEN")"
echo "--- the same with unknown UDP ports punted, as linux-cp sets them when it loads"
cli set punt ipv4 udp all >/dev/null
cli clear trace >/dev/null
cli trace add pg-input 4 >/dev/null
inject $P2 sta=1 my=777
T=$(cli show trace)
path "$T"
echo "$T" | grep -E "ipoe-input|unreach|No listener" | sed 's/^/    /'
check "it goes to ip4-punt instead" "ip4-punt" "$T"

RX3() { field "rx" "$(sess 10.1.1.12 | grep "rx .* tx .* dropped")"; }
DROP3() { field "dropped" "$(sess 10.1.1.12)"; }
gaps_of() { grep "dport=3784" <<<"$1" | sed 's/^t=\([0-9.]*\).*/\1/' | awk 'NR > 1 { printf "%.2f ", $1 - p } { p = $1 }'; }

echo "===== one session a subscriber, found by where the packet came from (rfc5881 section 3; BFD-3)"
cli bng_ipoe session $S3 bfd 1003 10.1.1.1 >/dev/null
inject sta=1 my=900 $G3
check "Your Discriminator zero is the session of its source address and circuit" "bfd Init diag 0, remote Down diag 0, discriminator 1003 remote 900" "$(sess 10.1.1.12)"
check "and no other session's" "bfd Down diag 0, remote Down diag 0, discriminator 1001 remote 0" "$(sess 10.1.1.10)"
cli bng_ipoe session $S3 bfd 1003 10.1.1.1 >/dev/null
check_n "a second add for the subscriber is the same session, not another" "1 3" "$(cli show bng_ipoe sessions | grep -c "discriminator 1003") $(cli show bng_ipoe sessions summary | grep -oE "^[0-9]+")"

echo "===== the slow rate while not Up (rfc5880 6.8.1, 6.8.3; BFD-9)"
# A gateway that stays Down and asks for a packet every 100 ms: the
# session is Init and bfd.DesiredMinTxInterval is not under a second.
tx_on
keep sta=1 my=900 your=1003 $G3 rx=100000
sleep 5.2
tx_off
unkeep
check "the session is Init, with the gateway asking for 100 ms" "bfd Init" "$(sess 10.1.1.12)"
GAPS=$(gaps_of "$TX")
echo "    transmit gaps while Init: $GAPS"
check "packets were sent while Init" "^[4-9]$" "$(bfd_lines "$TX")"
check_n "none closer than a second less the jitter" 0 "$(tr ' ' '\n' <<<"$GAPS" | awk 'NF && $1 < 0.74' | wc -l)"
check_n "each advertises a Desired Min TX of a second" "$(bfd_lines "$TX")" "$(grep -c "sta=2 .* tx=1000000 " <<<"$TX")"

echo "===== no periodic packet while the gateway's Required Min RX is zero (rfc5880 6.8.7; BFD-40)"
inject sta=2 my=900 your=1003 $G3
check "the session is Up" "bfd Up diag 0" "$(sess 10.1.1.12)"
keep my=900 your=1003 $G3 rx=0
sleep 1.5
tx_on
sleep 3
inject sta=3 my=900 your=1003 $G3 rx=0 flags=0x20
tx_off
check_n "nothing periodic in 3 s; the Poll is still answered" "1 1" "$(bfd_lines "$TX") $(grep -c "flags=0x18" <<<"$TX")"
check "the session stayed Up, hearing the gateway" "bfd Up diag 0, remote Up" "$(sess 10.1.1.12)"
unkeep
keep my=900 your=1003 $G3
tx_on
sleep 1.5
tx_off
check "periodic packets return with a nonzero Required Min RX" "dip=10.1.1.12 .* sta=3 flags=0x08" "$TX"

echo "===== a Detect Mult of 1 keeps every interval inside 75 to 90 percent (rfc5880 6.8.7; BFD-39)"
cli bng_ipoe session $S3 bfd 1003 10.1.1.1 bfd-timers 1000 1000 1 >/dev/null
sleep 1.2
tx_on
sleep 10.2
tx_off
GAPS=$(gaps_of "$TX")
echo "    transmit gaps with Detect Mult 1: $GAPS"
check "the packets carry Detect Mult 1" "sta=3 flags=0x08 mult=1 " "$TX"
check "ten seconds of them" "^(1[0-4])$" "$(bfd_lines "$TX")"
check_n "no gap under 75 or over 90 percent of the interval" 0 "$(tr ' ' '\n' <<<"$GAPS" | awk 'NF && ($1 < 0.74 || $1 > 0.91)' | wc -l)"
cli bng_ipoe session $S3 bfd 1003 10.1.1.1 >/dev/null
unkeep

echo "===== what is advertised is received (rfc5880 6.4; BFD-44)"
# The lowest Required Min RX the add takes is the floor, a second, and
# it is what the packets advertise; a gateway sending at that interval
# less its jitter has every packet counted and none limited.
R0=$(RX3)
D0=$(DROP3)
tx_on
stream at "limit 8 rate 1.3" sta=3 my=900 your=1003 $G3
sleep 7
cli packet-generator delete at >/dev/null
tx_off
check_n "every packet advertises the configured Required Min RX, the floor" "$(bfd_lines "$TX")" "$(grep -c " rx=1000000 " <<<"$TX")"
check_n "eight packets at the advertised rate are eight received, none dropped" "$((R0 + 8)) $D0" "$(RX3) $(DROP3)"
check "and the session is Up" "bfd Up" "$(sess 10.1.1.12)"

echo "===== the source port selects nothing (rfc5881 section 4; BFD-52)"
R0=$(RX3)
D0=$(DROP3)
inject sta=3 my=900 your=1003 $G3 sport=65535
inject sta=3 my=900 your=1003 $G3 sport=1024
check_n "the session's packets are its own from any source port" "$((R0 + 2)) $D0" "$(RX3) $(DROP3)"
inject sta=3 my=900 your=1001 $G3 sport=50153
check_n "and the other session's port with its discriminator is still no session" "$((R0 + 2)) $((D0 + 1))" "$(RX3) $(DROP3)"
check "the other session heard nothing" "bfd Down diag 0, remote Down diag 0, discriminator 1001 remote 0" "$(sess 10.1.1.10)"

echo "===== the addresses are the subscriber's and the one it was given (rfc5881 section 6; BFD-56)"
# The add names both: client-ip and the answering address, which the
# control plane takes from the subnet of the lease.
keep my=900 your=1003 $G3
tx_on
sleep 3.2
tx_off
unkeep
check "packets were sent" "^[3-5]$" "$(bfd_lines "$TX")"
check_n "every one from the answering address to the subscriber's" "$(bfd_lines "$TX")" "$(grep -c "sip=10.1.1.1 dip=10.1.1.12 .* dport=3784" <<<"$TX")"
A0=$(err_count "$TAKEN")
inject sta=3 my=900 your=1003 $G3 dip=10.1.1.2
check_n "and one sent to another address of the subnet is not the session's" "$A0" "$(err_count "$TAKEN")"

echo "===== a packet for a session that is AdminDown is discarded (rfc5880 6.8.6, 6.8.16; BFD-23)"
# AdminDown is the state of a deleted session's notice and of nothing
# else here: the session is gone, and what its gateway still sends is
# dropped where any packet without a session is.
check "the session to delete is Up" "bfd Up" "$(sess 10.1.1.12)"
F0=$(err_count "IPv4 dropped, no session for the source")
A0=$(err_count "$TAKEN")
tx_on
cli bng_ipoe session del interface pg0 client-ip 10.1.1.12
sleep 0.4
inject sta=3 my=900 your=1003 $G3
inject sta=1 my=900 $G3
sleep 3
tx_off
check_n "both packets are dropped, neither taken as BFD" "$((F0 + 2)) $A0" "$(err_count "IPv4 dropped, no session for the source") $(err_count "$TAKEN")"
check_n "the notice ran on: three AdminDown, no other state sent" "3 3" "$(grep -c "dip=10.1.1.12 .* diag=7 sta=0 " <<<"$TX") $(grep -c "dip=10.1.1.12" <<<"$TX")"
check_n "and no session was made" 2 "$(cli show bng_ipoe sessions summary | grep -oE "^[0-9]+")"

echo "===== a session put back after a forwarding plane reset (rfc5880 6.8.15; BFD-47)"
cli bng_ipoe session $S3 bfd 1003 10.1.1.1 bfd-reset >/dev/null
check "it is Down with Diag 4" "bfd Down diag 4, remote Down diag 0, discriminator 1003 remote 0" "$(sess 10.1.1.12)"
tx_on
sleep 1.5
tx_off
check_n "and still Passive: nothing is sent before the gateway speaks" 0 "$(bfd_lines "$TX")"
tx_on
inject sta=3 my=900 your=1003 $G3
tx_off
check "a gateway still Up is answered Down with Diag 4" "dip=10.1.1.12 .* diag=4 sta=1 .* my=1003 your=900" "$TX"
check "and Up is not taken from it" "bfd Down diag 4, remote Up" "$(sess 10.1.1.12)"
tx_on
inject sta=1 my=900 your=1003 $G3
tx_off
check "the diagnostic rides Init" "diag=4 sta=2 " "$TX"
inject sta=2 my=900 your=1003 $G3
check "and is cleared on reaching Up" "bfd Up diag 0" "$(sess 10.1.1.12)"
cli bng_ipoe session $S3 bfd 1003 10.1.1.1 bfd-reset >/dev/null
check "the same add again changes nothing of a session that holds BFD" "bfd Up diag 0, remote Init diag 0, discriminator 1003 remote 900" "$(sess 10.1.1.12)"
cli bng_ipoe session del interface pg0 client-ip 10.1.1.12
cli bng_ipoe session $S3 bfd 1003 10.1.1.1 bfd-reset >/dev/null
cli bng_ipoe group g2 backup
cli bng_ipoe group g2 active
sleep 0.3
inject sta=3 my=900 your=1003 $G3
check "an activation first makes it the group's session, resumed with no diagnostic" "bfd Up diag 0, remote Up diag 0, discriminator 1003 remote 900" "$(sess 10.1.1.12)"
# Gone before the binapi cases listen for events: left Up it would time
# out among them.
cli bng_ipoe session del interface pg0 client-ip 10.1.1.12

echo "===== the binapi (bng_ipoe.api 1.11)"
cat > /tmp/bfdapi.py <<'EOF'
import sys, os, glob, time
sys.path.insert(0, "/work/vpp/src/vpp-api/python")
from vpp_papi import VPPApiClient
build, mac0 = sys.argv[1], sys.argv[2]
files = {}
# The deb staging tree keeps the last release build's copies.
for f in glob.glob(build + "/CMakeFiles/**/*.api.json", recursive=True):
    if "/debian/" not in f:
        files.setdefault(os.path.basename(f), f)
vpp = VPPApiClient(apifiles=list(files.values()), server_address="/run/vpp/api.sock")
events = []
vpp.register_event_callback(lambda name, m: events.append(m) if name == "bng_ipoe_bfd_event" else None)
vpp.connect("ipoe-bfd-check")
ok = fail = 0
def check(label, cond, got=None):
    global ok, fail
    if cond: ok += 1; print("ok    " + label)
    else: fail += 1; print("FAIL  " + label + ("" if got is None else ": got %r" % (got,)))
def cli(c): return vpp.api.cli_inband(cmd=c).reply
def inject(**kw):
    f = dict(dmac=mac0, smac="02:00:00:00:00:14", sip="10.1.1.20")
    f.update(kw)
    args = " ".join("%s=%s" % i for i in f.items())
    h = os.popen("python3 /tmp/bfdframe.py " + args).read().strip()
    cli("packet-generator new {name api limit 1 node ethernet-input source pg0 size %d-%d data { hex 0x%s }}" % (len(h) // 2, len(h) // 2, h))
    cli("packet-generator enable")
    time.sleep(0.3)
    cli("packet-generator delete api")
def add(**kw):
    a = dict(client_mac="02:00:00:00:00:14", local_mac="02:00:5e:00:01:01", encap_sw_if_index=1,
             client_ip4="10.1.1.20", group="g9", bfd_enabled=True, bfd_local_discriminator=2001,
             bfd_local_ip4="10.1.1.1", bfd_desired_min_tx_ms=1000, bfd_required_min_rx_ms=1000,
             bfd_detect_mult=3, n_framed_routes=0, framed_routes=[])
    a.update(kw)
    return vpp.api.bng_ipoe_session_add(**a)
def details(index):
    return vpp.api.bng_ipoe_session_dump(by_index=True, n_session_indexes=1, session_indexes=[index])[0]

c = vpp.api.bng_ipoe_capabilities_get()
check("capabilities: version 1.11 with group_gate and bfd", c.api_version == (1 << 16 | 11) and c.group_gate and c.bfd, c)
vpp.api.want_bng_ipoe_bfd_events(enable_disable=True, pid=os.getpid())
r = add()
check("session_add with BFD succeeds", r.retval == 0, r)
idx = r.session_index
d = details(idx)
check("details: the BFD session as given, Down", (d.group, d.bfd_enabled, d.bfd_local_discriminator, str(d.bfd_local_ip4), d.bfd_state,
      d.bfd_desired_min_tx_ms, d.bfd_required_min_rx_ms, d.bfd_detect_mult, d.bfd_remote_discriminator, d.bfd_tx_interval_us)
      == ("g9", True, 2001, "10.1.1.1", 1, 1000, 1000, 3, 0, 0), d)
for bad, why in ((dict(bfd_local_discriminator=0), "a zero discriminator"), (dict(bfd_local_ip4="0.0.0.0"), "a zero local address"),
                 (dict(bfd_desired_min_tx_ms=999), "a transmit interval under 1000 ms"), (dict(bfd_required_min_rx_ms=999), "a receive interval under 1000 ms"),
                 (dict(bfd_detect_mult=0), "a zero multiplier"), (dict(bfd_desired_min_tx_ms=4294968), "an interval the packet cannot carry")):
    r = add(**bad)
    check("session_add: %s is INVALID_VALUE" % why, r.retval == -7, r.retval)
r = add(client_ip4="10.1.1.21", client_mac="02:00:00:00:00:15")
check("session_add: a discriminator another session holds is ENTRY_ALREADY_EXISTS", r.retval == -116, r.retval)
check("a refused add changed nothing", details(idx).bfd_local_discriminator == 2001 and len(vpp.api.bng_ipoe_session_dump(by_index=True, n_session_indexes=1, session_indexes=[idx])) == 1)
inject(sta=1, my=555)
inject(sta=2, my=555, your=2001)
inject(sta=3, my=555, your=2001)
time.sleep(0.3)
st = [(e.previous_state, e.state, e.local_diag, e.remote_state) for e in events]
check("events: Down to Init, then Init to Up", st == [(1, 2, 0, 1), (2, 3, 0, 2)], st)
e = events[-1]
check("an event names the session by index, circuit, address and MAC", (e.session_index, e.encap_sw_if_index, str(e.client_ip4), str(e.client_mac)) == (idx, 1, "10.1.1.20", "02:00:00:00:00:14"), e)
d = details(idx)
check("details: Up with the negotiated values and the counters", (d.bfd_state, d.bfd_remote_state, d.bfd_remote_discriminator, d.bfd_remote_detect_mult,
      d.bfd_tx_interval_us, d.bfd_detection_time_us, d.bfd_rx_packets, d.bfd_rx_dropped, d.bfd_down_count) == (3, 3, 555, 3, 1000000, 3000000, 3, 0, 0) and d.bfd_tx_packets >= 2, d)
r = add()
check("an identical session_add keeps the session Up", r.retval == 0 and details(idx).bfd_state == 3 and len(events) == 2, events)
inject(sip="10.1.1.20", dip="10.1.1.20", dport=3785)
check("details: the reflected probe is counted", details(idx).probe_reflected_packets == 1, details(idx).probe_reflected_packets)
r = vpp.api.bng_ipoe_group_set_backup(group="", backup=True)
check("group_set_backup: an empty name is INVALID_VALUE", r.retval == -7, r.retval)
check("group_set_backup: a group not yet named is created active", vpp.api.bng_ipoe_group_set_backup(group="g10", backup=False).retval == 0)
vpp.api.bng_ipoe_group_set_backup(group="g9", backup=True)
vpp.api.bng_ipoe_group_set_backup(group="g9", backup=True)
g = {x.group: (x.backup, x.sessions) for x in vpp.api.bng_ipoe_group_dump()}
check("group_dump: the gate and the session counts", g.get("g9") == (True, 1) and g.get("g10") == (False, 0), g)
time.sleep(4)
check("no event from a backup group, though its Detection Time passed", len(events) == 2, events)
vpp.api.bng_ipoe_group_set_backup(group="g9", backup=False)
time.sleep(0.3)
inject(sta=3, my=555, your=2001)
time.sleep(0.3)
st = [(e.previous_state, e.state) for e in events[2:]]
check("events: the resumed session is Up in one event", st == [(1, 3)], st)
time.sleep(3.6)
e = events[-1]
check("events: a Detection Time without a packet is Down with local_diag 1", (e.previous_state, e.state, e.local_diag) == (3, 1, 1), e)
check("details: one Down counted", details(idx).bfd_down_count == 1)
r = add(bfd_enabled=False, bfd_local_discriminator=0)
check("session_add without BFD removes it", r.retval == 0 and not details(idx).bfd_enabled and details(idx).bfd_local_discriminator == 0, details(idx))
r = add(client_ip4="10.1.1.22", client_mac="02:00:00:00:00:16", bfd_local_discriminator=2002, bfd_forwarding_reset=True)
d = details(r.session_index)
check("session_add with bfd_forwarding_reset: Down with local diag 4 (rfc5880 6.8.15)", r.retval == 0 and (d.bfd_state, d.bfd_local_diag) == (1, 4), d)
vpp.api.bng_ipoe_session_del(encap_sw_if_index=1, client_ip4="10.1.1.22")
r = vpp.api.bng_ipoe_session_del(encap_sw_if_index=1, client_ip4="10.1.1.20")
r2 = vpp.api.bng_ipoe_session_del(encap_sw_if_index=1, client_ip4="10.1.1.20")
check("session_del, and again, both succeed", r.retval == 0 and r2.retval == 0)
vpp.api.want_bng_ipoe_bfd_events(enable_disable=False, pid=os.getpid())
vpp.disconnect()
print("API %d %d" % (ok, fail))
EOF
API=$(python3 /tmp/bfdapi.py "$B" "$MAC0" 2>&1)
echo "$API" | grep -vE "^API " || true
if grep -qE "^API [0-9]+ [0-9]+$" <<<"$API"; then
  PASS=$((PASS + $(sed -n 's/^API \([0-9]*\) .*/\1/p' <<<"$API")))
  FAIL=$((FAIL + $(sed -n 's/^API [0-9]* \([0-9]*\)/\1/p' <<<"$API")))
else
  FAIL=$((FAIL + 1)); echo "FAIL  the binapi cases did not run"
fi

echo "===== the end state"
cli show bng_ipoe sessions
cli show bng_ipoe groups
errs | sed 's/^/    /'
cli show memory main-heap | head -3
echo "===== ipoe-bfd-check: $PASS ok, $FAIL failed"
[ "$FAIL" = 0 ]
