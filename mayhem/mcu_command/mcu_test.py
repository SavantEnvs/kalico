#!/usr/bin/env python3
# Functional test of the Kalico linux-process MCU firmware command protocol.
#
# Drives the firmware binary built by mayhem/build.sh (mayhem/out/mcu_test,
# the upstream firmware objects with upstream's -O2 and no sanitizers, fed by
# mayhem/mcu_command/fuzz_console.c) with commands encoded by the host's own
# protocol code (klippy/msgproto.py), and checks the decoded responses.
#
# Usage: mcu_test.py <mcu binary> <klipper.dict> <scratch dir>
# Prints one "PASS <name>" / "FAIL <name>: <why>" line per test and a final
# "SUMMARY passed=<n> failed=<n>" line.  Exit status 0 iff all passed.

import json
import os
import subprocess
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "klippy"))
import msgproto  # noqa: E402

MCU, DICT, SCRATCH = sys.argv[1], sys.argv[2], sys.argv[3]


def run_mcu(stream, name):
    """Run the firmware on an input; return the list of response frames."""
    inp = os.path.join(SCRATCH, name + ".in")
    out = os.path.join(SCRATCH, name + ".out")
    with open(inp, "wb") as f:
        f.write(stream)
    if os.path.exists(out):
        os.unlink(out)
    subprocess.run([MCU, inp, out], timeout=60, check=False)
    if not os.path.exists(out):
        raise AssertionError("firmware wrote no responses")
    data = open(out, "rb").read()
    frames = []
    mp = msgproto.MessageParser()
    while data:
        n = mp.check_packet(data)
        if n <= 0:
            raise AssertionError("bad response framing at %r" % data[:8])
        frames.append(data[:n])
        data = data[n:]
    return frames


def messages_input(payloads):
    """Fuzz-console "message" mode: byte 0 even, then [len][payload]..."""
    out = bytearray([0])
    for p in payloads:
        assert len(p) <= msgproto.MESSAGE_PAYLOAD_MAX
        out.append(len(p))
        out += bytes(p)
    return bytes(out)


def responses(mp, frames):
    """Decode the non-ack response frames with parser 'mp'."""
    return [mp.parse(f) for f in frames if len(f) > msgproto.MESSAGE_MIN]


def by_name(msgs, name):
    return [m for m in msgs if m["#name"] == name]


EXPECTED_DICT = json.load(open(DICT))
results = []


def test(fn):
    try:
        fn()
        results.append((fn.__name__, None))
    except Exception as e:  # report every failure, keep going
        results.append((fn.__name__, "%s: %s" % (type(e).__name__, e)))
    return fn


def identified_parser():
    """Fetch the data dictionary via 'identify' and return a full parser."""
    boot = msgproto.MessageParser()
    payloads = []
    for off in range(0, 40 * 400, 40):
        payloads.append(
            boot.create_command("identify offset=%d count=40" % off)
        )
    frames = run_mcu(messages_input(payloads), "identify")
    blob = bytearray()
    for m in responses(boot, frames):
        if m["#name"] == "#unknown":
            continue  # e.g. "starting": not in the bootstrap dictionary
        assert m["#name"] == "identify_response", m
        if not m["data"]:
            continue  # offset past the end of the dictionary
        assert m["offset"] == len(blob), (m["offset"], len(blob))
        blob += m["data"]
    mp = msgproto.MessageParser()
    mp.process_identify(bytes(blob))
    return mp, bytes(blob)


@test
def identify_returns_data_dictionary():
    mp, blob = identified_parser()
    got = json.loads(zlib.decompress(blob))
    assert got == EXPECTED_DICT, "identify data differs from klipper.dict"
    assert mp.get_constant("MCU") == "linux"


MP = None
try:
    MP, _ = identified_parser()
except Exception:
    pass


def run_cmds(cmds, name):
    payloads = [MP.create_command(c) for c in cmds]
    return responses(MP, run_mcu(messages_input(payloads), name))


@test
def get_config_unconfigured():
    cfg = by_name(run_cmds(["get_config"], "get_config"), "config")
    assert len(cfg) == 1, cfg
    assert (cfg[0]["is_config"], cfg[0]["crc"], cfg[0]["is_shutdown"]) == (
        0, 0, 0), cfg


@test
def finalize_config_sets_crc():
    msgs = run_cmds(
        ["allocate_oids count=3", "config_sos_filter oid=0 max_sections=2",
         "config_load_cell_probe oid=1 sos_filter_oid=0",
         "finalize_config crc=305419896", "get_config"], "finalize")
    cfg = by_name(msgs, "config")
    assert len(cfg) == 1, msgs
    assert (cfg[0]["is_config"], cfg[0]["crc"], cfg[0]["is_shutdown"]) == (
        1, 305419896, 0), cfg
    assert cfg[0]["move_count"] > 0, cfg


@test
def emergency_stop_then_clear_shutdown():
    msgs = run_cmds(
        ["emergency_stop", "get_config", "finalize_config crc=7",
         "clear_shutdown",
         "get_config"], "shutdown")
    sd = by_name(msgs, "shutdown")
    assert len(sd) == 1, msgs
    cfg = by_name(msgs, "config")
    assert sd[0]["static_string_id"] == "Command request", sd
    # finalize_config is refused while shut down (so crc stays 0)
    assert [(c["is_shutdown"], c["crc"]) for c in cfg] == [(1, 0), (0, 0)], cfg
    # ... and answered with is_shutdown
    assert len(by_name(msgs, "is_shutdown")) == 1, msgs
    assert by_name(msgs, "is_shutdown")[0]["static_string_id"] == \
        sd[0]["static_string_id"], msgs


@test
def sos_filter_bad_section_index_shuts_down():
    msgs = run_cmds(
        ["allocate_oids count=1", "config_sos_filter oid=0 max_sections=1",
         "sos_filter_set_section oid=0 section_idx=1 sos0=1 sos1=2 sos2=3"
         " sos3=4 sos4=5", "get_config"], "sos_filter")
    assert len(by_name(msgs, "shutdown")) == 1, msgs
    assert [c["is_shutdown"] for c in by_name(msgs, "config")] == [1], msgs


@test
def bad_crc_is_nakd_and_ignored():
    good = []
    for b in MP.encode_msgblock(0, MP.create_command("get_config")):
        good += b if isinstance(b, list) else [b]
    bad = list(good)
    bad[-3] ^= 0xFF  # corrupt the CRC
    frames = run_mcu(bytes([1] + bad + good), "badcrc")
    acks = [f for f in frames if len(f) == msgproto.MESSAGE_MIN]
    cfg = by_name(responses(MP, frames), "config")
    assert len(cfg) == 1, frames
    # a nak for the bad block (expected seq 0) then an ack for the good one
    assert [f[1] for f in acks] == [0x10, 0x11], acks


fails = 0
for name, err in results:
    if err is None:
        print("PASS %s" % name)
    else:
        fails += 1
        print("FAIL %s: %s" % (name, err))
print("SUMMARY passed=%d failed=%d" % (len(results) - fails, fails))
sys.exit(1 if fails else 0)
