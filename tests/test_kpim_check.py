#!/usr/bin/env python3
"""Tests for host/kpim_check.py on sets built here. SPDX-License-Identifier: MIT"""
import os
import shutil
import struct
import sys
import tempfile
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "host"))
import kpim_check  # noqa: E402


def make_set(root, records, set_no=b"1a2b3c4d"):
    os.makedirs(os.path.join(root, "db1"))
    os.makedirs(os.path.join(root, "db2"))
    with open(os.path.join(root, "kpim"), "wb") as f:
        f.write(set_no)
    data = b"".join(s + struct.pack("<I", zlib.crc32(s)) for s in records)
    for db in ("db1", "db2"):
        with open(os.path.join(root, db, "kis_1"), "wb") as f:
            f.write(data)
    return data


def main():
    tmp = tempfile.mkdtemp()
    try:
        segs = [os.urandom(32) for _ in range(200)]

        good = os.path.join(tmp, "good")
        make_set(good, segs)
        errors, n, set_no = kpim_check.check(good)
        assert errors == [] and n == 200 and set_no == "1a2b3c4d", (errors, n, set_no)

        crc = os.path.join(tmp, "crc")
        data = bytearray(make_set(crc, segs))
        data[5] ^= 1
        for db in ("db1", "db2"):
            with open(os.path.join(crc, db, "kis_1"), "wb") as f:
                f.write(data)
        errors, _, _ = kpim_check.check(crc)
        assert any("wrong CRC" in e for e in errors), errors

        differ = os.path.join(tmp, "differ")
        make_set(differ, segs)
        with open(os.path.join(differ, "db2", "kis_1"), "ab") as f:
            f.write(b"\0" * 36)
        errors, _, _ = kpim_check.check(differ)
        assert any("differ" in e for e in errors), errors

        rep = os.path.join(tmp, "repeat")
        make_set(rep, segs + segs[:1])
        errors, _, _ = kpim_check.check(rep)
        assert any("repeat" in e for e in errors), errors

        badset = os.path.join(tmp, "badset")
        make_set(badset, segs, b"xyz")
        errors, _, _ = kpim_check.check(badset)
        assert any("kpim" in e for e in errors), errors

        missing = os.path.join(tmp, "missing")
        os.makedirs(missing)
        errors, _, _ = kpim_check.check(missing)
        assert len(errors) == 3, errors
    finally:
        shutil.rmtree(tmp)
    print("kpim_check tests passed")


if __name__ == "__main__":
    main()
