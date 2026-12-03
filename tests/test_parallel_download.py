# This file is part of lsst-resources.
#
# Developed for the LSST Data Management System.
# This product includes software developed by the LSST Project
# (https://www.lsst.org).
# See the COPYRIGHT file at the top-level directory of this distribution
# for details of code ownership.
#
# Use of this source code is governed by a 3-clause BSD-style
# license that can be found in the LICENSE file.

import os
import threading
import time
import unittest
import unittest.mock
from collections.abc import Iterator

from lsst.resources._parallel_download import RangeNotHonoredError, download_ranges, split_ranges
from lsst.resources.utils import makeTestTempDir, removeTestTempDir

TESTDIR = os.path.abspath(os.path.dirname(__file__))

BODY = bytes(range(64))
RANGES = [range(0, 16), range(16, 32), range(32, 48), range(48, 64)]


def _chunks(byte_range: range, chunk_size: int = 3) -> Iterator[bytes]:
    """Yield the bytes of ``BODY`` at ``byte_range`` in small chunks."""
    for start in range(byte_range.start, byte_range.stop, chunk_size):
        yield BODY[start : min(start + chunk_size, byte_range.stop)]


class ParallelDownloadTestCase(unittest.TestCase):
    """Tests for the scheme-neutral parallel range download driver."""

    def setUp(self) -> None:
        self.tmpdir = makeTestTempDir(TESTDIR)
        self.path = os.path.join(self.tmpdir, "out.dat")

    def tearDown(self) -> None:
        removeTestTempDir(self.tmpdir)

    def test_split_ranges(self) -> None:
        self.assertEqual(split_ranges(10, 3), [range(0, 3), range(3, 6), range(6, 10)])
        self.assertEqual(split_ranges(16, 1), [range(0, 16)])
        self.assertEqual(split_ranges(3, 8), [range(0, 1), range(1, 2), range(2, 3)])

    def test_assembles_file(self) -> None:
        calls: list[range] = []

        def fetch(byte_range: range) -> Iterator[bytes]:
            calls.append(byte_range)
            yield from _chunks(byte_range)

        download_ranges(self.path, len(BODY), RANGES, fetch)

        with open(self.path, "rb") as fd:
            self.assertEqual(fd.read(), BODY)
        self.assertEqual(set(calls), set(RANGES))

    def test_file_mode_matches_open(self) -> None:
        # The downloaded file must get the same permissions as a file
        # created with open(), not be executable.
        reference = os.path.join(self.tmpdir, "reference.dat")
        with open(reference, "wb"):
            pass
        download_ranges(self.path, len(BODY), RANGES, _chunks)
        self.assertEqual(os.stat(self.path).st_mode, os.stat(reference).st_mode)

    def test_short_write_is_completed(self) -> None:
        # os.pwrite may write fewer bytes than requested (e.g. as a disk
        # fills); the rest of the chunk must still be written.
        real_pwrite = os.pwrite

        def short_pwrite(fd: int, data: bytes, offset: int) -> int:
            return real_pwrite(fd, bytes(data[:1]), offset)

        with unittest.mock.patch("os.pwrite", side_effect=short_pwrite):
            download_ranges(self.path, len(BODY), RANGES, _chunks)
        with open(self.path, "rb") as fd:
            self.assertEqual(fd.read(), BODY)

    def test_failed_write_raises(self) -> None:
        # A write that makes no progress must not leave a zero-filled hole.
        with unittest.mock.patch("os.pwrite", return_value=0):
            with self.assertRaises(OSError):
                download_ranges(self.path, len(BODY), RANGES, _chunks)

    def test_uneven_ranges(self) -> None:
        # Ranges need not be equal: a small first range followed by the
        # rest split into larger ones.
        ranges = [range(0, 4), range(4, 24), range(24, 44), range(44, 64)]
        calls: list[range] = []

        def fetch(byte_range: range) -> Iterator[bytes]:
            calls.append(byte_range)
            yield from _chunks(byte_range)

        download_ranges(self.path, len(BODY), ranges, fetch)
        with open(self.path, "rb") as fd:
            self.assertEqual(fd.read(), BODY)
        # range objects are not orderable.
        self.assertEqual(sorted(calls, key=lambda r: r.start), ranges)

    def test_short_range_raises(self) -> None:
        def fetch(byte_range: range) -> Iterator[bytes]:
            if byte_range.start == 16:
                byte_range = range(byte_range.start, byte_range.stop - 1)
            yield from _chunks(byte_range)

        with self.assertRaises(ValueError):
            download_ranges(self.path, len(BODY), RANGES, fetch)

    def test_long_range_raises(self) -> None:
        def fetch(byte_range: range) -> Iterator[bytes]:
            yield from _chunks(byte_range)
            if byte_range.start == 16:
                yield b"x"

        with self.assertRaises(ValueError):
            download_ranges(self.path, len(BODY), RANGES, fetch)

    def _slow_fetch(self, fail_start: int | None = None):
        """Return a fetcher that yields one byte at a time slowly, and
        counters recording how far each range got and how many are still
        running.
        """
        state = {"active": 0, "completed": 0}
        lock = threading.Lock()

        def fetch(byte_range: range) -> Iterator[bytes]:
            if byte_range.start == fail_start:
                raise OSError("connection reset")
            with lock:
                state["active"] += 1
            try:
                for start in byte_range:
                    time.sleep(0.02)
                    yield BODY[start : start + 1]
                with lock:
                    state["completed"] += 1
            finally:
                with lock:
                    state["active"] -= 1

        return fetch, state

    def test_error_stops_other_ranges(self) -> None:
        # A failed range stops the others early instead of letting them
        # download to the end, and no range is still running on return.
        fetch, state = self._slow_fetch(fail_start=16)
        with self.assertRaises(OSError):
            download_ranges(self.path, len(BODY), RANGES, fetch)
        self.assertEqual(state["active"], 0)
        self.assertEqual(state["completed"], 0)

    def test_interrupt_stops_ranges(self) -> None:
        # An interrupt in the calling thread (e.g. Ctrl-C) stops all ranges
        # promptly and propagates.
        fetch, state = self._slow_fetch()
        with unittest.mock.patch(
            "lsst.resources._parallel_download.concurrent.futures.as_completed",
            side_effect=KeyboardInterrupt,
        ):
            with self.assertRaises(KeyboardInterrupt):
                download_ranges(self.path, len(BODY), RANGES, fetch)
        self.assertEqual(state["active"], 0)
        self.assertEqual(state["completed"], 0)

    def test_range_not_honored_propagates(self) -> None:
        def fetch(byte_range: range) -> Iterator[bytes]:
            if byte_range.start == 0:
                raise RangeNotHonoredError("server ignored Range")
            yield from _chunks(byte_range)

        with self.assertRaises(RangeNotHonoredError):
            download_ranges(self.path, len(BODY), RANGES, fetch)


if __name__ == "__main__":
    unittest.main()
