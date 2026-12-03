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

"""Download a single file as parallel byte ranges.

This module is shared by URI schemes that can fetch a resource in byte
ranges. It holds nothing specific to any HTTP library: each scheme supplies a
function that returns the bytes of one range, and this module splits the file,
runs the requests in parallel, and assembles the result.
"""

from __future__ import annotations

__all__ = ("FetchRange", "RangeNotHonoredError", "download_ranges", "split_ranges")

import concurrent.futures
import os
import threading
from collections.abc import Callable, Iterable, Sequence

FetchRange = Callable[[range], Iterable[bytes]]
"""Return the bytes at the offsets of a `range` (whose step is always 1), in
order.
"""


class _StoppedError(Exception):
    """Raised inside a worker that stopped because another range failed."""


class RangeNotHonoredError(Exception):
    """Raised by a range fetcher when the server returned the whole resource
    instead of the requested range.

    Callers catch this to fall back to a single-stream download.
    """


def split_ranges(size: int, n: int) -> list[range]:
    """Split ``size`` bytes into ``n`` contiguous byte ranges.

    Parameters
    ----------
    size : `int`
        Total number of bytes. Must be positive.
    n : `int`
        Requested number of ranges. Reduced to ``size`` if larger.

    Returns
    -------
    ranges : `list` [ `range` ]
        Byte offsets of each range, with a step of 1. All ranges have the
        same length except the last, which also takes the remainder.
    """
    n = min(n, size)
    part = size // n
    ranges = [range(i * part, (i + 1) * part) for i in range(n)]
    ranges[-1] = range(ranges[-1].start, size)
    return ranges


def _pwrite_all(fd: int, data: bytes, offset: int) -> None:
    """Write all of ``data`` to ``fd`` at ``offset``.

    `os.pwrite` can write fewer bytes than requested (for example when the
    disk fills), and the file has already been extended to its full size, so
    any bytes not written would silently read back as zeros.
    """
    view = memoryview(data)
    while view:
        written = os.pwrite(fd, view, offset)
        if written <= 0:
            raise OSError(f"Unable to write to local file at offset {offset}")
        view = view[written:]
        offset += written


def _write_range(fd: int, byte_range: range, fetch_range: FetchRange, stop: threading.Event) -> None:
    """Write one fetched range into ``fd`` at its offset and check its
    length, stopping early once ``stop`` is set.
    """
    offset = byte_range.start
    chunks = iter(fetch_range(byte_range))
    try:
        for chunk in chunks:
            if stop.is_set():
                raise _StoppedError()
            _pwrite_all(fd, chunk, offset)
            offset += len(chunk)
    finally:
        # Release the fetcher's resources (e.g. an open response) promptly.
        if (close := getattr(chunks, "close", None)) is not None:
            close()
    received = offset - byte_range.start
    if received != len(byte_range):
        raise ValueError(f"Fetching bytes {byte_range} returned {received} bytes, expected {len(byte_range)}")


def download_ranges(path: str, size: int, ranges: Sequence[range], fetch_range: FetchRange) -> None:
    """Download ``size`` bytes into ``path`` using parallel range requests.

    Parameters
    ----------
    path : `str`
        Local file to write. Created if needed and truncated to ``size``.
    size : `int`
        Total size of the resource in bytes. Must be positive.
    ranges : `~collections.abc.Sequence` [ `range` ]
        Byte ranges, each with a step of 1, together covering ``size`` bytes.
        Each is fetched by its own thread. `split_ranges` makes equal ones.
    fetch_range : `FetchRange`
        Function returning the bytes of one range. Called concurrently from
        several threads.

    Raises
    ------
    ValueError
        Raised if a range did not return exactly the requested number of
        bytes.
    RangeNotHonoredError
        Propagated from ``fetch_range`` so the caller can fall back to a
        single-stream download.

    Notes
    -----
    When a range fails, or the calling thread is interrupted, the other
    ranges stop at their next chunk. All threads have finished before this
    function returns or raises, so none is still writing to ``path``.
    """
    # Same permissions as open(path, "wb"); os.open defaults to 0o777.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o666)
    try:
        os.ftruncate(fd, size)
        first_error: BaseException | None = None
        stop = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(ranges)) as executor:
            futures = [
                executor.submit(_write_range, fd, byte_range, fetch_range, stop) for byte_range in ranges
            ]
            try:
                for future in concurrent.futures.as_completed(futures):
                    error = future.exception()
                    if error is not None and not isinstance(error, _StoppedError) and first_error is None:
                        first_error = error
                        stop.set()
            except BaseException:
                # Interrupted while waiting; stop the workers before the
                # executor waits for them on exit.
                stop.set()
                raise
        if first_error is not None:
            raise first_error
    finally:
        os.close(fd)
