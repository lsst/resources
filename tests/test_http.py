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

import hashlib
import io
import math
import os.path
import pickle
import random
import re
import shutil
import socket
import ssl
import stat
import string
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
import warnings
from collections.abc import Callable
from datetime import UTC
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from typing import cast

try:
    from cheroot import wsgi
    from wsgidav.wsgidav_app import WsgiDAVApp
except ImportError:
    WsgiDAVApp = None

import requests
import responses
import responses.matchers

import lsst.resources
from lsst.resources import ResourceInfo, ResourcePath
from lsst.resources._resourceHandles._httpResourceHandle import (
    HttpReadResourceHandle,
    parse_content_range_header,
)
from lsst.resources.http import (
    BearerTokenAuth,
    HttpResourcePath,
    HttpResourcePathConfig,
    SessionStore,
    _get_dav_and_server_headers,
    _IdleLimitedConnectionPool,
    _is_protected,
    _TLSHTTPAdapter,
)
from lsst.resources.tests import GenericReadWriteTestCase, GenericTestCase
from lsst.resources.utils import _get_num_workers, makeTestTempDir, removeTestTempDir

TESTDIR = os.path.abspath(os.path.dirname(__file__))


def _range_server(body, *, first=None, ranged=None):
    """Return a `responses` callback serving ``body`` with Range support.

    Parameters
    ----------
    body : `bytes`
        Content of the resource.
    first : `tuple`, optional
        Reply to the ranged request starting at byte 0, instead of the
        default.
    ranged : `~collections.abc.Callable`, optional
        Called with ``(first, last)`` for every other ranged request. A
        returned tuple is used as the reply; `None` selects the default.
    """

    def serve(request):
        byte_range = request.headers.get("Range")
        if byte_range is None:
            return (200, {"Accept-Ranges": "bytes"}, body)
        start, end = re.fullmatch(r"bytes=(\d+)-(\d*)", byte_range).groups()
        lo = int(start)
        hi = int(end) if end else len(body) - 1
        if lo == 0 and first is not None:
            return first
        if lo != 0 and ranged is not None:
            reply = ranged(lo, hi)
            if reply is not None:
                return reply
        if lo >= len(body):
            return (416, {"Accept-Ranges": "bytes", "Content-Range": f"bytes */{len(body)}"}, b"")
        hi = min(hi, len(body) - 1)
        return (
            206,
            {"Accept-Ranges": "bytes", "Content-Range": f"bytes {lo}-{hi}/{len(body)}"},
            body[lo : hi + 1],
        )

    return serve


class GenericHttpTestCase(GenericTestCase, unittest.TestCase):
    """Generic tests of http URIs."""

    scheme = "http"
    netloc = "server.example"

    def test_root_uri(self):
        self.assertEqual(ResourcePath("http://server.com").root_uri(), ResourcePath("http://server.com/"))
        self.assertEqual(
            ResourcePath("http://user:password@server.com:3000/").root_uri(),
            ResourcePath("http://user:password@server.com:3000/"),
        )
        self.assertEqual(
            ResourcePath("http://user:password@server.com:3000/some/path").root_uri(),
            ResourcePath("http://user:password@server.com:3000/"),
        )
        self.assertEqual(
            ResourcePath("http://user:password@server.com:3000/some/path#fragment").root_uri(),
            ResourcePath("http://user:password@server.com:3000/"),
        )
        self.assertEqual(
            ResourcePath("http://user:password@server.com:3000/some/path?param=value").root_uri(),
            ResourcePath("http://user:password@server.com:3000/"),
        )
        self.assertEqual(
            ResourcePath("http://user:password@server.com:3000/some/path;parameters").root_uri(),
            ResourcePath("http://user:password@server.com:3000/"),
        )

    @responses.activate
    def test_extra_headers(self):
        url = "http://test.example/something.txt"
        path = HttpResourcePath.create_http_resource_path(
            url, extra_headers={"Authorization": "Bearer my-token"}
        )

        self.assertEqual(str(path), "http://test.example/something.txt")
        self.assertEqual(path._extra_headers, {"Authorization": "Bearer my-token"})

        # Make sure that headers are added to requests.
        responses.add(
            responses.GET,
            url,
            b"test",
            match=[responses.matchers.header_matcher({"Authorization": "Bearer my-token"})],
        )
        self.assertEqual(path.read(), b"test")

        # Make sure that headers are added to fsspec.
        # This triggers logic for "webdav" vs "not-webdav" that does an OPTIONS
        # request, so we need to check that too.
        responses.add(
            responses.OPTIONS,
            "http://test.example/",
            match=[responses.matchers.header_matcher({"Authorization": "Bearer my-token"})],
        )
        fs, _ = path.to_fsspec()
        self.assertEqual(fs.client_kwargs.get("headers"), {"Authorization": "Bearer my-token"})

        # Extra headers should be preserved through pickle, to ensure that
        # `mtransfer` and similar methods work in multi-process mode.
        dump = pickle.dumps(path)
        restored = pickle.loads(dump)
        self.assertEqual(restored._extra_headers, {"Authorization": "Bearer my-token"})

        # Extra headers should be preserved when making a modified copy of the
        # ResourcePath using replace() or the ResourcePath constructor.
        replacement = path.replace(forceDirectory=True)
        self.assertEqual(replacement._extra_headers, {"Authorization": "Bearer my-token"})
        copy = ResourcePath(path, forceDirectory=True)
        self.assertEqual(copy._extra_headers, {"Authorization": "Bearer my-token"})

    @responses.activate
    def test_get_info(self):
        _get_dav_and_server_headers.cache_clear()
        url = "http://test.example/something.txt"
        responses.add(responses.OPTIONS, "http://test.example/", status=200)
        responses.add(
            responses.HEAD,
            url,
            status=200,
            headers={
                "Content-Length": "123",
                "Last-Modified": "Wed, 12 Mar 2025 10:11:13 GMT",
                "Digest": "md5=rL0Y20zC+Fzt72VPzMSk2A==, sha-256=def456",
            },
        )

        info = ResourcePath(url).get_info()
        self.assertIsInstance(info, ResourceInfo)
        self.assertTrue(info.is_file)
        self.assertEqual(info.size, 123)
        self.assertEqual(info.last_modified.tzinfo, UTC)
        self.assertEqual(info.last_modified.year, 2025)
        self.assertEqual(info.checksums, {"md5": "rL0Y20zC+Fzt72VPzMSk2A==", "sha-256": "def456"})
        self.assertEqual(len(responses.calls), 2)

    @responses.activate
    def test_open_presigned_s3_url_uses_range_requests(self):
        """Opening a presigned S3 URL must read byte ranges on demand rather
        than downloading the whole object.
        """
        _get_dav_and_server_headers.cache_clear()
        responses.add(responses.OPTIONS, "http://s3.test/", status=200)

        body = b"0123456789abcdef"
        url = "http://s3.test/big.dat?AWSAccessKeyId=key&Signature=sig&Expires=1000"

        def serve_range(request):
            # A presigned URL is signed for GET only, so the HEAD used to probe
            # for range support is emulated with a one-byte ranged GET. Such a
            # request is answered with 206, never 200.
            byte_range = request.headers.get("Range")
            if byte_range is None:
                return (200, {"Accept-Ranges": "bytes"}, body)
            # An open-ended range such as "bytes=4-" runs to the end of body.
            start, end = re.fullmatch(r"bytes=(\d+)-(\d*)", byte_range).groups()
            first = int(start)
            if first >= len(body):
                return (416, {"Accept-Ranges": "bytes"}, b"")
            last = int(end) if end else len(body) - 1
            chunk = body[first : last + 1]
            return (
                206,
                {
                    "Accept-Ranges": "bytes",
                    "Content-Range": f"bytes {first}-{first + len(chunk) - 1}/{len(body)}",
                },
                chunk,
            )

        responses.add_callback(responses.GET, url, callback=serve_range)

        with ResourcePath(url).open("rb") as handle:
            self.assertIsInstance(handle, HttpReadResourceHandle)
            handle.seek(-4, io.SEEK_END)
            self.assertEqual(handle.read(), b"cdef")

        gets = [call.request for call in responses.calls if call.request.method == "GET"]
        self.assertTrue(gets)
        for request in gets:
            self.assertIn("Range", request.headers)

    @responses.activate
    def test_open_presigned_s3_url_reuses_probed_size(self):
        """The one-byte GET used to probe for range support already reports the
        total size, so the handle must not ask the server for it again.
        """
        _get_dav_and_server_headers.cache_clear()
        responses.add(responses.OPTIONS, "http://s3.test/", status=200)

        body = b"0123456789abcdef"
        url = "http://s3.test/big.dat?AWSAccessKeyId=key&Signature=sig&Expires=1000"

        def serve_range(request):
            byte_range = request.headers.get("Range")
            if byte_range is None:
                return (200, {"Accept-Ranges": "bytes"}, body)
            start, end = re.fullmatch(r"bytes=(\d+)-(\d*)", byte_range).groups()
            first = int(start)
            last = int(end) if end else len(body) - 1
            chunk = body[first : last + 1]
            return (
                206,
                {
                    "Accept-Ranges": "bytes",
                    "Content-Range": f"bytes {first}-{first + len(chunk) - 1}/{len(body)}",
                },
                chunk,
            )

        responses.add_callback(responses.GET, url, callback=serve_range)

        with ResourcePath(url).open("rb") as handle:
            handle.seek(-4, io.SEEK_END)
            self.assertEqual(handle.read(), b"cdef")

        probes = [
            call.request
            for call in responses.calls
            if call.request.method == "GET" and call.request.headers.get("Range") == "bytes=0-0"
        ]
        self.assertEqual(len(probes), 1)

    @responses.activate
    def test_range_read_backend_caching_and_fallback(self):
        """Range reads should cache non-dCache redirected back-end URLs with
        If-Match when an ETag is provided, fall back to the front-end URL if
        the cached back-end URL fails, and never cache redirects for dCache.
        """
        _get_dav_and_server_headers.cache_clear()
        fe_root = "http://webdav.test/"
        fe_url = "http://webdav.test/file.dat"
        be_url_1 = "http://storage1.test/file.dat?token=1"
        be_url_2 = "http://storage2.test/file.dat?token=2"
        body = b"0123456789abcdef"

        responses.add(
            responses.OPTIONS,
            fe_root,
            status=200,
            headers={"DAV": "1, 2", "Server": "XrootD/v5.7.1"},
        )
        responses.add(
            responses.HEAD,
            fe_url,
            status=200,
            headers={"Accept-Ranges": "bytes", "Content-Length": str(len(body))},
        )
        # First range read redirects from FE to BE1 and returns an ETag.
        responses.add(
            responses.GET,
            fe_url,
            status=307,
            headers={"Location": be_url_1},
        )
        responses.add(
            responses.GET,
            be_url_1,
            status=206,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Range": f"bytes 0-3/{len(body)}",
                "ETag": '"etag-v1"',
            },
            body=body[0:4],
        )
        # Second range read goes directly to BE1 with If-Match.
        responses.add(
            responses.GET,
            be_url_1,
            status=206,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Range": f"bytes 4-7/{len(body)}",
                "ETag": '"etag-v1"',
            },
            body=body[4:8],
            match=[responses.matchers.header_matcher({"If-Match": '"etag-v1"'})],
        )
        # Third range read against BE1 fails with 410 Gone (non-2xx/non-416),
        # triggering fallback to FE -> redirect to BE2 with a weak ETag.
        responses.add(responses.GET, be_url_1, status=410)
        responses.add(
            responses.GET,
            fe_url,
            status=307,
            headers={"Location": be_url_2},
        )
        responses.add(
            responses.GET,
            be_url_2,
            status=206,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Range": f"bytes 8-11/{len(body)}",
                "ETag": 'W/"weak-etag"',
            },
            body=body[8:12],
        )
        # Fourth range read goes directly to BE2 without If-Match because weak
        # ETags fail strong comparison and must not be cached.
        responses.add(
            responses.GET,
            be_url_2,
            status=206,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Range": f"bytes 12-15/{len(body)}",
            },
            body=body[12:16],
        )
        # Fifth range read past EOF receives 416 without triggering fallback.
        responses.add(responses.GET, be_url_2, status=416)

        rpath = ResourcePath(fe_url)
        with self.assertLogs("lsst.resources.http", level="DEBUG") as cm:
            with rpath.open("rb") as handle:
                self.assertEqual(handle.read(4), b"0123")
                self.assertEqual(handle.read(4), b"4567")
                self.assertEqual(handle.read(4), b"89ab")
                self.assertEqual(handle.read(4), b"cdef")
                handle.seek(len(body))
                self.assertEqual(handle.read(4), b"")

        # Ensure debug log messages log the front-end URL and do not leak
        # back-end redirect query tokens.
        for msg in cm.output:
            self.assertNotIn("token=1", msg)
            self.assertNotIn("token=2", msg)

        gets = [call.request for call in responses.calls if call.request.method == "GET"]
        self.assertEqual(
            [req.url for req in gets],
            [fe_url, be_url_1, be_url_1, be_url_1, fe_url, be_url_2, be_url_2, be_url_2],
        )
        self.assertEqual(gets[2].headers.get("If-Match"), '"etag-v1"')
        self.assertNotIn("If-Match", gets[6].headers)

        # Verify non-redirecting plain HTTP range reads do not evaluate
        # uri.server or issue an extra OPTIONS probe during read().
        plain_url = "http://plain.test/data.bin"
        responses.add(
            responses.GET,
            plain_url,
            status=206,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Range": f"bytes 0-3/{len(body)}",
            },
            body=body[0:4],
        )
        plain_path = ResourcePath(plain_url)
        assert isinstance(plain_path, HttpResourcePath)
        with unittest.mock.patch.object(
            HttpResourcePath, "server", new_callable=unittest.mock.PropertyMock
        ) as mock_server:
            mock_server.side_effect = AssertionError("server property should not be accessed")
            plain_handle = HttpReadResourceHandle(
                "rb", lsst.resources.http.log, plain_path, timeout=(10.0, 10.0), size=len(body)
            )
            self.assertEqual(plain_handle.read(4), b"0123")

        # Verify dCache servers do not cache the redirected back-end URL.
        _get_dav_and_server_headers.cache_clear()
        dcache_root = "http://dcache.test/"
        dcache_url = "http://dcache.test/file.dat"
        dcache_pool = "http://pool1.dcache.test/file.dat"
        responses.add(
            responses.OPTIONS,
            dcache_root,
            status=200,
            headers={"DAV": "1, 2", "Server": "dCache/9.2.4"},
        )
        responses.add(
            responses.HEAD,
            dcache_url,
            status=200,
            headers={"Accept-Ranges": "bytes", "Content-Length": str(len(body))},
        )
        for start, end in ((0, 4), (4, 8)):
            responses.add(
                responses.GET,
                dcache_url,
                status=307,
                headers={"Location": dcache_pool},
            )
            responses.add(
                responses.GET,
                dcache_pool,
                status=206,
                headers={
                    "Accept-Ranges": "bytes",
                    "Content-Range": f"bytes {start}-{end - 1}/{len(body)}",
                },
                body=body[start:end],
            )

        dcache_path = ResourcePath(dcache_url)
        with dcache_path.open("rb") as handle:
            self.assertEqual(handle.read(4), b"0123")
            self.assertEqual(handle.read(4), b"4567")


class HttpReadWriteWebdavTestCase(GenericReadWriteTestCase, unittest.TestCase):
    """Test with a real webDAV server, as opposed to mocking responses."""

    scheme = "http"
    local_files_to_remove: list[str] = []

    @classmethod
    def setUpClass(cls):
        cls.webdav_tmpdir = tempfile.mkdtemp(prefix="webdav-server-test-")
        cls.server_thread = None

        # Disable warnings about socket connections left open. We purposedly
        # keep network connections to the remote server open and have no
        # means through the API exposed by Requests of actually close the
        # underlyng sockets to make tests pass without warning.
        warnings.filterwarnings(action="ignore", message=r"unclosed.*socket", category=ResourceWarning)

        # Should we test against a running server?
        #
        # This is convenient for testing against real servers in the
        # developer environment by initializing the environment variable
        # LSST_RESOURCES_HTTP_TEST_SERVER_URL with the URL of the server, e.g.
        #    https://dav.example.org:1234/path/to/top/dir
        if (test_endpoint := os.getenv("LSST_RESOURCES_HTTP_TEST_SERVER_URL")) is not None:
            # Run this test case against the specified server.
            uri = ResourcePath(test_endpoint)
            cls.scheme = uri.scheme
            cls.netloc = uri.netloc
            cls.base_path = uri.path
        elif WsgiDAVApp is not None:
            # WsgiDAVApp is available, launch a local server in its own
            # thread to expose a local temporary directory and run this
            # test case against it.
            cls.port_number = cls._get_port_number()
            cls.stop_webdav_server = False
            cls.server_thread = Thread(
                target=cls._serve_webdav,
                args=(cls, cls.webdav_tmpdir, cls.port_number, lambda: cls.stop_webdav_server),
                daemon=True,
            )
            cls.server_thread.start()

            # Wait for it to start
            time.sleep(1)

            # Initialize the server endpoint
            cls.netloc = f"127.0.0.1:{cls.port_number}"
        else:
            cls.skipTest(
                cls,
                "neither WsgiDAVApp is available nor a webDAV test endpoint is configured to test against",
            )

    @classmethod
    def tearDownClass(cls):
        # Stop the WsgiDAVApp server, if any
        if WsgiDAVApp is not None:
            # Shut down of the webdav server and wait for the thread to exit
            cls.stop_webdav_server = True
            if cls.server_thread is not None:
                cls.server_thread.join()

        # Remove local temporary files
        for file in cls.local_files_to_remove:
            if os.path.exists(file):
                os.remove(file)

        # Remove temp dir
        if cls.webdav_tmpdir:
            shutil.rmtree(cls.webdav_tmpdir, ignore_errors=True)

        # Reset the warnings filter.
        warnings.resetwarnings()

    def tearDown(self):
        if self.tmpdir:
            self.tmpdir.remove()

        # Clear sessions. Some sockets may be left open, because urllib3
        # doest not close in-flight connections.
        # See https://urllib3.readthedocs.io > API Reference >
        #    Pool Manager > clear()
        # I cannot add the full URL here because it is longer than 79
        # characters.
        self.tmpdir._clear_sessions()

        super().tearDown()

    def test_dav_file_handle(self):
        # Upload a new file with known contents.
        contents = "These are some \n bytes to read"
        remote_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(remote_file.write(data=contents, overwrite=True))

        # Test that the correct handle is returned.
        with remote_file.open("rb") as handle:
            self.assertIsInstance(handle, HttpReadResourceHandle)

        # Test reading byte ranges works
        with remote_file.open("rb") as handle:
            sub_contents = contents[:10]
            handle = cast(HttpReadResourceHandle, handle)
            result = handle.read(len(sub_contents)).decode()
            self.assertEqual(result, sub_contents)
            # Verify there is no internal buffer.
            self.assertIsNone(handle._completeBuffer)
            # Verify the position.
            self.assertEqual(handle.tell(), len(sub_contents))

            # Jump back to the beginning and test if reading the whole file
            # prompts the internal buffer to be read.
            handle.seek(0)
            self.assertEqual(handle.tell(), 0)
            result = handle.read().decode()
            self.assertIsNotNone(handle._completeBuffer)
            self.assertEqual(result, contents)

            # Check that flush works on read-only handle.
            handle.flush()

        # Verify reading as a string handle works as expected.
        with remote_file.open("r") as handle:
            self.assertIsInstance(handle, io.TextIOWrapper)

            handle = cast(io.TextIOWrapper, handle)
            self.assertIsInstance(handle.buffer, HttpReadResourceHandle)

            # Check if string methods work.
            result = handle.read()
            self.assertEqual(result, contents)

            # Check that flush works on read-only handle.
            handle.flush()

        # Verify that write modes invoke the default base method
        with remote_file.open("w") as handle:
            self.assertIsInstance(handle, io.StringIO)

    def test_dav_is_dav_enpoint(self):
        # Ensure the server is a webDAV endpoint
        self.assertTrue(self.tmpdir.is_webdav_endpoint)

    def test_dav_mkdir(self):
        # Check creation and deletion of an empty directory
        subdir = self.tmpdir.join(self._get_dir_name(), forceDirectory=True)
        self.assertIsNone(subdir.mkdir())
        self.assertTrue(subdir.exists())

        # Creating an existing remote directory must succeed
        self.assertIsNone(subdir.mkdir())

        # Deletion of an existing directory must succeed
        self.assertIsNone(subdir.remove())

        # Deletion of an non-existing directory must succeed
        subir_not_exists = self.tmpdir.join(self._get_dir_name(), forceDirectory=True)
        self.assertIsNone(subir_not_exists.remove())

        # Creation of a directory at a path where a file exists must raise
        file = self.tmpdir.join(self._get_file_name(), forceDirectory=False)
        file.write(data=None, overwrite=True)
        self.assertTrue(file.exists())

        existing_file = self.tmpdir.join(file.basename(), forceDirectory=True)
        with self.assertRaises(NotADirectoryError):
            self.assertIsNone(existing_file.mkdir())

    def test_dav_upload_download(self):
        # Test upload a randomly-generated file via write() with and without
        # overwrite
        local_file, file_size = self._generate_file()
        with open(local_file, "rb") as f:
            data = f.read()

        remote_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(remote_file.write(data, overwrite=True))
        self.assertTrue(remote_file.exists())
        self.assertEqual(remote_file.size(), file_size)

        # Write without overwrite must raise since target file exists
        with self.assertRaises(FileExistsError):
            remote_file.write(data, overwrite=False)

        # Download the file we just uploaded. Compute and compare a digest of
        # the uploaded and downloaded data and ensure they match
        downloaded_data = remote_file.read()
        self.assertEqual(len(downloaded_data), file_size)
        upload_digest = self._compute_digest(data)
        download_digest = self._compute_digest(downloaded_data)
        self.assertEqual(upload_digest, download_digest)
        os.remove(local_file)

    def test_dav_as_local(self):
        contents = str.encode("12345")
        remote_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(remote_file.write(data=contents, overwrite=True))

        with remote_file._as_local() as local_uri:
            self.assertTrue(local_uri.isTemporary)
            self.assertTrue(os.path.exists(local_uri.ospath))
            self.assertTrue(os.stat(local_uri.ospath).st_size, len(contents))
            self.assertEqual(local_uri.read(), contents)
        self.assertFalse(local_uri.exists())

    def test_dav_size(self):
        # Size of a non-existent file must raise.
        remote_file = self.tmpdir.join(self._get_file_name())
        with self.assertRaises(FileNotFoundError):
            remote_file.size()

        # Retrieving the size of a remote directory using a file-like path must
        # raise
        remote_dir = self.tmpdir.join(self._get_dir_name(), forceDirectory=True)
        self.assertIsNone(remote_dir.mkdir())
        self.assertTrue(remote_dir.exists())

        dir_as_file = ResourcePath(remote_dir.geturl().rstrip("/"), forceDirectory=False)
        with self.assertRaises(IsADirectoryError):
            dir_as_file.size()

    def test_dav_upload_creates_dir(self):
        # Uploading a file to a non existing directory must ensure its
        # parent directories are automatically created and upload succeeds
        non_existing_dir = self.tmpdir.join(self._get_dir_name(), forceDirectory=True)
        non_existing_dir = non_existing_dir.join(self._get_dir_name(), forceDirectory=True)
        non_existing_dir = non_existing_dir.join(self._get_dir_name(), forceDirectory=True)
        remote_file = non_existing_dir.join(self._get_file_name())

        local_file, file_size = self._generate_file()
        with open(local_file, "rb") as f:
            data = f.read()
        self.assertIsNone(remote_file.write(data, overwrite=True))

        self.assertTrue(remote_file.exists())
        self.assertEqual(remote_file.size(), file_size)
        self.assertTrue(remote_file.parent().exists())

        downloaded_data = remote_file.read()
        upload_digest = self._compute_digest(data)
        download_digest = self._compute_digest(downloaded_data)
        self.assertEqual(upload_digest, download_digest)
        os.remove(local_file)

    def test_dav_transfer_from(self):
        # Transfer from local file via "copy", with and without overwrite
        remote_file = self.tmpdir.join(self._get_file_name())
        local_file, _ = self._generate_file()
        source_file = ResourcePath(local_file)
        self.assertIsNone(remote_file.transfer_from(source_file, transfer="copy", overwrite=True))
        self.assertTrue(remote_file.exists())
        self.assertEqual(remote_file.size(), source_file.size())
        with self.assertRaises(FileExistsError):
            remote_file.transfer_from(ResourcePath(local_file), transfer="copy", overwrite=False)

        # Transfer from remote file via "copy", with and without overwrite
        source_file = remote_file
        target_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(target_file.transfer_from(source_file, transfer="copy", overwrite=True))
        self.assertTrue(target_file.exists())
        self.assertEqual(target_file.size(), source_file.size())

        # Transfer without overwrite must raise since target resource exists
        with self.assertRaises(FileExistsError):
            target_file.transfer_from(source_file, transfer="copy", overwrite=False)

        # Test transfer from local file via "move", with and without overwrite
        source_file = ResourcePath(local_file)
        source_size = source_file.size()
        target_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(target_file.transfer_from(source_file, transfer="move", overwrite=True))
        self.assertTrue(target_file.exists())
        self.assertEqual(target_file.size(), source_size)
        self.assertFalse(source_file.exists())

        # Test transfer without overwrite must raise since target resource
        # exists
        local_file, file_size = self._generate_file()
        with self.assertRaises(FileExistsError):
            source_file = ResourcePath(local_file)
            target_file.transfer_from(source_file, transfer="move", overwrite=False)

        # Test transfer from remote file via "move" with and without overwrite
        # must succeed
        source_file = target_file
        source_size = source_file.size()
        target_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(target_file.transfer_from(source_file, transfer="move", overwrite=True))
        self.assertTrue(target_file.exists())
        self.assertEqual(target_file.size(), source_size)
        self.assertFalse(source_file.exists())

        # Transfer without overwrite must raise since target resource exists
        with self.assertRaises(FileExistsError):
            source_file = ResourcePath(local_file)
            target_file.transfer_from(source_file, transfer="move", overwrite=False)

    def test_dav_handle(self):
        # Resource handle must succeed
        target_file = self.tmpdir.join(self._get_file_name())
        data = "abcdefghi"
        self.assertIsNone(target_file.write(data, overwrite=True))
        with target_file.open("rb") as handle:
            handle.seek(1)
            self.assertEqual(handle.read(4).decode("utf-8"), data[1:5])

    def test_dav_delete(self):
        # Deletion of an existing remote file must succeed
        local_file, file_size = self._generate_file()
        with open(local_file, "rb") as f:
            data = f.read()

        remote_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(remote_file.write(data, overwrite=True))
        self.assertTrue(remote_file.exists())
        self.assertEqual(remote_file.size(), file_size)
        self.assertIsNone(remote_file.remove())
        os.remove(local_file)

        # Deletion of a non-existing remote file must succeed
        non_existing_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(non_existing_file.remove())

        # Deletion of a non-empty remote directory must succeed
        subdir = self.tmpdir.join(self._get_dir_name(), forceDirectory=True)
        self.assertIsNone(subdir.mkdir())
        self.assertTrue(subdir.exists())
        local_file, _ = self._generate_file()
        source_file = ResourcePath(local_file)
        target_file = self.tmpdir.join(self._get_file_name(), forceDirectory=True)
        self.assertIsNone(target_file.transfer_from(source_file, transfer="copy", overwrite=True))
        self.assertIsNone(subdir.remove())
        self.assertFalse(subdir.exists())
        os.remove(local_file)

    def test_dav_to_fsspec(self):
        # Upload a randomly-generated file via write() with overwrite.
        local_file, file_size = self._generate_file()
        with open(local_file, "rb") as f:
            data = f.read()

        remote_file = self.tmpdir.join(self._get_file_name())
        self.assertIsNone(remote_file.write(data, overwrite=True))
        self.assertTrue(remote_file.exists())
        self.assertEqual(remote_file.size(), file_size)
        remote_file_url = remote_file.geturl()

        # to_fsspec() may raise if that feature is not specifically
        # enabled in the environment and remote server is one of the
        # webDAV servers that support signing URLs.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            try:
                # Force reinitialization of the config from the environment
                HttpResourcePath._reload_config()
                fsys, url = ResourcePath(remote_file_url).to_fsspec()
                self.assertEqual(data, fsys.cat(url))
            except ImportError as e:
                self.assertTrue("disable" in str(e))

        # Ensure to_fsspec() works if that feature is enabled in the
        # environment.
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_ENABLE_FSSPEC": "true"}, clear=True):
            try:
                # Force reinitialization of the config from the environment.
                HttpResourcePath._reload_config()
                rpath = ResourcePath(remote_file_url)

                # Ensure that the contents of the remote file we just
                # uploaded is identical to the contents of that file when
                # retrieved via fsspec.open().
                fsys, url = rpath.to_fsspec()
                with fsys.open(url) as f:
                    self.assertEqual(data, f.read())

                # Ensure the contents is identical to the result of
                # fsspec.cat()
                self.assertEqual(data, fsys.cat(url))

                # Ensure that attempting to modify a remote via via fsspec
                # fails, since the returned URL is signed for download only.
                # fsspec.rm() raises NotImplementedError if it cannot remove
                # the remote file.
                if rpath.server_signs_urls:
                    with self.assertRaises(NotImplementedError):
                        fsys, url = rpath.to_fsspec()
                        fsys.rm(url)
            except NotImplementedError as e:
                # to_fsspec() must succeed if remote server knows how to
                # sign URLs
                if rpath.server_signs_urls:
                    raise e

        # Force reinitialization of the config from the environment and
        # clean up local file.
        HttpResourcePath._reload_config()
        os.remove(local_file)

    @responses.activate
    def test_is_webdav_endpoint(self):
        davEndpoint = "http://www.lsstwithwebdav.org"
        responses.add(responses.OPTIONS, davEndpoint, status=200, headers={"DAV": "1,2,3"})
        self.assertTrue(ResourcePath(davEndpoint).is_webdav_endpoint)

        plainHttpEndpoint = "http://www.lsstwithoutwebdav.org"
        responses.add(responses.OPTIONS, plainHttpEndpoint, status=200)
        self.assertFalse(ResourcePath(plainHttpEndpoint).is_webdav_endpoint)

        notWebdavEndpoint = "http://www.notwebdav.org"
        responses.add(responses.OPTIONS, notWebdavEndpoint, status=403)
        self.assertFalse(ResourcePath(notWebdavEndpoint).is_webdav_endpoint)

    @responses.activate
    def test_plain_http_url_signing(self):
        # As in test_is_webdav_endpoint above, configure a URL to appear as a
        # non-webdav HTTP server.
        plainHttpEndpoint = "http://nonwebdav.test"
        responses.add(responses.OPTIONS, plainHttpEndpoint, status=200)

        # Plain HTTP URLs are already readable without authentication, so
        # generating a pre-signed URL is a no-op.
        path = ResourcePath("http://nonwebdav.test/file#frag")
        self.assertEqual(
            path.generate_presigned_get_url(expiration_time_seconds=300), "http://nonwebdav.test/file#frag"
        )

        # Writing to an arbitrary plain HTTP URL is unlikely to work, so we
        # don't generate put URLs.
        with self.assertRaises(NotImplementedError):
            path.generate_presigned_put_url(expiration_time_seconds=300)

    @responses.activate
    def test_server_identity(self):
        server = "MyServer/v1.2.3"
        endpointWithServer = "http://www.lsstwithserverheader.org"
        responses.add(responses.OPTIONS, endpointWithServer, status=200, headers={"Server": server})
        self.assertEqual(ResourcePath(endpointWithServer).server, "myserver")

        endpointWithoutServer = "http://www.lsstwithoutserverheader.org"
        responses.add(responses.OPTIONS, endpointWithoutServer, status=200)
        self.assertIsNone(ResourcePath(endpointWithoutServer).server)

    @classmethod
    def _get_port_number(cls) -> int:
        """Return a port number the webDAV server can use to listen to."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        s.close()
        return port

    def _serve_webdav(self, local_path: str, port: int, stop_webdav_server: Callable[[], bool]):
        """Start a local webDAV server, listening on http://localhost:port
        and exposing local_path.

        This server only runs when this test class is instantiated,
        and then shuts down. The server must be started is a separate thread.

        Parameters
        ----------
        port : `int`
            The port number on which the server should listen
        local_path : `str`
            Path to an existing local directory for the server to expose.
        stop_webdav_server : `Callable[[], bool]`
            Boolean function which returns True when the server should be
            stopped.
        """
        try:
            # Start the wsgi server in a separate thread
            config = {
                "host": "127.0.0.1",
                "port": port,
                "provider_mapping": {"/": local_path},
                "http_authenticator": {"domain_controller": None},
                "simple_dc": {"user_mapping": {"*": True}},
                "verbose": 0,
                "lock_storage": False,
                "dir_browser": {
                    "enable": False,
                    "ms_sharepoint_support": False,
                    "libre_office_support": False,
                    "response_trailer": False,
                    "davmount_links": False,
                },
            }
            server = wsgi.Server(wsgi_app=WsgiDAVApp(config), bind_addr=(config["host"], config["port"]))
            t = Thread(target=server.start, daemon=True)
            t.start()

            # Shut down the server when done: stop_webdav_server() returns
            # True when this test suite is being teared down
            while not stop_webdav_server():
                time.sleep(1)
        except KeyboardInterrupt:
            # Caught Ctrl-C, shut down the server
            pass
        finally:
            server.stop()
            t.join()

    @classmethod
    def _get_name(cls, prefix: str) -> str:
        alphabet = string.ascii_lowercase + string.digits
        return f"{prefix}-" + "".join(random.choices(alphabet, k=8))

    @classmethod
    def _get_dir_name(cls) -> str:
        """Return a randomly selected name for a file"""
        return cls._get_name(prefix="dir")

    @classmethod
    def _get_file_name(cls) -> str:
        """Return a randomly selected name for a file"""
        return cls._get_name(prefix="file")

    def _generate_file(self, remove_when_done=True) -> tuple[str, int]:
        """Create a local file of random size with random contents.

        Returns
        -------
        path : `str`
            Path to local temporary file. The caller is responsible for
            removing the file when appropriate.
        size : `int`
            Size of the generated file, in bytes.
        """
        megabyte = 1024 * 1024
        size = random.randint(2 * megabyte, 5 * megabyte)
        tmpfile, path = tempfile.mkstemp()
        self.assertEqual(os.write(tmpfile, os.urandom(size)), size)
        os.close(tmpfile)

        if remove_when_done:
            HttpReadWriteWebdavTestCase.local_files_to_remove.append(path)

        return path, size

    @classmethod
    def _compute_digest(cls, data: bytes) -> str:
        """Compute a SHA256 hash of data."""
        m = hashlib.sha256()
        m.update(data)
        return m.hexdigest()

    @classmethod
    def _is_server_running(cls, port: int) -> bool:
        """Return True if there is a server listening on local address
        127.0.0.1:<port>.
        """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.connect(("127.0.0.1", port))
                return True
            except ConnectionRefusedError:
                return False


class HttpParallelDownloadTestCase(unittest.TestCase):
    """Test downloading a file to local storage with parallel range
    requests.

    The threshold is patched to 16 bytes and the stream count to 4, so the
    first range is 4 bytes (threshold / streams).
    """

    url = "http://s3.test/big.dat?AWSAccessKeyId=key&Signature=sig&Expires=1000"
    body = bytes(range(64))

    def setUp(self):
        _get_dav_and_server_headers.cache_clear()
        self.tmpdir = makeTestTempDir(TESTDIR)
        self.addCleanup(removeTestTempDir, self.tmpdir)
        threshold = unittest.mock.patch.object(HttpResourcePathConfig, "PARALLEL_DOWNLOAD_THRESHOLD", 16)
        threshold.start()
        self.addCleanup(threshold.stop)
        self._use_config({"LSST_HTTP_DOWNLOAD_STREAMS": "4"})

    def _use_config(self, env):
        """Install a fresh configuration built from ``env``."""
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            config = HttpResourcePathConfig()
            # Properties are read lazily; read now while env is patched.
            config.download_streams
        patcher = unittest.mock.patch.object(HttpResourcePath, "_config", config)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _serve(self, body=None, **kwargs):
        responses.add(responses.OPTIONS, "http://s3.test/", status=200)
        body = self.body if body is None else body
        responses.add_callback(responses.GET, self.url, callback=_range_server(body, **kwargs))

    def _download(self, url=None, **kwargs):
        with ResourcePath(url or self.url).as_local(tmpdir=ResourcePath(self.tmpdir), **kwargs) as local:
            return local.read()

    @staticmethod
    def _gets():
        return [call.request for call in responses.calls if call.request.method == "GET"]

    def _ranges(self):
        """Range headers of all GET requests that had one."""
        return [r.headers["Range"] for r in self._gets() if "Range" in r.headers]

    @responses.activate
    def test_parallel_ranges(self):
        self._serve()
        self.assertEqual(self._download(), self.body)
        self.assertEqual(sorted(self._ranges()), ["bytes=0-3", "bytes=24-43", "bytes=4-23", "bytes=44-63"])
        for r in self._gets():
            self.assertEqual(r.headers["Accept-Encoding"], "identity")
        # The first range is the size probe; there is no separate request.
        self.assertEqual(len(self._gets()), 4)
        self.assertEqual([c for c in responses.calls if c.request.method == "HEAD"], [])

    @responses.activate
    def test_below_threshold_two_ranges(self):
        body = self.body[:10]
        self._serve(body=body)
        self.assertEqual(self._download(), body)
        self.assertEqual(sorted(self._ranges()), ["bytes=0-3", "bytes=4-9"])

    @responses.activate
    def test_small_file_one_request(self):
        body = self.body[:3]
        self._serve(body=body)
        self.assertEqual(self._download(), body)
        self.assertEqual(self._ranges(), ["bytes=0-3"])
        self.assertEqual(len(self._gets()), 1)

    @responses.activate
    def test_multithreaded_false(self):
        self._serve()
        self.assertEqual(self._download(multithreaded=False), self.body)
        self.assertEqual(self._ranges(), [])
        self.assertEqual(len(self._gets()), 1)

    @responses.activate
    def test_env_disabled(self):
        self._use_config({"LSST_HTTP_DOWNLOAD_STREAMS": "1"})
        self._serve()
        self.assertEqual(self._download(), self.body)
        self.assertEqual(self._ranges(), [])
        self.assertEqual(len(self._gets()), 1)

    @responses.activate
    def test_no_range_support(self):
        # A server that ignores Range sends the whole file in reply to the
        # first request, which is used as it is.
        self._serve(first=(200, {"Content-Length": str(len(self.body))}, self.body))
        self.assertEqual(self._download(), self.body)
        self.assertEqual(len(self._gets()), 1)

    @responses.activate
    def test_range_ignored_falls_back(self):
        self._serve(ranged=lambda first, last: (200, {"Accept-Ranges": "bytes"}, self.body))
        self.assertEqual(self._download(), self.body)
        self.assertNotIn("Range", self._gets()[-1].headers)

    @responses.activate
    def test_short_range_raises(self):
        def ranged(first, last):
            if first == 24:
                return (206, {"Content-Range": "bytes 24-43/64"}, self.body[24:30])
            return None

        self._serve(ranged=ranged)
        with self.assertRaises(ValueError):
            self._download()

    @responses.activate
    def test_mismatched_content_range_raises(self):
        def ranged(first, last):
            if first == 24:
                return (206, {"Content-Range": "bytes 0-19/64"}, self.body[0:20])
            return None

        self._serve(ranged=ranged)
        with self.assertRaises(ValueError):
            self._download()

    @responses.activate
    def test_first_range_mismatched_raises(self):
        self._serve(first=(206, {"Content-Range": "bytes 1-4/64"}, self.body[1:5]))
        with self.assertRaises(ValueError):
            self._download()

    @responses.activate
    def test_unknown_total_falls_back(self):
        self._serve(first=(206, {"Content-Range": "bytes 0-3/*"}, self.body[:4]))
        self.assertEqual(self._download(), self.body)
        self.assertEqual(len(self._gets()), 2)
        self.assertNotIn("Range", self._gets()[-1].headers)

    @responses.activate
    def test_connection_error_raises_and_cleans_up(self):
        def ranged(first, last):
            if first == 44:
                raise requests.ConnectionError("connection reset")
            return None

        self._serve(ranged=ranged)
        with self.assertRaises(requests.ConnectionError):
            self._download()
        self.assertEqual(os.listdir(self.tmpdir), [])

    @responses.activate
    def test_forbidden(self):
        responses.add(responses.OPTIONS, "http://s3.test/", status=200)
        responses.add(responses.GET, self.url, status=403)
        with self.assertRaises(FileNotFoundError):
            self._download()
        self.assertEqual(len(self._gets()), 1)

    @responses.activate
    def test_empty_file(self):
        # A range request for an empty file is answered with 416.
        self._serve(body=b"")
        self.assertEqual(self._download(), b"")
        self.assertNotIn("Range", self._gets()[-1].headers)

    @responses.activate
    def test_content_encoded_first_range(self):
        # A stored object with Content-Encoding is served encoded even for
        # ranges, and encoded fragments cannot be decoded independently.
        first = (206, {"Content-Encoding": "gzip", "Content-Range": "bytes 0-3/64"}, self.body[:4])
        self._serve(first=first)
        self.assertEqual(self._download(), self.body)
        self.assertEqual(len(self._gets()), 2)
        self.assertNotIn("Range", self._gets()[-1].headers)

    @responses.activate
    def test_content_encoded_range_falls_back(self):
        def ranged(first, last):
            headers = {"Content-Encoding": "gzip", "Content-Range": f"bytes {first}-{last}/64"}
            return (206, headers, self.body[first : last + 1])

        self._serve(ranged=ranged)
        self.assertEqual(self._download(), self.body)
        self.assertNotIn("Range", self._gets()[-1].headers)

    @responses.activate
    def test_redirected_ranges(self):
        backend = "http://backend.test/big.dat"

        def ranged(first, last):
            return (302, {"Location": backend}, b"")

        self._serve(ranged=ranged)
        responses.add_callback(responses.GET, backend, callback=_range_server(self.body))
        self.assertEqual(self._download(), self.body)
        backend_ranges = [r for r in self._gets() if r.url == backend and "Range" in r.headers]
        self.assertEqual(len(backend_ranges), 3)


class HttpReadHandleTestCase(unittest.TestCase):
    """Test reading parts of a file through an open handle."""

    url = "http://files.test/data.dat"
    body = bytes(range(64))

    def setUp(self):
        _get_dav_and_server_headers.cache_clear()

    def _serve(self, **kwargs):
        size = str(len(self.body))
        responses.add(responses.OPTIONS, "http://files.test/", status=200)
        responses.add(
            responses.HEAD, self.url, headers={"Accept-Ranges": "bytes", "Content-Length": size}, status=200
        )
        responses.add_callback(responses.GET, self.url, callback=_range_server(self.body, **kwargs))

    def _check(self, handle):
        """Read from positions given in each of the possible ways."""
        self.assertEqual(handle.seek(10), 10)
        self.assertEqual(handle.read(4), self.body[10:14])
        self.assertEqual(handle.seek(5, os.SEEK_CUR), 19)
        self.assertEqual(handle.read(4), self.body[19:23])
        self.assertEqual(handle.seek(-4, os.SEEK_END), 60)
        self.assertEqual(handle.read(), self.body[60:])
        self.assertEqual(handle.tell(), 64)

    @responses.activate
    def test_seek(self):
        self._serve()
        with ResourcePath(self.url).open("rb") as handle:
            self._check(handle)

    @responses.activate
    def test_seek_after_full_read(self):
        self._serve()
        with ResourcePath(self.url).open("rb") as handle:
            self.assertEqual(handle.read(), self.body)
            self._check(handle)

    @responses.activate
    def test_range_ignored(self):
        # A server or proxy can announce ranges and still send the whole file.
        self._serve(
            first=(200, {}, self.body),
            ranged=lambda first, last: (200, {"Accept-Ranges": "bytes"}, self.body),
        )
        with ResourcePath(self.url).open("rb") as handle:
            self._check(handle)

    @responses.activate
    def test_read_zero(self):
        # A server ignores a range that ends before it starts.
        whole = (200, {"Accept-Ranges": "bytes"}, self.body)
        self._serve(ranged=lambda first, last: whole if last < first else None)
        with ResourcePath(self.url).open("rb") as handle:
            handle.seek(10)
            self.assertEqual(handle.read(0), b"")
            self.assertEqual(handle.tell(), 10)
            self.assertEqual(handle.read(2), self.body[10:12])


class HttpResourcePathConfigTestCase(unittest.TestCase):
    """Test for the HttpResourcePathConfig class."""

    def setUp(self):
        self.tmpdir = ResourcePath(makeTestTempDir(TESTDIR))

    def tearDown(self):
        if self.tmpdir and self.tmpdir.isLocal:
            removeTestTempDir(self.tmpdir.ospath)

    def test_download_streams(self):
        # LSST_HTTP_DOWNLOAD_STREAMS sets the number of parallel range
        # requests used to download a single file.
        for env, expected in (
            ({}, 1),
            ({"LSST_HTTP_DOWNLOAD_STREAMS": "16"}, 16),
            ({"LSST_HTTP_DOWNLOAD_STREAMS": "junk"}, 1),
            ({"LSST_HTTP_DOWNLOAD_STREAMS": "0"}, 1),
        ):
            with self.subTest(env=env), unittest.mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(HttpResourcePathConfig().download_streams, expected)

    def test_data_session_connections(self):
        # The data session pool for the front end server must hold at least
        # one connection per download stream.
        env = {"LSST_HTTP_FRONTEND_PERSISTENT_CONNECTIONS": "2", "LSST_HTTP_DOWNLOAD_STREAMS": "8"}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(HttpResourcePathConfig().data_session_connections, 8)
        env = {"LSST_HTTP_FRONTEND_PERSISTENT_CONNECTIONS": "20", "LSST_HTTP_DOWNLOAD_STREAMS": "8"}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(HttpResourcePathConfig().data_session_connections, 20)

    def test_data_session_pool_sizes(self):
        # Parallel range requests all go to the front end server, so its pool
        # in the data session must hold every stream, while the back end pool
        # keeps its own configured size.
        env = {
            "LSST_HTTP_FRONTEND_PERSISTENT_CONNECTIONS": "2",
            "LSST_HTTP_BACKEND_PERSISTENT_CONNECTIONS": "3",
            "LSST_HTTP_DOWNLOAD_STREAMS": "16",
        }
        front_url = "https://example.org/path/to/file"
        back_url = "https://backend.example.org/data/file"
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            HttpResourcePath._reload_config()
            try:
                path = ResourcePath(front_url)
                session = HttpResourcePath._data_session_store.get(path)
                front_adapter = session.get_adapter(front_url)
                back_adapter = session.get_adapter(back_url)
                self.assertEqual(front_adapter.poolmanager.connection_pool_kw["maxsize"], 16)
                self.assertEqual(back_adapter.poolmanager.connection_pool_kw["maxsize"], 3)

                session = HttpResourcePath._metadata_session_store.get(path)
                front_adapter = session.get_adapter(front_url)
                self.assertEqual(front_adapter.poolmanager.connection_pool_kw["maxsize"], 2)
            finally:
                HttpResourcePath._data_session_store.clear()
                HttpResourcePath._metadata_session_store.clear()
        HttpResourcePath._reload_config()

    def test_send_expect_header(self):
        # Ensure environment variable LSST_HTTP_PUT_SEND_EXPECT_HEADER is
        # inspected to initialize the HttpResourcePathConfig class.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertFalse(config.send_expect_on_put)

        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_PUT_SEND_EXPECT_HEADER": "true"}, clear=True):
            config = HttpResourcePathConfig()
            self.assertTrue(config.send_expect_on_put)

    def test_enable_fsspec(self):
        # Ensure environment variable LSST_HTTP_ENABLE_FSSPEC is
        # inspected to initialize the HttpResourcePathConfig class.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertFalse(config.fsspec_is_enabled)

        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_ENABLE_FSSPEC": "any value"}, clear=True):
            config = HttpResourcePathConfig()
            self.assertTrue(config.fsspec_is_enabled)

    def test_collect_memory_usage(self):
        # Ensure environment variable LSST_HTTP_COLLECT_MEMORY_USAGE is
        # inspected to initialize the HttpResourcePathConfig class.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertFalse(config.collect_memory_usage)

        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_COLLECT_MEMORY_USAGE": "true"}, clear=True):
            config = HttpResourcePathConfig()
            self.assertTrue(config.collect_memory_usage)

    def test_idle_connection_timeout(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertEqual(config.idle_connection_timeout, config.DEFAULT_IDLE_CONNECTION_TIMEOUT)
        for value, expected in (("2.5", 2.5), ("inf", math.inf)):
            with unittest.mock.patch.dict(
                os.environ, {"LSST_HTTP_IDLE_CONNECTION_TIMEOUT": value}, clear=True
            ):
                self.assertEqual(HttpResourcePathConfig().idle_connection_timeout, expected)
        for value in ("invalid", "NaN"):
            with unittest.mock.patch.dict(
                os.environ, {"LSST_HTTP_IDLE_CONNECTION_TIMEOUT": value}, clear=True
            ):
                with self.assertRaises(ValueError):
                    HttpResourcePathConfig().idle_connection_timeout

    def test_timeout(self):
        # Ensure that when the connect and read timeouts are not specified
        # the default values are stored in the config.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertAlmostEqual(config.timeout[0], config.DEFAULT_TIMEOUT_CONNECT)
            self.assertAlmostEqual(config.timeout[1], config.DEFAULT_TIMEOUT_READ)

        # Ensure that when both the connect and read timeouts are specified
        # they are both stored in the config.
        connect_timeout, read_timeout = 100.5, 200.8
        with unittest.mock.patch.dict(
            os.environ,
            {"LSST_HTTP_TIMEOUT_CONNECT": str(connect_timeout), "LSST_HTTP_TIMEOUT_READ": str(read_timeout)},
            clear=True,
        ):
            config = HttpResourcePathConfig()
            self.assertAlmostEqual(config.timeout[0], connect_timeout)
            self.assertAlmostEqual(config.timeout[1], read_timeout)

        # Ensure that invalid float values (including NaN values) raise a
        # ValueError.
        for value in ("invalid", "NaN"):
            with unittest.mock.patch.dict(
                os.environ,
                {"LSST_HTTP_TIMEOUT_CONNECT": value, "LSST_HTTP_TIMEOUT_READ": value},
                clear=True,
            ):
                with self.assertRaises(ValueError):
                    config = HttpResourcePathConfig()
                    config.timeout()

    def test_front_end_connections(self):
        # Ensure that when the number of front end connections is not specified
        # the default comes from the number of workers..
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertEqual(config.front_end_connections, _get_num_workers())

        # Ensure that when the number of front end connections is specified
        # it is stored in the config.
        connections = 42
        with unittest.mock.patch.dict(
            os.environ, {"LSST_HTTP_FRONTEND_PERSISTENT_CONNECTIONS": str(connections)}, clear=True
        ):
            config = HttpResourcePathConfig()
            self.assertTrue(config.front_end_connections, connections)

    def test_back_end_connections(self):
        # Ensure that when the number of back end connections is not specified
        # the default is DEFAULT_BACKEND_PERSISTENT_CONNECTIONS.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertEqual(
                config.back_end_connections,
                config.DEFAULT_BACKEND_PERSISTENT_CONNECTIONS,
            )

        # Ensure that when the number of back end connections is specified
        # it is stored in the config.
        connections = 42
        with unittest.mock.patch.dict(
            os.environ, {"LSST_HTTP_BACKEND_PERSISTENT_CONNECTIONS": str(connections)}, clear=True
        ):
            config = HttpResourcePathConfig()
            self.assertEqual(config.back_end_connections, connections)

    def test_digest_algorithm(self):
        # Ensure that when no digest is specified in the environment, the
        # configured digest algorithm is the empty string.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertEqual(config.digest_algorithm, "")

        # Ensure that an invalid digest algorithm is ignored.
        digest = "invalid"
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_DIGEST": digest}, clear=True):
            config = HttpResourcePathConfig()
            self.assertEqual(config.digest_algorithm, "")

        # Ensure that an accepted digest algorithm is stored.
        for digest in HttpResourcePathConfig().ACCEPTED_DIGESTS:
            with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_DIGEST": digest}, clear=True):
                config = HttpResourcePathConfig()
                self.assertTrue(config.digest_algorithm, digest)

    def test_backoff_interval(self):
        # Ensure that when no backoff interval is defined, the default values
        # are used.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertAlmostEqual(config.backoff_min, config.DEFAULT_BACKOFF_MIN)
            self.assertAlmostEqual(config.backoff_max, config.DEFAULT_BACKOFF_MAX)

        # Ensure that an invalid value for backoff interval is ignored and
        # the default value is used.
        with unittest.mock.patch.dict(
            os.environ, {"LSST_HTTP_BACKOFF_MIN": "XXX", "LSST_HTTP_BACKOFF_MAX": "YYY"}, clear=True
        ):
            config = HttpResourcePathConfig()
            self.assertAlmostEqual(config.backoff_min, config.DEFAULT_BACKOFF_MIN)
            self.assertAlmostEqual(config.backoff_max, config.DEFAULT_BACKOFF_MAX)

        # Ensure that NaN values are ignored and the defaults values are used.
        with unittest.mock.patch.dict(
            os.environ, {"LSST_HTTP_BACKOFF_MIN": "NaN", "LSST_HTTP_BACKOFF_MAX": "NaN"}, clear=True
        ):
            config = HttpResourcePathConfig()
            self.assertAlmostEqual(config.backoff_min, config.DEFAULT_BACKOFF_MIN)
            self.assertAlmostEqual(config.backoff_max, config.DEFAULT_BACKOFF_MAX)

        # Ensure that when specified, valid limits backoff interval are used.
        backoff_min, backoff_max = 3.0, 8.0
        with unittest.mock.patch.dict(
            os.environ,
            {"LSST_HTTP_BACKOFF_MIN": str(backoff_min), "LSST_HTTP_BACKOFF_MAX": str(backoff_max)},
            clear=True,
        ):
            config = HttpResourcePathConfig()
            self.assertAlmostEqual(config.backoff_min, backoff_min)
            self.assertAlmostEqual(config.backoff_max, backoff_max)

    def test_ca_bundle(self):
        # Ensure that when no bundle is defined via environment variable
        # LSST_HTTP_CACERT_BUNDLE either None is returned or the returned
        # path does exist.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            if config.ca_bundle is not None:
                self.assertTrue(os.path.exists(config.ca_bundle))

        # Ensure that if LSST_HTTP_CACERT_BUNDLE is specified, the returned
        # path is identical to the value of that variable (we don't check
        # here that the path actually exists).
        ca_bundle = "/path/to/bundle/dir"
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_CACERT_BUNDLE": ca_bundle}, clear=True):
            config = HttpResourcePathConfig()
            self.assertEqual(config.ca_bundle, ca_bundle)

    def test_client_token(self):
        # Ensure that when no token is defined via environment variable
        # LSST_HTTP_AUTH_BEARER_TOKEN None is returned.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            self.assertIsNone(config.client_token)

        # Ensure that if LSST_HTTP_AUTH_BEARER_TOKEN is specified, the returned
        # path is identical to the value of that variable (we don't check
        # here that the path actually exists).
        token = "ABCDE12345"
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_AUTH_BEARER_TOKEN": token}, clear=True):
            config = HttpResourcePathConfig()
            self.assertEqual(config.client_token, token)

    def test_client_cert_key(self):
        """Ensure if user certificate and private key are provided via
        environment variables, the configuration is correctly configured.
        """
        # Ensure that when no client certificate nor private key are provided
        # via environment variables, both certificate and key are None.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            cert, key = config.client_cert_key
            self.assertIsNone(cert)
            self.assertIsNone(key)

        # Create mock certificate and private key files.
        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("CERT")
            client_cert = f.name

        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("KEY")
            client_key = f.name

        # Check that if only LSST_HTTP_AUTH_CLIENT_CERT is initialized
        # an exception is raised.
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_AUTH_CLIENT_CERT": client_cert}, clear=True):
            with self.assertRaises(ValueError):
                HttpResourcePathConfig().client_cert_key

        # Check that if only LSST_HTTP_AUTH_CLIENT_KEY is initialized
        # an exception is raised.
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_AUTH_CLIENT_KEY": client_key}, clear=True):
            with self.assertRaises(ValueError):
                HttpResourcePathConfig().client_cert_key

        # Check that the private key file must be accessible only by its owner.
        with unittest.mock.patch.dict(
            os.environ,
            {"LSST_HTTP_AUTH_CLIENT_CERT": client_cert, "LSST_HTTP_AUTH_CLIENT_KEY": client_key},
            clear=True,
        ):
            # Ensure the client certificate is initialized when only the owner
            # can read the private key file.
            os.chmod(client_key, stat.S_IRUSR)
            config = HttpResourcePathConfig()
            cert, key = config.client_cert_key
            self.assertEqual(cert, client_cert)
            self.assertEqual(key, client_key)

            # Ensure an exception is raised if either group or other can access
            # the private key file.
            for mode in (stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP, stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH):
                os.chmod(client_key, stat.S_IRUSR | mode)
                with self.assertRaises(PermissionError):
                    HttpResourcePathConfig().client_cert_key

        # Check that if environment variable X509_USER_PROXY is initialized
        # the configuration uses its value as the client's certificate and key.
        with unittest.mock.patch.dict(os.environ, {"X509_USER_PROXY": client_cert}, clear=True):
            config = HttpResourcePathConfig()
            cert, key = config.client_cert_key
            self.assertEqual(cert, client_cert)
            self.assertEqual(key, client_cert)


class WebdavUtilsTestCase(unittest.TestCase):
    """Test for the Webdav related utilities."""

    def setUp(self):
        self.tmpdir = ResourcePath(makeTestTempDir(TESTDIR))

    def tearDown(self):
        if self.tmpdir and self.tmpdir.isLocal:
            removeTestTempDir(self.tmpdir.ospath)

    def test_is_protected(self):
        self.assertFalse(_is_protected("/this-file-does-not-exist"))

        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("XXXX")
            file_path = f.name

        os.chmod(file_path, stat.S_IRUSR)
        self.assertTrue(_is_protected(file_path))

        for mode in (stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP, stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH):
            os.chmod(file_path, stat.S_IRUSR | mode)
            self.assertFalse(_is_protected(file_path))


class BearerTokenAuthTestCase(unittest.TestCase):
    """Test for the BearerTokenAuth class."""

    def setUp(self):
        self.tmpdir = ResourcePath(makeTestTempDir(TESTDIR))
        self.token = "ABCDE1234"

    def tearDown(self):
        if self.tmpdir and self.tmpdir.isLocal:
            removeTestTempDir(self.tmpdir.ospath)

    def test_empty_token(self):
        """Ensure that when no token is provided the request is not
        modified.
        """
        auth = BearerTokenAuth(None)
        auth._refresh()
        self.assertIsNone(auth._token)
        self.assertIsNone(auth._path)
        req = requests.Request("GET", "https://example.org")
        self.assertEqual(auth(req), req)

    def test_token_value(self):
        """Ensure that when a token value is provided, the 'Authorization'
        header is added to the requests.
        """
        auth = BearerTokenAuth(self.token)
        req = auth(requests.Request("GET", "https://example.org").prepare())
        self.assertEqual(req.headers.get("Authorization"), f"Bearer {self.token}")

    def test_token_insecure_http(self):
        """Ensure that no 'Authorization' header is attached to a request when
        using insecure HTTP.
        """
        auth = BearerTokenAuth(self.token)
        for url in ("http://example.org", "HTTP://example.org", "HttP://example.org"):
            req = auth(requests.Request("GET", url).prepare())
            self.assertIsNone(req.headers.get("Authorization"))

    def test_token_file(self):
        """Ensure when the provided token is a file path, its contents is
        correctly used in the the 'Authorization' header of the requests.
        """
        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write(self.token)
            token_file_path = f.name

        # Ensure the request's "Authorization" header is set with the right
        # token value
        os.chmod(token_file_path, stat.S_IRUSR)
        auth = BearerTokenAuth(token_file_path)
        req = auth(requests.Request("GET", "https://example.org").prepare())
        self.assertEqual(req.headers.get("Authorization"), f"Bearer {self.token}")

        # Ensure an exception is raised if either group or other can read the
        # token file
        for mode in (stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP, stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH):
            os.chmod(token_file_path, stat.S_IRUSR | mode)
            with self.assertRaises(PermissionError):
                BearerTokenAuth(token_file_path)


class SessionStoreTestCase(unittest.TestCase):
    """Test for the SessionStore class."""

    def setUp(self):
        self.tmpdir = ResourcePath(makeTestTempDir(TESTDIR))
        self.rpath = ResourcePath("https://example.org")

    def tearDown(self):
        if self.tmpdir and self.tmpdir.isLocal:
            removeTestTempDir(self.tmpdir.ospath)

    def test_ca_cert_bundle(self):
        """Ensure that, if specified, a certificate authorities bundle is used
        to authentify the remote server.
        """
        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("CERT BUNDLE")
            cert_bundle = f.name

        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_CACERT_BUNDLE": cert_bundle}, clear=True):
            config = HttpResourcePathConfig()
            session = SessionStore(config=config).get(self.rpath)
            self.assertEqual(session.verify, cert_bundle)

    def test_user_cert(self):
        """Ensure if user certificate and private key are provided, they are
        used for authenticating the client.
        """
        # Create mock certificate and private key files.
        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("CERT")
            client_cert = f.name

        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("KEY")
            client_key = f.name

        # Check both LSST_HTTP_AUTH_CLIENT_CERT and LSST_HTTP_AUTH_CLIENT_KEY
        # must be initialized.
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_AUTH_CLIENT_CERT": client_cert}, clear=True):
            with self.assertRaises(ValueError):
                config = HttpResourcePathConfig()
                SessionStore(config=config).get(self.rpath)

        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_AUTH_CLIENT_KEY": client_key}, clear=True):
            with self.assertRaises(ValueError):
                config = HttpResourcePathConfig()
                SessionStore(config=config).get(self.rpath)

        # Check private key file must be accessible only by its owner.
        with unittest.mock.patch.dict(
            os.environ,
            {"LSST_HTTP_AUTH_CLIENT_CERT": client_cert, "LSST_HTTP_AUTH_CLIENT_KEY": client_key},
            clear=True,
        ):
            # Ensure the session client certificate is initialized when
            # only the owner can read the private key file.
            os.chmod(client_key, stat.S_IRUSR)
            config = HttpResourcePathConfig()
            session = SessionStore(config=config).get(self.rpath)
            self.assertEqual(session.cert[0], client_cert)
            self.assertEqual(session.cert[1], client_key)

            # Ensure an exception is raised if either group or other can access
            # the private key file.
            for mode in (stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP, stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH):
                os.chmod(client_key, stat.S_IRUSR | mode)
                with self.assertRaises(PermissionError):
                    config = HttpResourcePathConfig()
                    SessionStore(config=config).get(self.rpath)

    def test_token_env(self):
        """Ensure when a token is provided via an environment variable
        the sessions are equipped with a BearerTokenAuth.
        """
        token = "ABCDE"
        with unittest.mock.patch.dict(os.environ, {"LSST_HTTP_AUTH_BEARER_TOKEN": token}, clear=True):
            config = HttpResourcePathConfig()
            session = SessionStore(config=config).get(self.rpath)
            self.assertEqual(type(session.auth), lsst.resources.http.BearerTokenAuth)
            self.assertEqual(session.auth._token, token)
            self.assertIsNone(session.auth._path)

    def test_sessions(self):
        """Ensure the session caching mechanism works."""
        # Ensure the store provides a session for a given URL
        root_url = "https://example.org"
        config = HttpResourcePathConfig()
        store = SessionStore(config=config)
        session = store.get(ResourcePath(root_url))
        self.assertIsNotNone(session)

        # Ensure the sessions retrieved from a single store with the same
        # root URIs are equal
        for u in (f"{root_url}", f"{root_url}/path/to/file"):
            self.assertEqual(session, store.get(ResourcePath(u)))

        # Ensure sessions retrieved for different root URIs are different
        another_url = "https://another.example.org"
        self.assertNotEqual(session, store.get(ResourcePath(another_url)))

        # Ensure the sessions retrieved from a single store for URLs with
        # different port numbers are different
        root_url_with_port = f"{another_url}:12345"
        session = store.get(ResourcePath(root_url_with_port))
        self.assertNotEqual(session, store.get(ResourcePath(another_url)))

        # Ensure the sessions retrieved from a single store with the same
        # root URIs (including port numbers) are equal
        for u in (f"{root_url_with_port}", f"{root_url_with_port}/path/to/file"):
            self.assertEqual(session, store.get(ResourcePath(u)))

    def test_connection_pool_configuration(self):
        """Ensure front-end and back-end HTTPAdapters use configured pool
        sizes (floored at 1) and set Connection: close when persistence is 0.
        """
        root_url = "https://example.org"
        rpath = ResourcePath(f"{root_url}/path/to/file")
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            store = SessionStore(config=config, num_pools=25)
            session = store.get(rpath)
            front_adapter = session.get_adapter(f"{root_url}/path/to/file")
            back_adapter = session.get_adapter("https://backend.example.org/data/file")
            self.assertEqual(front_adapter.poolmanager.connection_pool_kw["maxsize"], _get_num_workers())
            self.assertEqual(back_adapter.poolmanager.connection_pool_kw["maxsize"], 1)
            fe_req = requests.Request("GET", f"{root_url}/path/to/file").prepare()
            be_req = requests.Request("GET", "https://backend.example.org/data/file").prepare()
            front_adapter.add_headers(fe_req)
            back_adapter.add_headers(be_req)
            self.assertNotIn("Connection", fe_req.headers)
            self.assertEqual(be_req.headers.get("Connection"), "close")
            session.close()

        with unittest.mock.patch.dict(
            os.environ,
            {
                "LSST_HTTP_FRONTEND_PERSISTENT_CONNECTIONS": "3",
                "LSST_HTTP_BACKEND_PERSISTENT_CONNECTIONS": "7",
            },
            clear=True,
        ):
            config = HttpResourcePathConfig()
            store = SessionStore(config=config, num_pools=25)
            session = store.get(rpath)
            front_adapter = session.get_adapter(f"{root_url}/path/to/file")
            back_adapter = session.get_adapter("https://backend.example.org/data/file")
            self.assertEqual(front_adapter.poolmanager.connection_pool_kw["maxsize"], 3)
            self.assertEqual(back_adapter.poolmanager.connection_pool_kw["maxsize"], 7)
            be_req = requests.Request("GET", "https://backend.example.org/data/file").prepare()
            back_adapter.add_headers(be_req)
            self.assertNotIn("Connection", be_req.headers)
            session.close()

    def test_session_wrapper_context_manager(self):
        """Ensure using data_session or metadata_session as a context manager
        does not close the underlying cached requests.Session.
        """
        rpath = ResourcePath("https://example.org/path/to/file")
        with unittest.mock.patch.object(
            rpath.data_session._session, "close", wraps=rpath.data_session._session.close
        ) as mock_close:
            with rpath.data_session as session:
                self.assertIsNotNone(session)
            mock_close.assert_not_called()
        rpath._clear_sessions()

    @unittest.skipUnless(hasattr(os, "fork"), "Requires os.fork")
    def test_session_store_fork_safety(self):
        """Ensure forked child processes do not reuse parent requests.Session
        instances on either fresh or inherited HttpResourcePath objects.
        """
        # Run os.fork() in a fresh single-threaded subprocess so background
        # server threads in this test suite do not trigger fork warnings.
        script = """
import os
import sys
from lsst.resources import ResourcePath
from lsst.resources.http import HttpResourcePathConfig, SessionStore

inherited_path = ResourcePath("https://example.org/inherited")
parent_pid = os.getpid()
inherited_path.data_session._session._creator_pid = parent_pid
inherited_path.metadata_session._session._creator_pid = parent_pid

config = HttpResourcePathConfig()
standalone_store = SessionStore(config=config)
standalone_store.get(inherited_path)._creator_pid = parent_pid

read_fd, write_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(read_fd)
    try:
        fresh_path = ResourcePath("https://example.org/fresh")
        fresh_data = fresh_path.data_session._session
        fresh_meta = fresh_path.metadata_session._session
        child_inherited_data = inherited_path.data_session._session
        child_inherited_meta = inherited_path.metadata_session._session
        child_store_session = standalone_store.get(fresh_path)
        ok = (
            getattr(fresh_data, "_creator_pid", None) is None
            and getattr(fresh_meta, "_creator_pid", None) is None
            and child_inherited_data is fresh_data
            and child_inherited_meta is fresh_meta
            and getattr(child_store_session, "_creator_pid", None) is None
        )
        os.write(write_fd, b"1" if ok else b"0")
    finally:
        os.close(write_fd)
        os._exit(0)

os.close(write_fd)
result = os.read(read_fd, 1)
os.close(read_fd)
_, status = os.waitpid(pid, 0)
inherited_path._clear_sessions()
standalone_store.clear()
sys.exit(0 if os.waitstatus_to_exitcode(status) == 0 and result == b"1" else 1)
"""
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
        proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_tls_adapter_reuses_ssl_context(self):
        """Ensure front-end and back-end HTTPAdapters share a cached SSLContext
        and load CA bundles and client certificates only once without leaving
        per-connection cert paths on urllib3 pools.
        """
        fe_req = requests.Request("GET", "https://example.org/path").prepare()
        be_req = requests.Request("GET", "https://backend.example.org/path").prepare()

        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            config = HttpResourcePathConfig()
            store = SessionStore(config=config, num_pools=200)
            session = store.get(self.rpath)
            front_adapter = session.get_adapter(fe_req.url)
            back_adapter = session.get_adapter(be_req.url)
            ctx1 = front_adapter.poolmanager.connection_pool_kw.get("ssl_context")
            ctx2 = back_adapter.poolmanager.connection_pool_kw.get("ssl_context")
            self.assertIsInstance(ctx1, ssl.SSLContext)
            self.assertIs(ctx1, ctx2)
            with unittest.mock.patch.object(
                ctx1, "load_verify_locations", wraps=ctx1.load_verify_locations
            ) as mock_load:
                fe_pool = front_adapter.get_connection_with_tls_context(
                    fe_req, verify=session.verify, cert=session.cert
                )
                front_adapter.cert_verify(fe_pool, fe_req.url, session.verify, session.cert)
                be_pool = back_adapter.get_connection_with_tls_context(
                    be_req, verify=session.verify, cert=session.cert
                )
                back_adapter.cert_verify(be_pool, be_req.url, session.verify, session.cert)
                self.assertEqual(mock_load.call_count, 1)
                for pool in (fe_pool, be_pool):
                    self.assertIs(pool.conn_kw.get("ssl_context"), ctx1)
                    self.assertIsNone(pool.ca_certs)
                    self.assertIsNone(pool.ca_cert_dir)
            session.close()

        # Verify custom CA bundle and X.509 client cert/key are loaded once
        # into the shared SSLContext and stripped from pool kwargs.
        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("CA BUNDLE")
            ca_bundle = f.name
        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("CLIENT CERT")
            client_cert = f.name
        with tempfile.NamedTemporaryFile(mode="wt", dir=self.tmpdir.ospath, delete=False) as f:
            f.write("CLIENT KEY")
            client_key = f.name
        os.chmod(client_key, stat.S_IRUSR)

        with unittest.mock.patch.dict(
            os.environ,
            {
                "LSST_HTTP_CACERT_BUNDLE": ca_bundle,
                "LSST_HTTP_AUTH_CLIENT_CERT": client_cert,
                "LSST_HTTP_AUTH_CLIENT_KEY": client_key,
            },
            clear=True,
        ):
            config = HttpResourcePathConfig()
            store = SessionStore(config=config, num_pools=200)
            session = store.get(self.rpath)
            front_adapter = session.get_adapter(fe_req.url)
            back_adapter = session.get_adapter(be_req.url)
            ctx = front_adapter.poolmanager.connection_pool_kw.get("ssl_context")
            with (
                unittest.mock.patch.object(ctx, "load_verify_locations") as mock_ca,
                unittest.mock.patch.object(ctx, "load_cert_chain") as mock_cert,
            ):
                fe_pool = front_adapter.get_connection_with_tls_context(
                    fe_req, verify=session.verify, cert=session.cert
                )
                front_adapter.cert_verify(fe_pool, fe_req.url, session.verify, session.cert)
                be_pool = back_adapter.get_connection_with_tls_context(
                    be_req, verify=session.verify, cert=session.cert
                )
                back_adapter.cert_verify(be_pool, be_req.url, session.verify, session.cert)
                mock_ca.assert_called_once_with(cafile=ca_bundle)
                mock_cert.assert_called_once_with(certfile=client_cert, keyfile=client_key)
                for pool in (fe_pool, be_pool):
                    self.assertIs(pool.conn_kw.get("ssl_context"), ctx)
                    self.assertIsNone(pool.ca_certs)
                    self.assertIsNone(pool.ca_cert_dir)
                    self.assertIsNone(pool.cert_file)
                    self.assertIsNone(pool.key_file)
            session.close()


class _ConnectionCountingHandler(BaseHTTPRequestHandler):
    """Serve a fixed body over persistent connections, counting the
    connections opened and the requests that arrive on a connection idle for
    longer than ``stale_after`` seconds.
    """

    protocol_version = "HTTP/1.1"
    body = b"idle connection test"
    stale_after = math.inf
    lock = Lock()
    connections = 0
    stale_requests = 0

    def setup(self):
        super().setup()
        self.last_response = None
        with self.lock:
            type(self).connections += 1

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.last_response is not None and time.monotonic() - self.last_response > self.stale_after:
            with self.lock:
                type(self).stale_requests += 1
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)
        self.last_response = time.monotonic()


class IdleConnectionTestCase(unittest.TestCase):
    """Test that pooled connections idle for too long are not reused."""

    def setUp(self):
        handler = type("Handler", (_ConnectionCountingHandler,), {})
        self.handler = handler
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/file"

    def tearDown(self):
        HttpResourcePath._data_session_store.clear()
        HttpResourcePath._metadata_session_store.clear()
        self.server.shutdown()
        self.server.server_close()
        HttpResourcePath._reload_config()

    def read_with_pauses(self, idle_timeout, pauses):
        """Read the test resource once, then again after each pause.

        Parameters
        ----------
        idle_timeout : `str`
            Value of LSST_HTTP_IDLE_CONNECTION_TIMEOUT.
        pauses : `list` [`float`]
            Seconds to wait before each additional read.
        """
        env = {"LSST_HTTP_IDLE_CONNECTION_TIMEOUT": idle_timeout}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            HttpResourcePath._reload_config()
            path = ResourcePath(self.url)
            self.assertEqual(path.read(), self.handler.body)
            for pause in pauses:
                time.sleep(pause)
                self.assertEqual(path.read(), self.handler.body)

    def test_idle_connection_replaced(self):
        # The second read must not reuse the connection that sat idle.
        self.handler.stale_after = 0.4
        self.read_with_pauses("0.1", [0.8])
        self.assertEqual(self.handler.connections, 2)
        self.assertEqual(self.handler.stale_requests, 0)

    def test_idle_connection_reused_without_limit(self):
        self.handler.stale_after = 0.4
        self.read_with_pauses("inf", [0.8])
        self.assertEqual(self.handler.connections, 1)
        self.assertEqual(self.handler.stale_requests, 1)

    def test_busy_connection_reused(self):
        # The limit applies to the time since a connection was last used,
        # not to its age, so a connection in steady use is kept well past
        # the limit.
        self.read_with_pauses("0.5", [0.1] * 15)
        self.assertEqual(self.handler.connections, 1)

    def test_pool_classes(self):
        # Every pool manager of the adapter, including proxy managers and the
        # one rebuilt when unpickling, creates idle limited pools.
        def check(manager):
            self.assertEqual(set(manager.pool_classes_by_scheme), {"http", "https"})
            for pool_cls in manager.pool_classes_by_scheme.values():
                self.assertTrue(issubclass(pool_cls, _IdleLimitedConnectionPool))
                self.assertEqual(pool_cls.max_idle_time, 5.0)
                self.assertEqual(pool_cls.__mro__.count(_IdleLimitedConnectionPool), 1)

        adapter = _TLSHTTPAdapter(max_idle_time=5.0)
        check(adapter.poolmanager)
        proxy_manager = adapter.proxy_manager_for("http://proxy.example.org:3128")
        check(proxy_manager)
        self.assertIs(adapter.proxy_manager_for("http://proxy.example.org:3128"), proxy_manager)
        check(proxy_manager)
        check(pickle.loads(pickle.dumps(adapter)).poolmanager)


class TestContentRange(unittest.TestCase):
    """Test parsing of Content-Range header."""

    def test_full_data(self):
        parsed = parse_content_range_header("bytes 123-2555/12345")
        self.assertEqual(parsed.range_start, 123)
        self.assertEqual(parsed.range_end, 2555)
        self.assertEqual(parsed.total, 12345)

        parsed = parse_content_range_header(" bytes    0-0/5  ")
        self.assertEqual(parsed.range_start, 0)
        self.assertEqual(parsed.range_end, 0)
        self.assertEqual(parsed.total, 5)

    def test_empty_total(self):
        parsed = parse_content_range_header("bytes 123-2555/*")
        self.assertEqual(parsed.range_start, 123)
        self.assertEqual(parsed.range_end, 2555)
        self.assertIsNone(parsed.total)

        parsed = parse_content_range_header(" bytes    0-0/*  ")
        self.assertEqual(parsed.range_start, 0)
        self.assertEqual(parsed.range_end, 0)
        self.assertIsNone(parsed.total)

    def test_empty_range(self):
        parsed = parse_content_range_header("bytes */12345")
        self.assertIsNone(parsed.range_start)
        self.assertIsNone(parsed.range_end)
        self.assertEqual(parsed.total, 12345)

        parsed = parse_content_range_header(" bytes    */5  ")
        self.assertIsNone(parsed.range_start)
        self.assertIsNone(parsed.range_end)
        self.assertEqual(parsed.total, 5)

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            parse_content_range_header("pages 0-10/12")


if __name__ == "__main__":
    unittest.main()
