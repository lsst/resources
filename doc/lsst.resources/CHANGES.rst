Resources 30.0.13 (2026-12-03)
==============================

Performance Enhancement
-----------------------

- Do not batch file fetches, to ensure fetch workers all stay busy (`DM-56881 <https://rubinobs.atlassian.net/browse/DM-56881>`_)
- ``HttpResourcePath`` now persists its cached ``requests.Session`` across context manager invocations so that underlying TCP/TLS connections remain open in the session pool instead of being closed at the end of each ``with`` block.
  Streaming responses in ``HttpResourcePath.read()`` and ``_as_local()`` are now wrapped in context managers to promptly return connections to the pool, and ``HttpReadResourceHandle`` caches redirected back-end storage URLs across range reads for non-dCache servers with ``If-Match`` validation and automatic front-end fallback.
  ``HttpResourcePath`` connection pools now share a pre-configured ``ssl.SSLContext`` via a custom ``HTTPAdapter``, eliminating repeated CA bundle and client certificate file reads when opening connections to redirected storage hosts.
  ``HttpResourcePath`` now defaults ``$LSST_HTTP_BACKEND_PERSISTENT_CONNECTIONS`` to ``0`` (rather than the worker count) and sends ``Connection: close`` on back-end requests unless back-end connection persistence is explicitly configured, while keeping front-end redirector connections persistent. (`DM-57094 <https://rubinobs.atlassian.net/browse/DM-57094>`_)
  Persistent HTTP connections that have been idle for longer than ``LSST_HTTP_IDLE_CONNECTION_TIMEOUT`` seconds (60 by default) are closed and replaced instead of reused.
  A connection silently dropped by the network, for example while a notebook was left idle, no longer makes the next request wait for the read timeout. (`DM-57102 <https://rubinobs.atlassian.net/browse/DM-57102>`_)
- Added optional parallel byte-range requests for HTTP downloads of files of 8 MiB or more.
  Set ``LSST_HTTP_DOWNLOAD_STREAMS`` to the number of streams to use per file (for example 4); the default of 1 keeps the single-request download and retains the previous behavior.
  The first range request also discovers the file size, so no separate size request is needed.
  This is independent of ``LSST_RESOURCES_NUM_WORKERS``. (`DM-57102 <https://rubinobs.atlassian.net/browse/DM-57102>`_)


Resources v30.0.12 (2026-10-27)
===============================

New Features
------------

- Added a new ``remote-test`` URI schema that can be used in test code to allow you to run tests where a local file URI is pretending to be a remote URI.
  This comes with a helper ``lsst.resources.tests.make_remote_test_uri`` to easily construct these URIs from a local file path. (`DM-55824 <https://rubinobs.atlassian.net/browse/DM-55824>`_)


Bug Fixes
---------

- ``ResourcePath.open()`` no longer raises ``ValueError`` when an ``encoding`` is supplied along with a binary mode.
  The encoding is now ignored for binary IO, as the documentation has always specified.
  This affects ``file`` URIs and any scheme opened with ``prefer_file_temporary=True``. (`DM-55832 <https://rubinobs.atlassian.net/browse/DM-55832>`_)
- ``clean_test_environment_for_s3()`` now also clears ``$AWS_REQUEST_CHECKSUM_CALCULATION`` and ``$AWS_RESPONSE_CHECKSUM_VALIDATION``, so that a site which disables checksums does not change the object metadata seen by tests. (`DM-56097 <https://rubinobs.atlassian.net/browse/DM-56097>`_)
- Opening a presigned S3 URL over HTTP no longer downloads the entire object into memory. (`DM-56138 <https://rubinobs.atlassian.net/browse/DM-56138>`_)
- The ``s3`` extra now requires the ``certifi`` library to ensure that updated CA certificates are available. (`DM-56681 <https://rubinobs.atlassian.net/browse/DM-56681>`_)


Performance Enhancement
-----------------------

- ``ResourcePath.mremove()``, ``ResourcePath.mexists()`` and ``ResourcePath.mtransfer()`` now send a batch of URIs to each worker rather than submitting one task per URI.
  The batch size is fixed per scheme rather than derived from how many URIs a call is given, so a batch never grows large enough that one worker drawing a run of slow URIs stalls the operation with no way to rebalance.
  A scheme sets it from the cost of one of its operations: a local file check is cheap enough that a batch has to reach a thousand URIs before threading it beats a loop in the calling thread, while a scheme whose every operation is a network round trip is worth overlapping immediately.
  Transfers batch separately from existence checks and removals, since a transfer costs far more and scales with a file size that is not known in advance.
  The upper bound on the number of workers is now set per scheme, so a scheme that holds no connection pool can raise it, and ``ResourcePath.mtransfer()`` now uses the bound for the target scheme instead of the global default.
  A batch of URIs that fits in a single chunk is handled in the calling thread rather than being given to a pool. (`DM-56097 <https://rubinobs.atlassian.net/browse/DM-56097>`_)
- ``ResourcePath.open()`` on a plain HTTP URL now passes the resource size already reported by the range-support probe to the returned handle.
  Seeking relative to the end of the resource no longer needs an extra request to ask the server for its size. (`DM-56138 <https://rubinobs.atlassian.net/browse/DM-56138>`_)


An API Removal or Deprecation
-----------------------------

- Removed support for the ``$LSST_RESOURCES_EXECUTOR`` environment variable.
  Bulk operations now always use a thread pool.
  Process pools were measured to be no faster for remote URIs and they silently discarded the undo actions registered by ``ResourcePath.mtransfer()`` on a caller's transaction, since those were recorded in the worker process and never reached the parent. (`DM-56097 <https://rubinobs.atlassian.net/browse/DM-56097>`_)


Resources v30.0.11 (2026-08-12)
===============================

Performance Enhancement
-----------------------

* Ranged GET requests over webDAV are now handled by per-endpoint specializations of the client's ``read_range`` method, so that dCache no longer reuses the connection to a pool mover, while XRootD and generic servers keep their connections open for reuse and release them explicitly when the file handle is closed.
  Request retry handling was also broadened to cover status, redirect, and other error categories, with a bounded redirect count to avoid infinite redirect loops. (`DM-55324 <https://rubinobs.atlassian.net/browse/DM-55324>`_)


Resources v30.0.10 (2026-07-20)
===============================

Bug Fixes
---------

* Fixed detection of XRootD WebDAV servers across different versions. (`DM-55517 <https://rubinobs.atlassian.net/browse/DM-55517>`_)

Resources v30.0.8 (2026-06-08)
==============================

Bug Fixes
---------

- Modified the WebDAV backend to no longer retry non-idempotent PUT requests.
  Retries were resulting in partial writes. (`DM-54885 <https://rubinobs.atlassian.net/browse/DM-54885>`_)

Resources v30.0.6 (2026-04-06)
==============================

New Features
------------

- Added a ``ResourcePath.get_info()`` method to provide a general interface for obtaining information about a resource including the size, modification date, and any checksums available. (`DM-52947 <https://rubinobs.atlassian.net/browse/DM-52947>`_)
- Made a significant improvement in the performance of the WebDAV interface. (`DM-53001 <https://rubinobs.atlassian.net/browse/DM-53001>`_)

Resources v30.0.0 (2026-01-15)
==============================

New Features
------------

- Added ``walk_up`` parameter to ``ResourcePath.relative_to`` to match the behavior of ``Path.relative_to``.
  Using ``walk_up=True`` allows ``..`` to be present in the returned string.
  The default is `False` to remain compatible with previous versions.
  This parameter can only be `True` for Python 3.12 and newer. (`DM-41256 <https://rubinobs.atlassian.net/browse/DM-41256>`_)
- Added ``eups:`` URI scheme.
  This scheme will use the EUPS ``$<PRODUCT>_DIR`` environment variables if set, else try to find the corresponding Python package and look for a ``resources`` directory inside it following the decisions made in `RFC-1090 <https://rubinobs.atlassian.net/browse/RFC-1090>`_.
  Additionally, if a URI starts with ``$PRODUCT_DIR`` it is automatically converted to an EUPS URI. (`DM-50997 <https://rubinobs.atlassian.net/browse/DM-50997>`_)


Bug Fixes
---------

- Fixed ``ResourcePath.write`` for schemeless URIs that had no directory component. (`DM-41256 <https://rubinobs.atlassian.net/browse/DM-41256>`_)
- Fixed an issue where ``S3ResourcePath.transfer_from(S3ResourcePath)`` would fail when the source and destination were using different S3 endpoints or sets of credentials. (`DM-51384 <https://rubinobs.atlassian.net/browse/DM-51384>`_)
- Two simultaneous copies without overwrite could both succeed in certain cases.
  This race condition has now been eliminated. (`DM-51540 <https://rubinobs.atlassian.net/browse/DM-51540>`_)


Miscellaneous Changes of Minor Interest
---------------------------------------

- Fixed bug where ``.parents()`` and ``.dirname()`` were incorrectly returning the fragment of the file. (`DM-51890 <https://rubinobs.atlassian.net/browse/DM-51890>`_)


Resources v29.1.0 (2025-06-13)
==============================

Miscellaneous Changes of Minor Interest
---------------------------------------

New Features
------------

- * Added ``ResourcePath.mtransfer()`` for doing multiple transfers in parallel.
    The number of workers can be controlled using the ``$LSST_RESOURCES_NUM_WORKERS`` environment variable.
  * ``transfer_from`` and ``as_local`` now have an additional parameter that can control whether implicit multithreading should be used for a single download.
  * ``as_local`` has a new parameter that can be used to explicitly specify the local download location.
    This can be used for ``transfer_from`` to allow the file to be downloaded to the local destination directory immediately. (`DM-31824 <https://rubinobs.atlassian.net/browse/DM-31824>`_)
- Added specialized support for schemes ``davs://`` and ``dav://`` hosted by storage endpoints implementing WebDAV protocol as described in `RFC-4918 HTTP Extensions for Web Distributed Authoring and Versioning (WebDAV) <http://www.webdav.org/specs/rfc4918.html>`_. (`DM-49784 <https://rubinobs.atlassian.net/browse/DM-49784>`_)
- Added new bulk removal API: ``ResourcePath.mremove()``.
  This can be 10 times faster than calling ``remove()`` in a loop. (`DM-50724 <https://rubinobs.atlassian.net/browse/DM-50724>`_)


Miscellaneous Changes of Minor Interest
---------------------------------------

- It is now possible to control how bulk APIs such as ``mexists()`` and ``mtransfer()`` work.
  Added ``$LSST_RESOURCES_NUM_WORKERS`` environment variable to specify how many workers should be used.
  The default is derived from the number of CPUs but capped at 10.
  Also the ``mexists()`` method has an explicit parameter to allow the number of workers to be specified.
  Added ``$LSST_RESOURCES_EXECUTOR`` to specify how the jobs should be executed.
  The default is ``threads`` (which is the same as used previously) but on Linux more performance may be achievable by setting this environment variable to ``process``. (`DM-50074 <https://rubinobs.atlassian.net/browse/DM-50074>`_)
- * Fixed problem with multiple ``flush()`` calls with S3 resource handle for small chunks.
  * Fixed bug in File resource handle where ``flush()`` was mistakenly calling ``close()``. (`DM-51087 <https://rubinobs.atlassian.net/browse/DM-51087>`_)

Resources v29.0.0 (2025-03-25)
==============================

New Features
------------

- * Modified ``ResourcePath.join()`` to propagate fragments from the given path to the joined path.
    This now means that if the ``ResourcePath`` constructor finds a fragment that fragment will be used.
    Previously the fragment was dropped if a ``ResourcePath`` was given that had a fragment, or the fragment was treated as part of the filename if a plain string was given.
    This change means that filenames can no longer include ``#`` characters.
  * Added new ``ResourcePath.unquoted_fragment`` property to get the unquoted fragment. (`DM-46776 <https://rubinobs.atlassian.net/browse/DM-46776>`_)


Resources v28.0.0 (2024-11-20)
==============================

New Features
------------

- Added a new method ``ResourcePath.to_fsspec()`` to return ``fsspec`` file system objects suitable for use in packages such as Astropy and Pyarrow. (`DM-44547 <https://rubinobs.atlassian.net/browse/DM-44547>`_)
- Added a ``.name`` (string) property to the handles returned by ``ResourcePath.open()``.
  Previously only the handle for local files had this property. (`DM-44762 <https://rubinobs.atlassian.net/browse/DM-44762>`_)
- Added support for the ``LSST_S3_USE_THREADS`` environment variable to control multithreading for S3 uploads, in addition to downloads. (`DM-46139 <https://rubinobs.atlassian.net/browse/DM-46139>`_)


Bug Fixes
---------

- Fixed the usage of ``SEEK_END`` in S3 and HTTP resource path handles. (`DM-44486 <https://rubinobs.atlassian.net/browse/DM-44486>`_)
- If there is no environment variable set explicitly declaring the directory to use for temporary files, ``HttpResourcePath`` now creates temporary files in the system default temporary directory instead of the current working directory. (`DM-44840 <https://rubinobs.atlassian.net/browse/DM-44840>`_)


Miscellaneous Changes of Minor Interest
---------------------------------------

- ``S3ResourceHandle`` now correctly converts ``NoSuchKey`` exception to ``FileNotFoundError`` when a read is attempted. (`DM-45732 <https://rubinobs.atlassian.net/browse/DM-45732>`_)


Resources 27.0.0 (2024-05-28)
=============================

This release requires Python 3.11 or newer.

New Features
------------

- Added methods to ResourcePath for generating presigned HTTP URLs: ``generate_presigned_get_url`` and ``generate_presigned_put_url``.  These are currently only implemented for S3. (`DM-41879 <https://rubinobs.atlassian.net/browse/DM-41879>`_)
- The ``forceDirectory`` flag now has three states.
  As before `True` indicates that it is known that the URI refers to a directory-like entity.
  Now `False` indicates that it is known that the URI refers to a file-like entity.
  `None` is the new default and that indicates that the caller does not know and that the status should be inferred either by checking the file system or looking for a trailing ``/``.
  It is now an error to create a ``ResourcePath`` which has a trailing ``/`` but with ``forceDirectory=False``. (`DM-42306 <https://rubinobs.atlassian.net/browse/DM-42306>`_)
- ``S3ResourcePath`` now supports using multiple S3 endpoints simultaneously.  This is configured using URIs in the form ``s3://profile@bucket/path`` and environment variables ``LSST_RESOURCES_S3_PROFILE_<profile>=https://<access key ID>:<secret key>@<s3 endpoint hostname>``. (`DM-42704 <https://rubinobs.atlassian.net/browse/DM-42704>`_)
- Allow threading of S3 downloads to be turned off by setting either the ``LSST_S3_USE_THREADS`` environment variable or the ``S3ResourcePath.use_threads`` class member. (`PREOPS-4765 <https://rubinobs.atlassian.net/browse/PREOPS-4765>`_)


Bug Fixes
---------

- When the process's filesystem umask set to a restrictive value like 0222, ``transfer_from``, ``write``, and ``mkdir`` no longer fail due to incorrect permissions on newly-created parent directories. (`DM-41112 <https://rubinobs.atlassian.net/browse/DM-41112>`_)
- Installing optional dependencies for ``s3`` and ``https`` will no longer pull in libraries only required for running unit tests (``moto`` and ``responses``). (`DM-41547 <https://rubinobs.atlassian.net/browse/DM-41547>`_)
- ``HttpResourcePath.exists()`` and ``HttpResourcePath.size()`` now work for S3 HTTP URLs pre-signed for GET. (`DM-42522 <https://rubinobs.atlassian.net/browse/DM-42522>`_)
- ``ResourePath.root_uri()`` now strips query parameters and fragments from the URL.  This fixes a memory leak where ``HttpResourcePath`` would create and cache a new HTTP session for each different set of query parameters. (`DM-43739 <https://rubinobs.atlassian.net/browse/DM-43739>`_)


Performance Enhancement
-----------------------

- * Schemeless URIs no longer check the file system on construction.
  * Both ``getExtension`` and ``relativeToPathRoot`` have been rewritten to no longer use `pathlib`.
  * It is now possible to declare that a URI is file-like on construction. Use ``forceDirectory=False``. (`DM-42306 <https://rubinobs.atlassian.net/browse/DM-42306>`_)


Miscellaneous Changes of Minor Interest
---------------------------------------

- * ``getExtension()`` now works for directories. (`DM-42306 <https://rubinobs.atlassian.net/browse/DM-42306>`_)


An API Removal or Deprecation
-----------------------------

- Deprecated ``clean_test_environment``, ``setAwsEnvCredentials``, and ``unsetAwsEnvCredentials`` from the ``s3utils`` submodule.  The new function ``clean_test_environment_for_s3`` replaces these. (`DM-41879 <https://rubinobs.atlassian.net/browse/DM-41879>`_)


Resources v26.0.0 (2023-09-22)
==============================

This package now requires Python 3.10 and newer.

New Features
------------

- ``resource`` URI schemes now use `importlib.resources` (or ``importlib_resources``) rather than the deprecated ``pkg_resources``.
  Due to this change, ``resource`` URI schemes now also support ``walk`` and ``findFileResources``. (`DM-33528 <https://rubinobs.atlassian.net/browse/DM-33528>`_)
- * Modified the way that a schemeless absolute URI behaves such that we now always convert it to a ``file`` URI.
  * The ``root`` parameter can now use any ``ResourcePath`` scheme such that a relative URI can be treated as a URI relative to, for example, a S3 or WebDAV root. (`DM-38552 <https://rubinobs.atlassian.net/browse/DM-38552>`_)
- The ``LSST_DISABLE_BUCKET_VALIDATION`` environment variable can now be set to disable validation of S3 bucket names, allowing Ceph multi-tenant colon-separated names to be used. (`DM-38742 <https://rubinobs.atlassian.net/browse/DM-38742>`_)
- * Added support for ``as_local`` for Python package resource URIs.
  * Added explicit ``isdir()`` implementation for Python package resources. (`DM-39044 <https://rubinobs.atlassian.net/browse/DM-39044>`_)


Bug Fixes
---------

- Fixed problem where a fragment associated with a schemeless URI was erroneously being quoted. (`DM-35695 <https://rubinobs.atlassian.net/browse/DM-35695>`_)
- Fixed invalid endpoint error in the ``FileReadWriteTestCase`` test when the ``S3_ENDPOINT_URL`` environment variable is set to an invalid endpoint. (`DM-37439 <https://rubinobs.atlassian.net/browse/DM-37439>`_)
- * Fixed EOF detection with S3 and HTTP resource handles when using repeated ``read()``.
  * Ensured that HTTP reads with resource handles using byte ranges correctly disable remote compression. (`DM-38589 <https://rubinobs.atlassian.net/browse/DM-38589>`_)
- Reorganized ``mexists()`` implementation to allow S3 codepath to ensure that a client object was created before using multi-threading. (`DM-40762 <https://rubinobs.atlassian.net/browse/DM-40762>`_)


Miscellaneous Changes of Minor Interest
---------------------------------------

- ``ResourcePathExpression`` can now be used in an `isinstance` call on Python 3.10 and newer. (`DM-38492 <https://rubinobs.atlassian.net/browse/DM-38492>`_)


An API Removal or Deprecation
-----------------------------

- Dropped support for Python 3.8 and 3.9. (`DM-39791 <https://rubinobs.atlassian.net/browse/DM-39791>`_)


Resources v25.0.0 (2023-02-27)
==============================

Miscellaneous Changes of Minor Interest
---------------------------------------

- For file copies with ``transfer_from()`` an attempt is now made to make the copies atomic by using `os.rename` with a temporary intermediate.
  Moves now explicitly prefer `os.rename` and will fall back to an atomic copy before deletion if needed.
  This is useful if multiple processes are trying to copy to the same destination file. (`DM-36412 <https://rubinobs.atlassian.net/browse/DM-36412>`_)
- Added ``allow_redirects=True`` to WebDAV HEAD requests since the default is ``False``.
  This is needed when interacting with WebDAV storage systems which have a frontend redirecting to backend servers. (`DM-36799 <https://rubinobs.atlassian.net/browse/DM-36799>`_)


Resources v24.0.0 (2022-08-26)
==============================

New Features
------------

- This package is now available on `PyPI as lsst-resources <https://pypi.org/project/lsst-resources/>`_.
- The ``lsst.daf.butler.ButlerURI`` code has been extracted from the ``daf_butler`` package and made into a standalone package. It is now known as `lsst.resources.ResourcePath` and distributed in the ``lsst-resources`` package.
- Add support for Google Cloud Storage access using the ``gs`` URI scheme. (`DM-27355 <https://rubinobs.atlassian.net/browse/DM-27355>`_)
- Builds using ``setuptools`` now calculate versions from the Git repository, including the use of alpha releases for those associated with weekly tags. (`DM-32408 <https://rubinobs.atlassian.net/browse/DM-32408>`_)
- Add an `open` method that returns a file-like buffer wrapped by a context manager. (`DM-32842 <https://rubinobs.atlassian.net/browse/DM-32842>`_)
- Major cleanup of the WebDAV interface:

  * Improve client timeout and retries.
  * Improve management of persistent connections to avoid exhausting server
    resources when there are thousands of simultaneous clients.
  * Rename environment variables previously named ``LSST_BUTLER_*`` by:

      * ``LSST_HTTP_CACERT_BUNDLE``
      * ``LSST_HTTP_AUTH_BEARER_TOKEN``
      * ``LSST_HTTP_AUTH_CLIENT_CERT``
      * ``LSST_HTTP_AUTH_CLIENT_KEY``
      * ``LSST_HTTP_PUT_SEND_EXPECT_HEADER`` (`DM-33769 <https://rubinobs.atlassian.net/browse/DM-33769>`_)


Miscellaneous Changes of Minor Interest
---------------------------------------

- Reorganize test code to enhance code reuse and allow new schemes to make use of existing tests. (`DM-33394 <https://rubinobs.atlassian.net/browse/DM-33394>`_)
- Attempt to catch 429 Retry client error in S3 interface.
  This code is not caught by ``botocore`` itself since it is not part of the AWS standard but Google can generate it. (`DM-33597 <https://rubinobs.atlassian.net/browse/DM-33597>`_)
- When walking the local file system symlinks to directories are now followed. (`DM-35446 <https://rubinobs.atlassian.net/browse/DM-35446>`_)
