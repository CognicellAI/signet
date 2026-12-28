"""One connection per request. Check the connected peer before writing headers."""
import os
from pathlib import Path
import socket
import stat
import struct
import sys

import httpx


def check_path(directory: Path) -> None:
    for path, kind, mode in ((directory, stat.S_ISDIR, 0o700), (directory / "owner.sock", stat.S_ISSOCK, 0o600)):
        info = path.lstat()
        if not kind(info.st_mode) or stat.S_IMODE(info.st_mode) != mode or info.st_uid != os.geteuid():
            raise httpx.ConnectError("Unsafe wallet directory or owner socket")


def peer_uid(sock: socket.socket) -> int:
    if sys.platform.startswith("linux"):
        return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    if sys.platform == "darwin":
        # Darwin LOCAL_PEERCRED returns struct xucred (version, uid, groups).
        version, uid = struct.unpack_from("II", sock.getsockopt(0, 1, 128))
        if version == 0:
            return uid
    raise httpx.ConnectError("Unsupported owner socket peer identity")


class LocalTransport(httpx.AsyncHTTPTransport):
    def __init__(self, directory: Path):
        self.directory = directory
        super().__init__(uds=str(directory / "owner.sock"), limits=httpx.Limits(max_keepalive_connections=0))

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        try:
            check_path(self.directory)
        except OSError as exc:
            raise httpx.ConnectError("Owner socket unavailable") from exc
        verified = False

        async def verify(event: str, info: dict) -> None:
            nonlocal verified
            if event == "connection.connect_unix_socket.complete":
                stream = info["return_value"]
                try:
                    if peer_uid(stream.get_extra_info("socket")) != os.geteuid():
                        raise httpx.ConnectError("Unexpected owner listener")
                    verified = True
                except Exception:
                    await stream.aclose()
                    raise
            if event.endswith("send_request_headers.started") and not verified:
                raise httpx.ConnectError("Unverified owner listener")

        request.extensions["trace"] = verify
        return await super().handle_async_request(request)
