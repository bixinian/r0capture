# Copyright 2017 Google Inc. All Rights Reserved.

# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Decrypts and logs a process's SSL traffic.
Hooks the functions SSL_read() and SSL_write() in a given process and logs the
decrypted data to the console and/or to PCAP and HAR files.
  Typical usage example:
  ssl_log("wget", pcap="log.pcap", har="log.har", verbose=True)
Dependencies:
  frida (https://www.frida.re/):
    sudo pip install frida
  hexdump (https://bitbucket.org/techtonik/hexdump/) if using verbose output:
    sudo pip install hexdump
  hpack for HTTP/2 HAR decoding:
    pip install hpack
"""

__author__ = "geffner@google.com (Jason Geffner)"
__version__ = "2.1.8-har"

"""
# r0capture

ID: r0ysue

安卓应用层抓包通杀脚本

https://github.com/r0ysue/r0capture

## 简介

- 仅限安卓平台，测试安卓7、8、9、10 可用 ；
- 无视所有证书校验或绑定，无视任何证书；
- 通杀TCP/IP四层模型中的应用层中的全部协议；
- 通杀协议包括：Http,WebSocket,Ftp,Xmpp,Imap,Smtp,Protobuf等等、以及它们的SSL版本；
- 通杀所有应用层框架，包括HttpUrlConnection、Okhttp1/3/4、Retrofit/Volley等等；
"""

# Windows版本需要安装库：
# pip install 'win_inet_pton'
# pip install hexdump
import argparse
import base64
import copy
import datetime
import gzip
import json
import math
import os
import pprint
import queue
import random
import re
import signal
import socket
import struct
import sys
import threading
import time
import zlib
from collections import deque
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit

import frida
from loguru import logger

try:
    from hpack import Decoder as HpackDecoder
except ImportError:
    HpackDecoder = None

try:
    if os.name == 'nt':
        import win_inet_pton
except ImportError:
    # win_inet_pton import error
    pass

hexdump = None
try:
    import myhexdump as hexdump # pylint: disable=g-import-not-at-top
except ImportError:
    pass
try:
    from shutil import get_terminal_size as get_terminal_size
except:
    try:
        from backports.shutil_get_terminal_size import get_terminal_size as get_terminal_size
    except:
        pass

try:
    import click
except:
    class click:
        @staticmethod
        def secho(message=None, **kwargs):
            print(message)

        @staticmethod
        def style(**kwargs):
            raise Exception("unsupported style")
banner = """
--------------------------------------------------------------------------------------------
           .oooo.                                      .
          d8P'`Y8b                                   .o8
oooo d8b 888    888  .ooooo.   .oooo.   oo.ooooo.  .o888oo oooo  oooo  oooo d8b  .ooooo.
`888""8P 888    888 d88' `"Y8 `P  )88b   888' `88b   888   `888  `888  `888""8P d88' `88b
 888     888    888 888        .oP"888   888   888   888    888   888   888     888ooo888
 888     `88b  d88' 888   .o8 d8(  888   888   888   888 .  888   888   888     888    .o
d888b     `Y8bd8P'  `Y8bod8P' `Y888""8o  888bod8P'   "888"  `V88V"V8P' d888b    `Y8bod8P'
                                         888
                                        o888o
                    https://github.com/r0ysue/r0capture
--------------------------------------------------------------------------------------------\n
"""


def show_banner():
    colors = ['bright_red', 'bright_green', 'bright_blue', 'cyan', 'magenta']
    try:
        click.style('color test', fg='bright_red')
    except:
        colors = ['red', 'green', 'blue', 'cyan', 'magenta']
    try:
        columns = get_terminal_size().columns
        if columns >= len(banner.splitlines()[1]):
            for line in banner.splitlines():
                click.secho(line, fg=random.choice(colors))
    except:
        pass


# ssl_session[<SSL_SESSION id>] = (<bytes sent by client>,
#                                  <bytes sent by server>)
ssl_sessions = {}

HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
TRAFFIC_FUNCTIONS = {"SSL_read", "SSL_write", "HTTP_recv", "HTTP_send"}


def _iter_capture_records(payload, data, received_at=None):
    """Yield (timestamp, metadata, bytes) for old and batched Frida messages.

    Batched messages are deliberately validated record-by-record. A malformed
    offset from one hook event must not discard the other events in the same
    transport packet or terminate the capture worker.
    """
    received_at = time.time() if received_at is None else received_at
    packed = bytes(data or b"")
    if not isinstance(payload, dict) or not payload.get("r0capture_batch"):
        yield received_at, payload if isinstance(payload, dict) else {}, packed
        return

    records = payload.get("records")
    if not isinstance(records, list):
        logger.error("Frida capture batch has no records array")
        return
    for index, raw_record in enumerate(records):
        try:
            if not isinstance(raw_record, dict):
                raise ValueError("record is not an object")
            record = dict(raw_record)
            offset = int(record.pop("batch_offset"))
            length = int(record.pop("batch_length"))
            if offset < 0 or length < 0 or offset > len(packed) or offset + length > len(packed):
                raise ValueError(
                    "offset=%d length=%d packed=%d" % (offset, length, len(packed))
                )
            captured_at = received_at
            raw_time = record.pop("captured_at_ms", None)
            if raw_time is not None:
                captured_at = float(raw_time) / 1000.0
                if not math.isfinite(captured_at):
                    raise ValueError("captured_at_ms is not finite")
            yield captured_at, record, packed[offset:offset + length]
        except (KeyError, TypeError, ValueError, OverflowError) as error:
            logger.error("Frida capture batch record {} rejected: {}", index, error)


def _ipv4(value):
    """Converts the integer address emitted by script.js to dotted IPv4."""
    try:
        return socket.inet_ntop(socket.AF_INET, struct.pack(">I", int(value) & 0xFFFFFFFF))
    except (OSError, struct.error, TypeError, ValueError):
        return "0.0.0.0"


def _iso8601(timestamp):
    # HAR accepts any ISO-8601 timestamp with an explicit offset.  Writing UTC
    # (``Z``) was technically correct, but made a 12:22 China Standard Time
    # capture appear as 04:22 and looked like stale traffic.  Keep the same
    # epoch while rendering it in the workstation's local timezone.
    return datetime.datetime.fromtimestamp(
        timestamp, datetime.timezone.utc
    ).astimezone().isoformat(timespec="milliseconds")


def _header_value(headers, name, default=""):
    wanted = name.lower()
    for header_name, value in headers:
        if header_name.lower() == wanted:
            return value
    return default


def _har_headers(headers):
    return [{"name": name, "value": value} for name, value in headers]


def _har_cookies(headers, response=False):
    result = []
    wanted = "set-cookie" if response else "cookie"
    for name, value in headers:
        if name.lower() != wanted:
            continue
        try:
            cookie = SimpleCookie()
            cookie.load(value)
            for morsel in cookie.values():
                item = {"name": morsel.key, "value": morsel.value}
                if response:
                    for key in ("path", "domain"):
                        if morsel[key]:
                            item[key] = morsel[key]
                    item["httpOnly"] = bool(morsel["httponly"])
                    item["secure"] = bool(morsel["secure"])
                result.append(item)
        except Exception:
            # A malformed cookie must not prevent the capture from being saved.
            pass
    return result


def _decompress_body(body, headers):
    encoding = _header_value(headers, "content-encoding").lower().strip()
    try:
        if encoding == "gzip":
            return gzip.decompress(body)
        if encoding == "deflate":
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
        if encoding == "br":
            try:
                import brotli
                return brotli.decompress(body)
            except ImportError:
                return body
    except Exception:
        return body
    return body


def _body_text(body, headers):
    """Returns (text, encoding, decoded_size, compression)."""
    raw_body = bytes(body or b"")
    decoded_body = _decompress_body(raw_body, headers)
    content_type = _header_value(headers, "content-type").lower()
    charset_match = re.search(r"charset\s*=\s*[\"']?([^;\s\"']+)", content_type)
    charset = charset_match.group(1) if charset_match else "utf-8"
    textual = (
        content_type.startswith("text/")
        or any(marker in content_type for marker in (
            "json", "xml", "javascript", "x-www-form-urlencoded", "graphql", "html"
        ))
    )
    try:
        text = decoded_body.decode(charset)
        control_count = sum(ord(char) < 9 or 13 < ord(char) < 32 for char in text)
        if textual or not text or control_count <= max(1, len(text) // 100):
            return text, None, len(decoded_body), len(decoded_body) - len(raw_body)
    except (LookupError, UnicodeDecodeError):
        pass
    return (
        base64.b64encode(raw_body).decode("ascii"),
        "base64",
        len(raw_body),
        0,
    )


def _request_url(method, target, headers, secure, server_ip, server_port):
    if target.startswith("http://") or target.startswith("https://"):
        return target
    host = _header_value(headers, "host") or server_ip
    if method.upper() == "CONNECT":
        authority = target or host
        return "https://%s/" % authority
    scheme = "https" if secure else "http"
    default_port = 443 if secure else 80
    if ":" not in host and server_port and server_port != default_port:
        host = "%s:%d" % (host, server_port)
    if not target.startswith("/"):
        target = "/" + target
    return "%s://%s%s" % (scheme, host, target)


def _new_transaction(http_version, server_ip, connection_id, stream_id=None):
    return {
        "http_version": http_version,
        "server_ip": server_ip,
        "connection_id": connection_id,
        "stream_id": stream_id,
        "method": "UNKNOWN",
        "url": "",
        "request_headers": [],
        "request_body": b"",
        "request_start": None,
        "request_end": None,
        "status": 0,
        "status_text": "",
        "response_headers": [],
        "response_body": b"",
        "response_start": None,
        "response_end": None,
        "complete": False,
        "errors": [],
    }


def _transaction_to_har(transaction):
    request_start = transaction.get("request_start") or transaction.get("response_start") or time.time()
    request_end = transaction.get("request_end") or request_start
    response_start = transaction.get("response_start") or request_end
    response_end = transaction.get("response_end") or response_start
    send_time = max(0.0, (request_end - request_start) * 1000.0)
    wait_time = max(0.0, (response_start - request_end) * 1000.0)
    receive_time = max(0.0, (response_end - response_start) * 1000.0)

    request_headers = transaction.get("request_headers", [])
    response_headers = transaction.get("response_headers", [])
    request_body = bytes(transaction.get("request_body") or b"")
    response_body = bytes(transaction.get("response_body") or b"")
    url = transaction.get("url") or "http://%s/" % transaction.get("server_ip", "0.0.0.0")

    request = {
        "method": transaction.get("method") or "UNKNOWN",
        "url": url,
        "httpVersion": transaction.get("http_version") or "HTTP/1.1",
        "cookies": _har_cookies(request_headers),
        "headers": _har_headers(request_headers),
        "queryString": [
            {"name": name, "value": value}
            for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)
        ],
        "headersSize": -1,
        "bodySize": len(request_body),
    }
    if request_body:
        request_text, request_encoding, _, _ = _body_text(request_body, request_headers)
        request["postData"] = {
            "mimeType": _header_value(request_headers, "content-type", "application/octet-stream"),
            "text": request_text,
        }
        if request_encoding:
            request["postData"]["_encoding"] = request_encoding

    response_text, response_encoding, decoded_size, compression = _body_text(
        response_body, response_headers
    )
    content = {
        "size": decoded_size,
        "mimeType": _header_value(response_headers, "content-type", "application/octet-stream"),
        "text": response_text,
    }
    if response_encoding:
        content["encoding"] = response_encoding
    if compression:
        content["compression"] = compression

    response = {
        "status": int(transaction.get("status") or 0),
        "statusText": transaction.get("status_text") or "",
        "httpVersion": transaction.get("http_version") or "HTTP/1.1",
        "cookies": _har_cookies(response_headers, response=True),
        "headers": _har_headers(response_headers),
        "content": content,
        "redirectURL": _header_value(response_headers, "location"),
        "headersSize": -1,
        "bodySize": len(response_body),
    }

    connection_id = transaction.get("connection_id", "")
    entry = {
        "startedDateTime": _iso8601(request_start),
        "time": send_time + wait_time + receive_time,
        "request": request,
        "response": response,
        "cache": {},
        "timings": {
            "blocked": -1,
            "dns": -1,
            "connect": -1,
            "ssl": -1,
            "send": send_time,
            "wait": wait_time,
            "receive": receive_time,
        },
        "serverIPAddress": transaction.get("server_ip", ""),
        "connection": connection_id,
        "_r0capture": {
            "complete": bool(transaction.get("complete")),
            "errors": transaction.get("errors", []),
        },
    }
    # r0capture prefixes native connection IDs with the originating PID.  Put
    # it in explicit metadata as well so HAR viewers and downstream scripts do
    # not have to infer the source process from the opaque connection string.
    process_prefix = str(connection_id).split(":", 1)[0]
    if process_prefix.isdigit():
        entry["_r0capture"]["processId"] = int(process_prefix)
    if transaction.get("stream_id") is not None:
        entry["_r0capture"]["http2StreamId"] = transaction["stream_id"]
    if transaction.get("pushed"):
        entry["_r0capture"]["serverPush"] = True
    return entry


def _find_header_end(data):
    position = data.find(b"\r\n\r\n")
    if position >= 0:
        return position, 4
    position = data.find(b"\n\n")
    if position >= 0:
        return position, 2
    return None


def _parse_header_block(raw_header, is_request):
    lines = re.split(br"\r?\n", raw_header)
    if not lines:
        raise ValueError("empty HTTP header block")
    start_line = lines[0].decode("iso-8859-1", errors="replace")
    headers = []
    for raw_line in lines[1:]:
        if not raw_line:
            continue
        if raw_line[:1] in (b" ", b"\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + " " + raw_line.strip().decode("iso-8859-1", errors="replace"))
            continue
        if b":" not in raw_line:
            continue
        name, value = raw_line.split(b":", 1)
        headers.append((
            name.decode("iso-8859-1", errors="replace").strip(),
            value.decode("iso-8859-1", errors="replace").strip(),
        ))
    if is_request:
        parts = start_line.split(" ", 2)
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            raise ValueError("invalid HTTP request line: %s" % start_line)
        return {
            "method": parts[0],
            "target": parts[1],
            "version": parts[2],
            "headers": headers,
        }
    parts = start_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise ValueError("invalid HTTP response line: %s" % start_line)
    return {
        "version": parts[0],
        "status": int(parts[1]),
        "reason": parts[2] if len(parts) > 2 else "",
        "headers": headers,
    }


def _parse_chunked(data):
    position = 0
    decoded = bytearray()
    while True:
        line_end = data.find(b"\r\n", position)
        separator_length = 2
        if line_end < 0:
            line_end = data.find(b"\n", position)
            separator_length = 1
        if line_end < 0:
            return None
        size_line = data[position:line_end].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            raise ValueError("invalid HTTP chunk size")
        position = line_end + separator_length
        if chunk_size == 0:
            if data[position:position + 2] == b"\r\n":
                return bytes(decoded), position + 2
            if data[position:position + 1] == b"\n":
                return bytes(decoded), position + 1
            trailer_end = _find_header_end(data[position:])
            if trailer_end is None:
                return None
            trailer_position, trailer_separator = trailer_end
            return bytes(decoded), position + trailer_position + trailer_separator
        if len(data) < position + chunk_size:
            return None
        decoded.extend(data[position:position + chunk_size])
        position += chunk_size
        if data[position:position + 2] == b"\r\n":
            position += 2
        elif data[position:position + 1] == b"\n":
            position += 1
        else:
            if len(data) <= position + 1:
                return None
            raise ValueError("invalid HTTP chunk terminator")


class _Http1DirectionParser:
    def __init__(self, is_request, on_message, response_body_policy=None):
        self.is_request = is_request
        self.on_message = on_message
        self.response_body_policy = response_body_policy
        self.buffer = bytearray()
        self.buffer_start = None
        self.last_timestamp = None
        self.current = None

    def feed(self, data, timestamp):
        if data:
            if not self.buffer:
                self.buffer_start = timestamp
            self.buffer.extend(data)
        self.last_timestamp = timestamp
        self._drain()

    def _consume(self, size):
        del self.buffer[:size]
        if self.buffer:
            self.buffer_start = self.last_timestamp
        else:
            self.buffer_start = None

    def _body_mode(self, message):
        headers = message["headers"]
        transfer_encoding = _header_value(headers, "transfer-encoding").lower()
        content_length = _header_value(headers, "content-length")
        if not self.is_request:
            status = message["status"]
            if 100 <= status < 200 or status in (204, 304):
                return "none", 0
            if self.response_body_policy and self.response_body_policy(message):
                return "none", 0
        if "chunked" in transfer_encoding:
            return "chunked", None
        if content_length:
            try:
                return "length", max(0, int(content_length))
            except ValueError:
                pass
        if self.is_request:
            return "none", 0
        return "close", None

    def _resynchronize(self):
        pattern = br"(?:^|\r?\n)([A-Z][A-Z0-9_-]{1,19} [^\r\n]+ HTTP/1\.[01]\r?\n)" if self.is_request else br"(?:^|\r?\n)(HTTP/1\.[01] [0-9]{3}(?: [^\r\n]*)?\r?\n)"
        match = re.search(pattern, bytes(self.buffer))
        if match:
            start = match.start(1)
            self._consume(start)
            return True
        if len(self.buffer) > 65536:
            self._consume(len(self.buffer) - 8192)
        return False

    def _drain(self):
        while True:
            if self.current is None:
                header_end = _find_header_end(self.buffer)
                if header_end is None:
                    return
                position, separator_length = header_end
                raw_header = bytes(self.buffer[:position])
                start_timestamp = self.buffer_start or self.last_timestamp or time.time()
                try:
                    message = _parse_header_block(raw_header, self.is_request)
                except (ValueError, UnicodeError):
                    if not self._resynchronize():
                        return
                    continue
                self._consume(position + separator_length)
                mode, length = self._body_mode(message)
                self.current = {
                    "message": message,
                    "mode": mode,
                    "length": length,
                    "start": start_timestamp,
                }

            mode = self.current["mode"]
            if mode == "none":
                self._finish(b"")
                continue
            if mode == "length":
                length = self.current["length"]
                if len(self.buffer) < length:
                    return
                body = bytes(self.buffer[:length])
                self._consume(length)
                self._finish(body)
                continue
            if mode == "chunked":
                try:
                    parsed = _parse_chunked(bytes(self.buffer))
                except ValueError as error:
                    self.current["message"].setdefault("errors", []).append(str(error))
                    parsed = (bytes(self.buffer), len(self.buffer))
                if parsed is None:
                    return
                body, consumed = parsed
                self._consume(consumed)
                self._finish(body)
                continue
            # A response without Content-Length or chunking ends at connection close.
            return

    def _finish(self, body):
        current = self.current
        self.current = None
        message = current["message"]
        message["body"] = body
        message["start"] = current["start"]
        message["end"] = self.last_timestamp or current["start"]
        self.on_message(message)

    def close(self, timestamp):
        self.last_timestamp = timestamp
        if self.current is not None and self.current["mode"] == "close":
            body = bytes(self.buffer)
            self._consume(len(self.buffer))
            self._finish(body)
        self._drain()


class _Http1Connection:
    def __init__(self, secure, server_ip, server_port, connection_id, entry_sink):
        self.secure = secure
        self.server_ip = server_ip
        self.server_port = server_port
        self.connection_id = connection_id
        self.entry_sink = entry_sink
        self.pending = deque()
        self.request_parser = _Http1DirectionParser(True, self._on_request)
        self.response_parser = _Http1DirectionParser(
            False, self._on_response, self._response_has_no_body
        )

    def _response_has_no_body(self, message):
        if not self.pending:
            return False
        method = self.pending[0].get("method", "").upper()
        return method == "HEAD" or (method == "CONNECT" and 200 <= message["status"] < 300)

    def _on_request(self, message):
        transaction = _new_transaction(
            message["version"], self.server_ip, self.connection_id
        )
        transaction.update({
            "method": message["method"],
            "url": _request_url(
                message["method"], message["target"], message["headers"],
                self.secure, self.server_ip, self.server_port
            ),
            "request_headers": message["headers"],
            "request_body": message["body"],
            "request_start": message["start"],
            "request_end": message["end"],
        })
        transaction["errors"].extend(message.get("errors", []))
        self.pending.append(transaction)

    def _on_response(self, message):
        if 100 <= message["status"] < 200 and message["status"] != 101:
            return
        if self.pending:
            transaction = self.pending.popleft()
        else:
            transaction = _new_transaction(
                message["version"], self.server_ip, self.connection_id
            )
            transaction["request_start"] = message["start"]
            transaction["request_end"] = message["start"]
            transaction["url"] = _request_url(
                "UNKNOWN", "/", [], self.secure, self.server_ip, self.server_port
            )
            transaction["errors"].append("response captured without its request")
        transaction.update({
            "http_version": message["version"],
            "status": message["status"],
            "status_text": message["reason"],
            "response_headers": message["headers"],
            "response_body": message["body"],
            "response_start": message["start"],
            "response_end": message["end"],
            "complete": True,
        })
        transaction["errors"].extend(message.get("errors", []))
        self.entry_sink(transaction)

    def feed(self, direction, data, timestamp):
        if direction == "out":
            self.request_parser.feed(data, timestamp)
        else:
            self.response_parser.feed(data, timestamp)

    def close(self, timestamp):
        self.request_parser.close(timestamp)
        self.response_parser.close(timestamp)
        while self.pending:
            transaction = self.pending.popleft()
            transaction["response_start"] = transaction["request_end"]
            transaction["response_end"] = timestamp
            transaction["errors"].append("capture ended before response completed")
            self.entry_sink(transaction)


class _Http2Side:
    def __init__(self):
        self.buffer = bytearray()
        self.decoder = HpackDecoder()
        self.preface_checked = False
        self.continuation = None


class _Http2Connection:
    FRAME_DATA = 0x0
    FRAME_HEADERS = 0x1
    FRAME_RST_STREAM = 0x3
    FRAME_SETTINGS = 0x4
    FRAME_PUSH_PROMISE = 0x5
    FRAME_GOAWAY = 0x7
    FRAME_CONTINUATION = 0x9

    FLAG_END_STREAM = 0x1
    FLAG_END_HEADERS = 0x4
    FLAG_PADDED = 0x8
    FLAG_PRIORITY = 0x20

    def __init__(self, secure, server_ip, server_port, connection_id, entry_sink):
        self.secure = secure
        self.server_ip = server_ip
        self.server_port = server_port
        self.connection_id = connection_id
        self.entry_sink = entry_sink
        self.sides = {"out": _Http2Side(), "in": _Http2Side()}
        self.streams = {}

    def _transaction(self, stream_id, timestamp):
        transaction = self.streams.get(stream_id)
        if transaction is None:
            transaction = _new_transaction(
                "HTTP/2", self.server_ip, self.connection_id, stream_id
            )
            transaction["request_start"] = timestamp
            transaction["request_end"] = timestamp
            self.streams[stream_id] = transaction
        return transaction

    @staticmethod
    def _strip_padding(payload, flags):
        if not flags & _Http2Connection.FLAG_PADDED:
            return payload
        if not payload:
            return b""
        padding = payload[0]
        if padding > len(payload) - 1:
            return b""
        return payload[1:len(payload) - padding]

    def _headers_fragment(self, payload, flags):
        fragment = self._strip_padding(payload, flags)
        if flags & self.FLAG_PRIORITY:
            if len(fragment) < 5:
                return b""
            fragment = fragment[5:]
        return fragment

    def _push_fragment(self, payload, flags):
        fragment = self._strip_padding(payload, flags)
        if len(fragment) < 4:
            return None, b""
        promised_stream = struct.unpack(">I", fragment[:4])[0] & 0x7FFFFFFF
        return promised_stream, fragment[4:]

    def _decode_headers(self, direction, stream_id, kind, block, end_stream, timestamp):
        side = self.sides[direction]
        try:
            decoded = side.decoder.decode(bytes(block), raw=False)
            headers = [(str(name), str(value)) for name, value in decoded]
        except Exception as error:
            transaction = self._transaction(stream_id, timestamp)
            transaction["errors"].append("HPACK decode failed: %s" % error)
            return

        pseudo = {name: value for name, value in headers if name.startswith(":")}
        regular = [(name, value) for name, value in headers if not name.startswith(":")]
        transaction = self._transaction(stream_id, timestamp)

        if kind == "push" or ":method" in pseudo:
            if kind == "push":
                transaction["pushed"] = True
            if transaction["method"] == "UNKNOWN":
                transaction["method"] = pseudo.get(":method", "GET")
                transaction["request_headers"] = regular
                transaction["request_start"] = timestamp
                scheme = pseudo.get(":scheme", "https" if self.secure else "http")
                authority = pseudo.get(":authority") or _header_value(regular, "host") or self.server_ip
                path = pseudo.get(":path", "/")
                if not path.startswith("/"):
                    path = "/" + path
                transaction["url"] = "%s://%s%s" % (scheme, authority, path)
            else:
                transaction.setdefault("request_trailers", []).extend(regular)
            if end_stream:
                transaction["request_end"] = timestamp
            return

        if ":status" in pseudo:
            try:
                status = int(pseudo[":status"])
            except ValueError:
                status = 0
            if 100 <= status < 200:
                transaction.setdefault("interim_responses", []).append({
                    "status": status,
                    "headers": regular,
                })
                return
            if transaction["status"]:
                transaction.setdefault("response_trailers", []).extend(regular)
            else:
                transaction["status"] = status
                transaction["status_text"] = ""
                transaction["response_headers"] = regular
                transaction["response_start"] = timestamp
            if end_stream:
                transaction["response_end"] = timestamp
                self._finish_stream(stream_id, complete=True)
            return

        # Header blocks without pseudo fields are trailers.
        if direction == "out":
            transaction.setdefault("request_trailers", []).extend(regular)
            if end_stream:
                transaction["request_end"] = timestamp
        else:
            transaction.setdefault("response_trailers", []).extend(regular)
            if end_stream:
                transaction["response_end"] = timestamp
                self._finish_stream(stream_id, complete=True)

    def _start_header_block(self, direction, frame_stream, target_stream, kind,
                            fragment, flags, timestamp):
        side = self.sides[direction]
        state = {
            "frame_stream": frame_stream,
            "target_stream": target_stream,
            "kind": kind,
            "block": bytearray(fragment),
            "end_stream": bool(flags & self.FLAG_END_STREAM),
            "timestamp": timestamp,
        }
        if flags & self.FLAG_END_HEADERS:
            self._decode_headers(
                direction, target_stream, kind, state["block"],
                state["end_stream"], timestamp
            )
        else:
            side.continuation = state

    def _settings(self, direction, payload, flags):
        if flags & 0x1:  # ACK
            return
        opposite = "in" if direction == "out" else "out"
        for position in range(0, len(payload) - 5, 6):
            setting_id, value = struct.unpack(">HI", payload[position:position + 6])
            if setting_id == 0x1:
                try:
                    self.sides[opposite].decoder.max_allowed_table_size = value
                except Exception:
                    pass

    def _data(self, direction, stream_id, payload, flags, timestamp):
        data = self._strip_padding(payload, flags)
        transaction = self._transaction(stream_id, timestamp)
        if direction == "out":
            transaction["request_body"] += data
            transaction["request_end"] = timestamp
        else:
            if transaction["response_start"] is None:
                transaction["response_start"] = timestamp
            transaction["response_body"] += data
            transaction["response_end"] = timestamp
        if flags & self.FLAG_END_STREAM:
            if direction == "out":
                transaction["request_end"] = timestamp
            else:
                transaction["response_end"] = timestamp
                self._finish_stream(stream_id, complete=bool(transaction["status"]))

    def _finish_stream(self, stream_id, complete):
        transaction = self.streams.pop(stream_id, None)
        if transaction is None:
            return
        transaction["complete"] = complete
        if not transaction["url"]:
            transaction["url"] = _request_url(
                transaction["method"], "/", [], self.secure,
                self.server_ip, self.server_port
            )
        if transaction["response_start"] is None:
            transaction["response_start"] = transaction["request_end"]
        if transaction["response_end"] is None:
            transaction["response_end"] = transaction["response_start"]
        self.entry_sink(transaction)

    def _process_frame(self, direction, frame_type, flags, stream_id, payload, timestamp):
        side = self.sides[direction]
        if frame_type == self.FRAME_DATA:
            self._data(direction, stream_id, payload, flags, timestamp)
        elif frame_type == self.FRAME_HEADERS:
            fragment = self._headers_fragment(payload, flags)
            self._start_header_block(
                direction, stream_id, stream_id, "headers", fragment, flags, timestamp
            )
        elif frame_type == self.FRAME_CONTINUATION:
            state = side.continuation
            if state is None or state["frame_stream"] != stream_id:
                transaction = self._transaction(stream_id, timestamp)
                transaction["errors"].append("unexpected HTTP/2 CONTINUATION frame")
                return
            state["block"].extend(payload)
            if flags & self.FLAG_END_HEADERS:
                side.continuation = None
                self._decode_headers(
                    direction, state["target_stream"], state["kind"], state["block"],
                    state["end_stream"], state["timestamp"]
                )
        elif frame_type == self.FRAME_PUSH_PROMISE:
            promised_stream, fragment = self._push_fragment(payload, flags)
            if promised_stream:
                self._start_header_block(
                    direction, stream_id, promised_stream, "push", fragment, flags, timestamp
                )
        elif frame_type == self.FRAME_SETTINGS:
            self._settings(direction, payload, flags)
        elif frame_type == self.FRAME_RST_STREAM:
            transaction = self._transaction(stream_id, timestamp)
            error_code = struct.unpack(">I", payload[:4])[0] if len(payload) >= 4 else -1
            transaction["errors"].append("HTTP/2 RST_STREAM error=%s" % error_code)
            transaction["response_end"] = timestamp
            self._finish_stream(stream_id, complete=False)
        elif frame_type == self.FRAME_GOAWAY:
            # Existing streams remain exportable and are finalized by close().
            pass

    def _drain(self, direction, timestamp):
        side = self.sides[direction]
        if direction == "out" and not side.preface_checked:
            current = bytes(side.buffer)
            if HTTP2_PREFACE.startswith(current) and len(current) < len(HTTP2_PREFACE):
                return
            if current.startswith(HTTP2_PREFACE):
                del side.buffer[:len(HTTP2_PREFACE)]
            side.preface_checked = True

        while len(side.buffer) >= 9:
            length = int.from_bytes(side.buffer[:3], "big")
            if length > 0xFFFFFF:
                return
            total = 9 + length
            if len(side.buffer) < total:
                return
            frame_type = side.buffer[3]
            flags = side.buffer[4]
            stream_id = struct.unpack(">I", side.buffer[5:9])[0] & 0x7FFFFFFF
            payload = bytes(side.buffer[9:total])
            del side.buffer[:total]
            self._process_frame(
                direction, frame_type, flags, stream_id, payload, timestamp
            )

    def feed(self, direction, data, timestamp):
        side = self.sides[direction]
        side.buffer.extend(data)
        self._drain(direction, timestamp)

    def close(self, timestamp):
        for direction in ("out", "in"):
            self._drain(direction, timestamp)
        for stream_id in list(self.streams):
            transaction = self.streams.get(stream_id)
            transaction["errors"].append("capture ended before HTTP/2 stream completed")
            if transaction["response_end"] is None:
                transaction["response_end"] = timestamp
            self._finish_stream(stream_id, complete=False)


def _looks_like_http2_frames(data):
    if data.startswith(HTTP2_PREFACE):
        return True
    if len(data) < 9:
        return False
    length = int.from_bytes(data[:3], "big")
    frame_type = data[3]
    stream_id = struct.unpack(">I", data[5:9])[0] & 0x7FFFFFFF
    if length > 16 * 1024 * 1024 or frame_type > 0x9:
        return False
    if frame_type in (0x4, 0x6, 0x7) and stream_id == 0:
        return True
    return frame_type in (0x0, 0x1, 0x3, 0x5, 0x9) and stream_id != 0


class _HarConnection:
    def __init__(self, secure, server_ip, server_port, connection_id, entry_sink):
        self.secure = secure
        self.server_ip = server_ip
        self.server_port = server_port
        self.connection_id = connection_id
        self.entry_sink = entry_sink
        self.protocol = None
        self.impl = None
        self.pending_events = []
        self.out_probe = bytearray()
        self.in_probe = bytearray()

    def _select_protocol(self):
        outgoing = bytes(self.out_probe)
        incoming = bytes(self.in_probe)
        if outgoing.startswith(HTTP2_PREFACE) or _looks_like_http2_frames(incoming):
            return "h2"
        if outgoing and HTTP2_PREFACE.startswith(outgoing) and len(outgoing) < len(HTTP2_PREFACE):
            return None
        if re.match(br"[A-Z][A-Z0-9_-]{1,19} [^\r\n]+ HTTP/1\.[01]\r?\n", outgoing):
            return "http1"
        if incoming.startswith((b"HTTP/1.0 ", b"HTTP/1.1 ")):
            return "http1"
        if _looks_like_http2_frames(outgoing):
            return "h2"
        if len(outgoing) + len(incoming) > 262144:
            return "http1"
        return None

    def _activate(self, protocol):
        self.protocol = protocol
        if protocol == "h2":
            self.impl = _Http2Connection(
                self.secure, self.server_ip, self.server_port,
                self.connection_id, self.entry_sink
            )
        else:
            self.impl = _Http1Connection(
                self.secure, self.server_ip, self.server_port,
                self.connection_id, self.entry_sink
            )
        events = self.pending_events
        self.pending_events = []
        self.out_probe.clear()
        self.in_probe.clear()
        for direction, data, timestamp in events:
            self.impl.feed(direction, data, timestamp)

    def feed(self, direction, data, timestamp):
        if self.impl is not None:
            self.impl.feed(direction, data, timestamp)
            return
        self.pending_events.append((direction, bytes(data), timestamp))
        probe = self.out_probe if direction == "out" else self.in_probe
        if len(probe) < 262144:
            probe.extend(data[:262144 - len(probe)])
        protocol = self._select_protocol()
        if protocol:
            self._activate(protocol)

    def close(self, timestamp):
        if self.impl is None and self.pending_events:
            protocol = self._select_protocol() or "http1"
            self._activate(protocol)
        if self.impl is not None:
            self.impl.close(timestamp)


class HarRecorder:
    """Reassembles captured HTTP/1.x and HTTP/2 plaintext into a HAR 1.2 file."""

    def __init__(self, output_path):
        if HpackDecoder is None:
            raise RuntimeError(
                "HAR export with HTTP/2 requires the 'hpack' package; "
                "install it with: pip install hpack"
            )
        self.output_path = Path(output_path).expanduser().resolve()
        self.connections = {}
        self.process_names = {}
        self.entries = []
        self.closed = False

    def _add_entry(self, transaction):
        self.entries.append(_transaction_to_har(transaction))

    @staticmethod
    def _inline_redirect_responses(entries):
        """Expose the terminal response and retain each wire 3xx as another entry.

        A HAR response must be internally consistent.  Copying only the body of
        a followed redirect into a 3xx response makes viewers show a 302 status
        next to a body that was actually returned by the terminal 2xx request.
        For body-less redirects, replace the visible response as a whole, then
        add a separate HAR entry containing the original 3xx status, headers,
        body and Location value.  ``_r0capture`` links the two representations.
        """
        original_entries = list(entries)
        targets = {}
        for index, entry in enumerate(original_entries):
            metadata = entry.setdefault("_r0capture", {})
            metadata["entryId"] = index + 1
            if metadata.get("wireRedirectEntry"):
                continue
            url = entry.get("request", {}).get("url", "")
            if url:
                targets.setdefault(url, []).append(index)

        used_targets = set()
        redirect_targets = {}
        for index, entry in enumerate(original_entries):
            if entry.get("_r0capture", {}).get("wireRedirectEntry"):
                continue
            response = entry.get("response", {})
            status = int(response.get("status") or 0)
            location = response.get("redirectURL") or _header_value(
                [(h.get("name", ""), h.get("value", "")) for h in response.get("headers", [])],
                "location",
            )
            if not (300 <= status < 400 and location):
                continue
            request_url = entry.get("request", {}).get("url", "")
            target_url = urljoin(request_url, location)
            candidates = targets.get(target_url, [])
            target_index = next(
                (candidate for candidate in candidates
                 if candidate > index and candidate not in used_targets),
                None,
            )
            if target_index is None and candidates:
                target_index = min(candidates, key=lambda candidate: abs(candidate - index))
            if target_index is None:
                continue
            redirect_targets[index] = target_index
            used_targets.add(target_index)

        def terminal_target(source_index):
            target_index = redirect_targets[source_index]
            visited = {source_index}
            while target_index in redirect_targets and target_index not in visited:
                visited.add(target_index)
                target_index = redirect_targets[target_index]
            return target_index

        inlined = 0
        terminal_targets = {}
        wire_entries = {}
        for index, immediate_target_index in redirect_targets.items():
            entry = original_entries[index]
            response = entry.get("response", {})
            status = int(response.get("status") or 0)
            location = response.get("redirectURL") or _header_value(
                [(h.get("name", ""), h.get("value", "")) for h in response.get("headers", [])],
                "location",
            )
            target_index = terminal_target(index)
            terminal_targets[index] = target_index
            target = original_entries[target_index]
            target_response = target.get("response", {})
            metadata = entry.setdefault("_r0capture", {})
            metadata["redirectTargetStatus"] = target_response.get("status", 0)

            original_body_size = int(response.get("bodySize") or 0)
            wire_body_size = int(metadata.get("wireResponseBodySize", original_body_size) or 0)
            legacy_body_inline = bool(metadata.get("redirectBodyInlined")) and wire_body_size == 0
            target_body_size = int(target_response.get("bodySize") or 0)
            target_content = target_response.get("content", {})
            if (original_body_size == 0 or legacy_body_inline) \
                    and target_body_size > 0 and target_content.get("text") is not None:
                wire_response = copy.deepcopy(response)
                wire_status = int(metadata.get("wireResponseStatus", status))
                wire_status_text = metadata.get(
                    "wireResponseStatusText", wire_response.get("statusText", "")
                )
                wire_headers = copy.deepcopy(metadata.get(
                    "wireResponseHeaders", wire_response.get("headers", [])
                ))
                wire_location = metadata.get("redirectURL", location)
                wire_response["status"] = wire_status
                wire_response["statusText"] = wire_status_text
                wire_response["headers"] = wire_headers
                wire_response["redirectURL"] = wire_location
                wire_response["bodySize"] = wire_body_size
                if wire_body_size == 0:
                    wire_content_type = _header_value(
                        [(h.get("name", ""), h.get("value", "")) for h in wire_headers],
                        "content-type",
                        "application/octet-stream",
                    )
                    wire_response["content"] = {
                        "size": 0,
                        "mimeType": wire_content_type,
                        "text": "",
                    }
                wire_response["comment"] = (
                    "Original HTTP %d redirect response retained by r0capture; "
                    "the Location header and all wire response headers are preserved."
                    % wire_status
                )

                wire_entry = copy.deepcopy(entry)
                wire_entry["response"] = wire_response
                wire_metadata = wire_entry.setdefault("_r0capture", {})
                for key in (
                        "redirectResponseInlined", "redirectBodyInlined",
                        "wireResponseStatus", "wireResponseStatusText",
                        "wireResponseHeaders", "wireResponseBodySize",
                        "wireRedirectEntryId", "redirectSourceEntryIds"):
                    wire_metadata.pop(key, None)
                wire_metadata["wireRedirectEntry"] = True
                wire_metadata["redirectURL"] = wire_location
                wire_metadata["redirectTargetURL"] = target.get(
                    "request", {}
                ).get("url", wire_location)
                wire_entries[index] = wire_entry

                final_response = copy.deepcopy(target_response)
                final_response["comment"] = (
                    "Response copied from followed redirect target %s; the original "
                    "HTTP %d wire response is retained as a separate HAR entry."
                    % (target.get("request", {}).get("url", location), wire_status)
                )
                entry["response"] = final_response
                metadata["redirectResponseInlined"] = True
                metadata["redirectBodyInlined"] = True
                metadata["wireResponseStatus"] = wire_status
                metadata["wireResponseStatusText"] = wire_status_text
                metadata["wireResponseHeaders"] = wire_headers
                metadata["wireResponseBodySize"] = wire_body_size
                metadata["redirectURL"] = wire_location
                metadata["redirectTargetURL"] = target.get("request", {}).get("url", location)
                inlined += 1

        if wire_entries:
            expanded_entries = []
            entry_ids = {}
            wire_entry_ids = {}
            for index, entry in enumerate(original_entries):
                entry_ids[index] = len(expanded_entries) + 1
                expanded_entries.append(entry)
                wire_entry = wire_entries.get(index)
                if wire_entry is not None:
                    wire_entry_ids[index] = len(expanded_entries) + 1
                    expanded_entries.append(wire_entry)
            entries[:] = expanded_entries
        else:
            entry_ids = {index: index + 1 for index in range(len(original_entries))}
            wire_entry_ids = {}

        for entry_id, entry in enumerate(entries, start=1):
            entry.setdefault("_r0capture", {})["entryId"] = entry_id

        redirect_sources = {}
        for source_index, immediate_target_index in redirect_targets.items():
            if source_index not in wire_entries:
                continue
            target_index = terminal_targets[source_index]
            source_id = entry_ids[source_index]
            immediate_target_id = entry_ids[immediate_target_index]
            final_target_id = entry_ids[target_index]
            wire_entry_id = wire_entry_ids[source_index]

            metadata = original_entries[source_index].setdefault("_r0capture", {})
            metadata["redirectTargetEntryId"] = immediate_target_id
            metadata["redirectFinalEntryId"] = final_target_id
            metadata["wireRedirectEntryId"] = wire_entry_id

            wire_metadata = wire_entries[source_index].setdefault("_r0capture", {})
            wire_metadata["redirectSourceEntryId"] = source_id
            wire_metadata["redirectTargetEntryId"] = immediate_target_id
            wire_metadata["redirectFinalEntryId"] = final_target_id

            redirect_sources.setdefault(target_index, []).append(source_id)

        for target_index, source_ids in redirect_sources.items():
            original_entries[target_index].setdefault("_r0capture", {})[
                "redirectSourceEntryIds"
            ] = source_ids
        return inlined

    @staticmethod
    def _connection_metadata(payload):
        function = payload.get("function", "")
        outgoing = function in ("SSL_write", "HTTP_send")
        secure = function.startswith("SSL_")
        src_ip = _ipv4(payload.get("src_addr", 0))
        dst_ip = _ipv4(payload.get("dst_addr", 0))
        src_port = int(payload.get("src_port", 0) or 0)
        dst_port = int(payload.get("dst_port", 0) or 0)
        if outgoing:
            client = (src_ip, src_port)
            server = (dst_ip, dst_port)
            direction = "out"
        else:
            client = (dst_ip, dst_port)
            server = (src_ip, src_port)
            direction = "in"
        process_id = str(payload.get("process_id") or "")
        session_id = str(payload.get("ssl_session_id") or "")
        hook_connection_id = str(payload.get("connection_id") or "")
        if hook_connection_id:
            key = (process_id, hook_connection_id, secure)
            connection_id = "%s:%s" % (process_id, hook_connection_id) if process_id else hook_connection_id
        else:
            key = (process_id, client, server, session_id, secure)
            connection_id = "%s:%d-%s:%d%s" % (
                client[0], client[1], server[0], server[1],
                ("#" + session_id) if session_id else ""
            )
        return key, direction, secure, server, connection_id

    def feed(self, timestamp, payload, data):
        if self.closed or payload.get("function") not in TRAFFIC_FUNCTIONS or not data:
            return
        process_id = str(payload.get("process_id") or "")
        process_name = str(payload.get("process_name") or "")
        if process_id and process_name:
            self.process_names[process_id] = process_name
        key, direction, secure, server, connection_id = self._connection_metadata(payload)
        connection = self.connections.get(key)
        if connection is None:
            connection = _HarConnection(
                secure, server[0], server[1], connection_id, self._add_entry
            )
            self.connections[key] = connection
        connection.feed(direction, bytes(data), timestamp)

    def close(self):
        if self.closed:
            return
        self.closed = True
        timestamp = time.time()
        for connection in self.connections.values():
            connection.close(timestamp)
        for entry in self.entries:
            metadata = entry.setdefault("_r0capture", {})
            process_id = str(metadata.get("processId") or "")
            process_name = self.process_names.get(process_id)
            if process_name:
                metadata["processName"] = process_name
        self.entries.sort(key=lambda entry: entry["startedDateTime"])
        redirect_count = self._inline_redirect_responses(self.entries)
        local_now = datetime.datetime.now().astimezone()
        local_offset = local_now.strftime("%z")
        if len(local_offset) == 5:
            local_offset = local_offset[:3] + ":" + local_offset[3:]
        document = {
            "log": {
                "version": "1.2",
                "creator": {"name": "r0capture", "version": __version__},
                "comment": (
                    "HTTP plaintext reconstructed from Frida SSL/socket hooks; "
                    "startedDateTime is rendered in the capture host timezone"
                ),
                "_r0capture": {
                    "timeZoneName": local_now.tzname() or "local",
                    "utcOffset": local_offset,
                },
                "entries": self.entries,
            }
        }
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.output_path.with_name(self.output_path.name + ".tmp")
        with temporary.open("w", encoding="utf-8", newline="\n") as output:
            json.dump(document, output, ensure_ascii=False, indent=2)
            output.write("\n")
        os.replace(str(temporary), str(self.output_path))
        logger.info(
            "HAR saved: {} ({} entries, {} redirects normalized with wire 3xx entries)",
            self.output_path, len(self.entries), redirect_count
        )


def enrich_har_redirects(input_path, output_path):
    input_path = Path(input_path).expanduser().resolve()
    output_path = Path(output_path).expanduser().resolve()
    document = json.loads(input_path.read_text(encoding="utf-8"))
    entries = document.get("log", {}).get("entries", [])
    count = HarRecorder._inline_redirect_responses(entries)
    output_path.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return count


FRIDA_OPERATION_TIMEOUT = 5.0
FRIDA_ATTACH_TIMEOUT = 8.0
# A package worker must never be allowed to hold the controller's only child
# attach slot indefinitely.  In particular, Android WebView/zygote descendants
# can remain in a ptrace-stop after a failed attach.  The renderer filter below
# avoids those targets altogether; this timeout is the final guard for any
# other child that becomes stale while the app is restarting.
FRIDA_CHILD_ATTACH_TIMEOUT = 5.0


def _call_with_timeout(label, operation, timeout=FRIDA_OPERATION_TIMEOUT, cleanup=None):
    """Run a Frida device operation without leaving the CLI stuck indefinitely."""
    completed = threading.Event()
    state = {"value": None, "error": None, "timed_out": False}

    def worker():
        try:
            value = operation()
            state["value"] = value
            if state["timed_out"] and cleanup is not None:
                try:
                    cleanup(value)
                except Exception:
                    pass
        except Exception as error:
            state["error"] = error
        finally:
            completed.set()

    thread = threading.Thread(
        target=worker,
        name="r0capture-frida-%s" % label.replace(" ", "-"),
        daemon=True,
    )
    thread.start()
    if not completed.wait(timeout):
        state["timed_out"] = True
        logger.error("Frida operation timed out: {} ({}s)", label, timeout)
        return None, TimeoutError(label)
    if state["error"] is not None:
        return None, state["error"]
    return state["value"], None


def _looks_like_package_identifier(target):
    return isinstance(target, str) and "." in target and " " not in target and ":" not in target


def _find_application(device, target):
    """Returns an application matching a package identifier or visible name."""
    if not isinstance(target, str):
        return None
    applications, error = _call_with_timeout(
        "enumerate_applications", lambda: device.enumerate_applications(scope="minimal")
    )
    if error is not None:
        logger.debug("Application enumeration failed: {}", error)
        if isinstance(error, TimeoutError):
            raise error
        return None

    for application in applications:
        if application.identifier == target:
            return application
    name_matches = [application for application in applications if application.name == target]
    if len(name_matches) == 1:
        return name_matches[0]
    folded = target.casefold()
    folded_matches = [
        application for application in applications
        if str(getattr(application, "name", "") or "").casefold() == folded
    ]
    if len(folded_matches) == 1:
        return folded_matches[0]
    return None


def _resolve_application_identifier(device, target):
    """Accepts either an Android package identifier or a visible app name."""
    if _looks_like_package_identifier(target):
        return target
    application = _find_application(device, target)
    if application is not None:
        return application.identifier
    return target


def _process_matches_application(process_info, package_name):
    """Matches the app process and Android WebView/child processes for a package."""
    if not process_info or not package_name:
        return False
    process_name = str(getattr(process_info, "name", "") or "")
    if process_name == package_name or process_name.startswith(package_name + ":"):
        return True
    parameters = getattr(process_info, "parameters", {}) or {}
    applications = parameters.get("applications", []) or []
    return package_name in applications


def _is_webview_renderer_process(process_info):
    """Returns True for Chromium/WebView sandbox renderer processes.

    Android WebView renderers are separate sandboxed processes.  Attaching to
    them with ptrace/Frida is not equivalent to attaching to the host app: on
    some vendor Trichrome builds the renderer aborts during the attach window,
    and WebView then terminates the host app if its renderer-gone callback is
    not handled.  Keep these processes out of the default package scanner.
    """
    name = str(getattr(process_info, "name", "") or "").lower()
    return (
        "sandboxed_process" in name
        or "renderer" in name
        or "com.google.android.webview" in name
        or "com.android.webview" in name
    )


def _is_safe_package_child(process_info, package_name, main_pid=0, main_name=""):
    """Selects package workers while excluding duplicate mains/renderers."""
    pid = int(getattr(process_info, "pid", 0) or 0)
    if not pid or pid == int(main_pid or 0):
        return False
    if _is_webview_renderer_process(process_info):
        return False
    name = str(getattr(process_info, "name", "") or "")
    # A second process with the bare package/visible application name is a
    # restarted or cloned main process, not a declared worker. Re-attaching it
    # while the original session is active causes the same app to be stopped
    # repeatedly and is especially damaging during WebView startup.
    if name == package_name or (main_name and name == main_name):
        return False
    return _process_matches_application(process_info, package_name)


def _looks_like_main_process(process_info, package_name, visible_name=""):
    """Returns True for a likely main process, excluding Android child names."""
    if not process_info:
        return False
    # Never promote a Chromium/WebView renderer (or provider process exposed
    # with the target package in its application metadata) to the main target.
    # A renderer attach is unsafe on the Android 16/Trichrome build used by the
    # target device and can make Crashpad abort the embedding application.
    if _is_webview_renderer_process(process_info):
        return False
    name = str(getattr(process_info, "name", "") or "")
    if not name:
        return False
    if name == package_name:
        return True
    if visible_name and name == visible_name:
        return True
    if ":" in name or "sandboxed_process" in name.lower():
        return False
    applications = (getattr(process_info, "parameters", {}) or {}).get("applications", []) or []
    return package_name in applications


def _find_running_main_process(device, package_name, visible_name="", preferred_pid=0,
                              return_status=False):
    """Finds a main process without selecting :pushcore/WebView children."""
    candidates = []
    process_list, error = _call_with_timeout(
        "enumerate_processes", lambda: device.enumerate_processes(scope="full")
    )
    if error is not None:
        logger.debug("Process enumeration failed: {}", error)
        process_list = []
    package_pids = {
        int(getattr(item, "pid", 0) or 0)
        for item in process_list
        if _process_matches_application(item, package_name)
    }
    metadata_pid_fallback_ok = error is not None or not package_pids
    for process_info in process_list:
        if not _looks_like_main_process(process_info, package_name, visible_name):
            continue
        # A few Android 16/MIUI builds leave descendants with the bare package
        # name after the foreground process has restarted. Their ppid points
        # back to another process of the same package and Frida attach waits
        # forever while that stale process is being torn down. Never promote
        # such a descendant to the new main target.
        ppid = int((getattr(process_info, "parameters", {}) or {}).get("ppid", 0) or 0)
        if ppid and ppid in package_pids:
            continue
        name = str(getattr(process_info, "name", "") or "")
        score = 100 if name == package_name else 90 if visible_name and name == visible_name else 80
        started = str((getattr(process_info, "parameters", {}) or {}).get("started", "") or "")
        candidates.append((score, started, process_info))
    if candidates:
        # OEM metadata may expose both the main process and a long-lived worker
        # under the same visible name. Prefer the newest matching process rather
        # than blindly reusing the application's stale metadata PID.
        result = max(candidates, key=lambda item: (item[0], item[1]))[2]
        return (result, metadata_pid_fallback_ok) if return_status else result
    if preferred_pid:
        try:
            process_info = device.get_process_by_pid(int(preferred_pid))
        except Exception:
            process_info = None
        if _looks_like_main_process(process_info, package_name, visible_name):
            return (process_info, metadata_pid_fallback_ok) if return_status else process_info
    return (None, metadata_pid_fallback_ok) if return_status else None


def _spawn_target(device, process):
    """Spawn an Android application through Frida without launch fallbacks."""
    if isinstance(process, int):
        raise ValueError("spawn mode requires an application name or package identifier, not a PID")
    requested_process = process
    process = _resolve_application_identifier(device, process)
    if process != requested_process:
        logger.info("Resolved application name {!r} to package {!r}", requested_process, process)
    try:
        pid = device.spawn(process)
    except frida.NotSupportedError as error:
        if "setArgV0" not in str(error):
            raise
        raise RuntimeError(
            "Frida could not locate android.os.Process.setArgV0() while spawning %s. "
            "First make sure the remote frida-server exactly matches Python "
            "frida=%s. If both ends match, this Android ROM does not expose the "
            "setArgV0 gating point in the layout expected by Frida; Python code "
            "cannot repair that server-side zygote hook, so use a frida-server "
            "build patched for this ROM or attach to the already-running process. "
            "No ADB launch fallback is used. Original error: %s" %
            (process, frida.__version__, error)
        ) from error

    try:
        session = device.attach(pid)
    except Exception:
        try:
            device.kill(pid)
        except Exception:
            pass
        raise
    return session, pid


def ssl_log(process, pcap=None, host=False, verbose=False, isUsb=False,
            ssllib="", isSpawn=False, wait=0, har=None, java_hooks=True,
            main_only=False, multi_process=True, native_metadata=True):
    """Decrypts and logs a process's SSL traffic.
    Hooks the functions SSL_read() and SSL_write() in a given process and logs
    the decrypted data to the console and/or to a pcap file.
    Args:
      process: The target process's name (as a string) or process ID (as an int).
      pcap: The file path to which the pcap file should be written.
      har: The HAR 1.2 path used for reconstructed HTTP/1.x and HTTP/2 traffic.
      verbose: If True, log the decrypted traffic to the console.
      java_hooks: If True, enable Java Socket/Keystore hooks in addition to the
        native SSL hooks. The complete capture profile enables this by default;
        individual hooks are installed independently so an unavailable Android
        class cannot abort the native capture.
      main_only: If True, inject only the selected main process and skip
        child-gating/package process scanning.
      multi_process: If True in Attach mode, also scan and inject package child
        processes. The complete capture profile enables this by default.
      native_metadata: If True, call SSL/socket metadata helpers for endpoint and
        session IDs. This remains enabled in the complete capture profile.
    Raises:
      NotImplementedError: Not running on a Linux or macOS system.
    """

    # Complete capture is the default. The host-side capture worker below keeps
    # HAR/PCAP parsing and disk I/O off Frida's message callback, so all hooked
    # bytes remain queued instead of slowing the target process.
    if not isSpawn and not multi_process:
        main_only = True

    # if platform.system() not in ("Darwin", "Linux"):
    #   raise NotImplementedError("This function is only implemented for Linux and "
    #                             "macOS systems.")

    def log_pcap(pcap_file, ssl_session_id, function, src_addr, src_port,
                 dst_addr, dst_port, data):
        """Writes the captured data to a pcap file.
        Args:
          pcap_file: The opened pcap file.
          ssl_session_id: The SSL session ID for the communication.
          function: The function that was intercepted ("SSL_read" or "SSL_write").
          src_addr: The source address of the logged packet.
          src_port: The source port of the logged packet.
          dst_addr: The destination address of the logged packet.
          dst_port: The destination port of the logged packet.
          data: The decrypted packet data.
        """
        t = time.time()

        if ssl_session_id not in ssl_sessions:
            ssl_sessions[ssl_session_id] = (random.randint(0, 0xFFFFFFFF),
                                            random.randint(0, 0xFFFFFFFF))
        client_sent, server_sent = ssl_sessions[ssl_session_id]

        if function in ("SSL_read", "HTTP_recv"):
            seq, ack = (server_sent, client_sent)
        else:
            seq, ack = (client_sent, server_sent)

        for writes in (
                # PCAP record (packet) header
                ("=I", int(t)),  # Timestamp seconds
                ("=I", int((t * 1000000) % 1000000)),  # Timestamp microseconds
                ("=I", 40 + len(data)),  # Number of octets saved
                ("=i", 40 + len(data)),  # Actual length of packet
                # IPv4 header
                (">B", 0x45),  # Version and Header Length
                (">B", 0),  # Type of Service
                (">H", 40 + len(data)),  # Total Length
                (">H", 0),  # Identification
                (">H", 0x4000),  # Flags and Fragment Offset
                (">B", 0xFF),  # Time to Live
                (">B", 6),  # Protocol
                (">H", 0),  # Header Checksum
                (">I", src_addr),  # Source Address
                (">I", dst_addr),  # Destination Address
                # TCP header
                (">H", src_port),  # Source Port
                (">H", dst_port),  # Destination Port
                (">I", seq),  # Sequence Number
                (">I", ack),  # Acknowledgment Number
                (">H", 0x5018),  # Header Length and Flags
                (">H", 0xFFFF),  # Window Size
                (">H", 0),  # Checksum
                (">H", 0)):  # Urgent Pointer
            pcap_file.write(struct.pack(writes[0], writes[1]))
        pcap_file.write(data)

        if function in ("SSL_read", "HTTP_recv"):
            server_sent += len(data)
        else:
            client_sent += len(data)
        ssl_sessions[ssl_session_id] = (client_sent, server_sent)

    har_recorder = HarRecorder(har) if har else None
    capture_lock = threading.RLock()
    capture_queue = queue.SimpleQueue()
    capture_worker_thread = None
    capture_stats_lock = threading.Lock()
    capture_stats = {}
    capture_total_records = 0
    capture_total_bytes = 0
    capture_last_report_records = 0

    def update_capture_stats(payload, captured_size):
        nonlocal capture_total_records, capture_total_bytes
        process_id = str(payload.get("process_id") or "unknown")
        process_name = str(payload.get("process_name") or process_id)
        function = str(payload.get("function") or "unknown")
        first_for_process = False
        with capture_stats_lock:
            stats = capture_stats.get(process_id)
            if stats is None:
                stats = {
                    "process_name": process_name,
                    "records": 0,
                    "bytes": 0,
                    "functions": {},
                }
                capture_stats[process_id] = stats
                first_for_process = True
            elif process_name and process_name != process_id:
                stats["process_name"] = process_name
            stats["records"] += 1
            stats["bytes"] += captured_size
            stats["functions"][function] = stats["functions"].get(function, 0) + 1
            capture_total_records += 1
            capture_total_bytes += captured_size
        if first_for_process:
            logger.info(
                "Traffic capture active: pid={} process={} first_function={} first_bytes={}",
                process_id, process_name, function, captured_size,
            )

    def log_capture_progress(force=False):
        nonlocal capture_last_report_records
        with capture_stats_lock:
            total_records = capture_total_records
            total_bytes = capture_total_bytes
            if not force and total_records == capture_last_report_records:
                return
            snapshot = [
                (pid, value["process_name"], value["records"], value["bytes"])
                for pid, value in sorted(capture_stats.items())
            ]
            capture_last_report_records = total_records
        sources = ", ".join(
            "{}:{}={} fragments/{:.2f} MiB".format(
                pid, name, records, byte_count / (1024.0 * 1024.0)
            )
            for pid, name, records, byte_count in snapshot
        ) or "none"
        logger.info(
            "Capture progress: {} fragments, {:.2f} MiB; sources: {}",
            total_records, total_bytes / (1024.0 * 1024.0), sources,
        )

    def process_capture(item):
        captured_at, payload, captured_data = item
        try:
            update_capture_stats(payload, len(captured_data))
            with capture_lock:
                if har_recorder:
                    try:
                        har_recorder.feed(captured_at, payload, captured_data)
                    except Exception:
                        logger.exception("HAR parser rejected a captured fragment")
                if pcap:
                    pcap_session_id = "%s:%s" % (
                        payload.get("process_id", ""),
                        payload.get("ssl_session_id", ""),
                    )
                    log_pcap(
                        pcap_file,
                        pcap_session_id,
                        payload["function"],
                        payload.get("src_addr", 0),
                        payload.get("src_port", 0),
                        payload.get("dst_addr", 0),
                        payload.get("dst_port", 0),
                        captured_data,
                    )
            if verbose:
                src_addr = _ipv4(payload.get("src_addr", 0))
                dst_addr = _ipv4(payload.get("dst_addr", 0))
                session_id = payload.get("ssl_session_id", "")
                logger.info(f"SSL Session: {session_id}")
                logger.info("[%s] %s:%d --> %s:%d" % (
                    payload.get("function", ""),
                    src_addr,
                    payload.get("src_port", 0),
                    dst_addr,
                    payload.get("dst_port", 0),
                ))
                if hexdump is not None:
                    gen = hexdump.hexdump(captured_data, result="generator", only_str=True)
                    logger.info("%s", "".join(gen))
                logger.info("%s", payload.get("stack", ""))
        except Exception:
            # Never let a malformed packet or a closed output file terminate
            # the worker before the sentinel can drain the remaining queue.
            logger.exception("Capture worker rejected a fragment")

    def capture_worker():
        while True:
            item = capture_queue.get()
            if item is None:
                return
            process_capture(item)

    def on_message(message, data, source_pid=None, source_label=None):
        """Callback for errors and messages sent from Frida-injected JavaScript.
        Logs captured packet data received from JavaScript to the console and/or a
        pcap file. See https://www.frida.re/docs/messages/ for more detail on
        Frida's messages.
        Args:
          message: A dictionary containing the message "type" and other fields
              dependent on message type.
          data: The string of captured decrypted data.
        """
        if message["type"] == "error":
            # A single optional Java hook or a renderer that exits while a
            # buffer is being copied must not terminate the host controller or
            # take down the target process. Native traffic messages continue
            # to be consumed by the worker.
            logger.error("Frida script error: {}", message)
            return
        payload = message.get("payload") or {}
        received_at = time.time()
        for captured_at, payload_record, captured_data in _iter_capture_records(
                payload, data, received_at):
            if source_pid is not None:
                payload_record.setdefault("process_id", source_pid)
            if source_label:
                payload_record.setdefault("process_name", str(source_label))
            function = payload_record.get("function", "")
            if function not in TRAFFIC_FUNCTIONS:
                logger.info(f'{function}')
                logger.info(f'{payload_record.get("stack", "")}')
                continue
            capture_queue.put((captured_at, payload_record, captured_data))

    if isUsb:
        try:
            device = frida.get_usb_device()
        except:
            device = frida.get_remote_device()
    else:
        if host:
            manager = frida.get_device_manager()
            device = manager.add_remote_device(host)
        else:
            device = frida.get_local_device()

    application_package = None
    main_process_info = None
    spawned_pid = None
    process_label = str(process)
    if isSpawn:
        if isinstance(process, str):
            application_package = _resolve_application_identifier(device, process)
        session, spawned_pid = _spawn_target(device, process)
        main_pid = spawned_pid
        logger.info("Process spawned and paused: pid={} mode=frida-spawn", spawned_pid)
    else:
        print("attach")
        attach_target = process
        if isinstance(process, str) and _looks_like_package_identifier(process):
            application_package = process
            attach_target = process
            process_label = process
            logger.info("Using package identifier directly; skipping application enumeration: {}", process)
        elif isinstance(process, str):
            try:
                application = _find_application(device, process)
            except TimeoutError:
                # The timed-out worker is isolated; reconnect before any
                # fallback attach so two requests do not share a wedged RPC.
                if host and 'manager' in locals() and manager is not None:
                    try:
                        manager.remove_remote_device(host)
                    except Exception:
                        pass
                    device = manager.add_remote_device(host)
                application = None
            if application is not None:
                application_package = application.identifier
                if application.identifier != process:
                    logger.info("Resolved application name {!r} to package {!r}",
                                process, application.identifier)
                visible_name = str(application.name or process)
                main_candidate, process_scan_ok = _find_running_main_process(
                    device,
                    application.identifier,
                    visible_name,
                    preferred_pid=getattr(application, "pid", 0),
                    return_status=True,
                )
                if main_candidate is not None:
                    attach_target = int(main_candidate.pid)
                    process_label = str(getattr(main_candidate, "name", "") or visible_name)
                    logger.info("Attaching to running main process: package={} pid={} name={}",
                                application.identifier, attach_target, process_label)
                elif application.pid:
                    # Keep the OEM metadata PID only when process enumeration
                    # failed. If enumeration returned only nested/stale package
                    # descendants, attaching that metadata PID reproduces the
                    # WebView/Crashpad crash loop; package attach below produces
                    # a clean not-running error instead.
                    if process_scan_ok:
                        attach_target = application.pid
                        process_label = visible_name
                        logger.info("Attaching to application metadata PID: package={} pid={}",
                                    application.identifier, application.pid)
                    else:
                        raise RuntimeError(
                            "No stable main process is available for %s; only nested or "
                            "stale package descendants were reported. Restart the app "
                            "and retry Attach mode." % application.identifier
                        )
                else:
                    attach_target = application.identifier
        session, attach_error = _call_with_timeout(
            "attach %s" % attach_target,
            lambda: device.attach(attach_target),
            timeout=FRIDA_ATTACH_TIMEOUT,
            cleanup=lambda late_session: late_session.detach() if late_session is not None else None,
        )
        if attach_error is not None:
            error = attach_error
            if isinstance(error, TimeoutError):
                raise RuntimeError(
                    "Frida attach timed out for %s after %s seconds. "
                    "Check that frida-server is responsive, then retry with the "
                    "package name or running PID." % (attach_target, FRIDA_ATTACH_TIMEOUT)
                ) from error
            if isinstance(error, (frida.ProcessNotFoundError, frida.TimedOutError)):
                if application_package and isinstance(attach_target, str):
                    raise RuntimeError(
                        "Application %s is not running. Start it manually, then run "
                        "r0capture_har.py without -f." % application_package
                    ) from error
                if application_package and isinstance(attach_target, int):
                    raise RuntimeError(
                        "The selected main process for %s could not be attached (pid=%s). "
                        "The process may be an unattachable child or may have exited; "
                        "restart the app and retry without -f." %
                        (application_package, attach_target)
                    ) from error
            raise error
        main_pid = int(attach_target) if isinstance(attach_target, int) else None
        try:
            if isinstance(attach_target, int):
                main_process_info = device.get_process_by_pid(attach_target)
            else:
                main_process_info = device.get_process(attach_target)
            main_pid = main_process_info.pid
            process_label = str(getattr(main_process_info, "name", process_label) or process_label)
            parameters = getattr(main_process_info, "parameters", {}) or {}
            applications = parameters.get("applications", []) or []
            if applications:
                application_package = applications[0]
        except Exception:
            if isinstance(process, str):
                application_package = _resolve_application_identifier(device, process)
    if wait > 0:
        print(f"wait for {wait} seconds")
        time.sleep(wait)

    pcap_file = None
    if pcap:
        pcap_file = open(pcap, "wb", 0)
        for writes in (
                ("=I", 0xa1b2c3d4),  # Magic number
                ("=H", 2),  # Major version number
                ("=H", 4),  # Minor version number
                ("=i", time.timezone),  # GMT to local correction
                ("=I", 0),  # Accuracy of timestamps
                ("=I", 65535),  # Max length of captured packets
                ("=I", 228)):  # Data link type (LINKTYPE_IPV4)
            pcap_file.write(struct.pack(writes[0], writes[1]))

    capture_worker_thread = threading.Thread(
        target=capture_worker,
        name="r0capture-capture-worker",
        daemon=True,
    )
    capture_worker_thread.start()

    with open(Path(__file__).resolve().parent.joinpath("./script_har.js"), encoding="utf-8") as f:
        _FRIDA_SCRIPT = f.read()

    sessions = {}
    pending_pids = set()
    sessions_lock = threading.RLock()
    # Once shutdown starts, no background child attach may create a new
    # session behind the main thread's cleanup pass.  This flag also lets a
    # late attach worker detach its just-created session immediately.
    closing = False
    monitor_stop = threading.Event()
    monitor_thread = None
    child_event_registered = False
    # A renderer that is already in the process list may reject Frida attach
    # (or time out while it is being torn down). Remember that result so the
    # scanner does not repeatedly stop the whole app at the same
    # renderer. This is a process-attach throttle, not a capture filter.
    failed_child_pids = {}
    skipped_renderer_pids = set()
    child_attach_lock = threading.Lock()
    child_attach_threads = set()
    child_attach_threads_lock = threading.Lock()

    def load_hooks(target_session, target_pid, label):
        script_source = _FRIDA_SCRIPT.replace(
            '"__R0CAPTURE_PROCESS_LABEL__"',
            json.dumps(str(label), ensure_ascii=False),
        )
        script_source = script_source.replace(
            '"__R0CAPTURE_COLLECT_STACKS__"',
            json.dumps(bool(verbose)),
        )
        script_source = script_source.replace(
            '"__R0CAPTURE_ENABLE_JAVA_HOOKS__"',
            json.dumps(bool(java_hooks)),
        )
        script_source = script_source.replace(
            '"__R0CAPTURE_COLLECT_NATIVE_METADATA__"',
            json.dumps(bool(native_metadata)),
        )
        # Set the library before the script's initial resolver pass. Calling
        # setssllib() after load would install a second pair of interceptors
        # and duplicate every captured byte.
        script_source = script_source.replace(
            'var libname = "*libssl*";',
            'var libname = %s;' % json.dumps(ssllib or "*libssl*"),
        )
        script = target_session.create_script(script_source)
        def target_on_message(message, data):
            on_message(message, data, target_pid, label)

        script.on("message", target_on_message)
        script.load()
        with sessions_lock:
            sessions[target_pid] = (target_session, script, label)
        logger.info("Hooks loaded: pid={} process={}", target_pid, label)
        return script

    def attach_child_process(process_info, resume_child=False, pending_reserved=False):
        child_pid = int(getattr(process_info, "pid", 0) or 0)
        if not child_pid or child_pid == main_pid:
            return
        label = str(getattr(process_info, "name", "") or child_pid)
        if not _is_safe_package_child(
                process_info, application_package, main_pid, process_label):
            return
        now = time.monotonic()
        with sessions_lock:
            if closing or child_pid in sessions:
                pending_pids.discard(child_pid)
                return
            if pending_reserved:
                if child_pid not in pending_pids:
                    return
            elif child_pid in pending_pids:
                return
            failed = failed_child_pids.get(child_pid)
            if failed is not None:
                failed_label, failed_at = failed
                if failed_label == label and now - failed_at < 30.0:
                    pending_pids.discard(child_pid)
                    return
                failed_child_pids.pop(child_pid, None)
            if not pending_reserved:
                pending_pids.add(child_pid)
        child_session = None
        try:
            # Serialize attach attempts. Some Android WebView renderer
            # processes are in a transient state where concurrent Frida
            # attaches time out and cause the renderer to be killed.
            with child_attach_lock:
                if closing:
                    return
                # Do not let a stale child stop the controller forever.  The
                # timeout worker detaches a session that completes late, so a
                # transient attach failure cannot leave the app or terminal
                # permanently suspended.
                child_session, attach_error = _call_with_timeout(
                    "attach child %s" % child_pid,
                    lambda: device.attach(child_pid),
                    timeout=FRIDA_CHILD_ATTACH_TIMEOUT,
                    cleanup=lambda late_session: late_session.detach()
                    if late_session is not None else None,
                )
                if attach_error is not None:
                    raise attach_error
                load_hooks(child_session, child_pid, label)
                if closing:
                    with sessions_lock:
                        sessions.pop(child_pid, None)
                    try:
                        child_session.detach()
                    except Exception:
                        pass
                    return
                if resume_child:
                    # A child delivered through Frida child-gating is paused
                    # until the controller explicitly resumes it. Scanned
                    # processes are already running, so only the child-added
                    # path sets this flag.
                    device.resume(child_pid)
            logger.info("Attached child process: pid={} process={}", child_pid, label)
        except Exception as error:
            with sessions_lock:
                failed_child_pids[child_pid] = (label, now)
            logger.debug("Child process was not attachable: pid={} process={} error={}",
                         child_pid, label, error)
            if child_session is not None:
                try:
                    child_session.detach()
                except Exception:
                    pass
        finally:
            with sessions_lock:
                pending_pids.discard(child_pid)

    def on_child_added(child):
        child_pid = int(getattr(child, "pid", 0) or 0)
        if not child_pid:
            return
        parent_pid = int(getattr(child, "parent_pid", 0) or 0)
        if parent_pid and main_pid and parent_pid != main_pid:
            return
        if not _is_safe_package_child(
                child, application_package, main_pid, process_label):
            # In Attach mode this is normally a WebView renderer. In Spawn
            # mode it may arrive through child-gating; resume it without
            # injecting so Chromium can complete its own crash handling.
            if _is_webview_renderer_process(child) and child_pid not in skipped_renderer_pids:
                skipped_renderer_pids.add(child_pid)
                logger.info("Skipping WebView renderer attach: pid={} process={}",
                            child_pid, getattr(child, "name", child_pid))
            if isSpawn:
                try:
                    device.resume(child_pid)
                except Exception:
                    pass
            return
        # Child-gating pauses a freshly forked process. Resume it immediately
        # and perform the potentially slow Frida attach off the event callback;
        # a WebView sandbox renderer must never stall or crash its parent while
        # its agent is synchronizing. The scanner still retries running package
        # children, so this does not reduce the process coverage.
        try:
            device.resume(child_pid)
        except Exception as error:
            logger.debug("Child resume failed: pid={} error={}", child_pid, error)
        def attach_worker():
            try:
                attach_child_process(child, False)
            finally:
                with child_attach_threads_lock:
                    child_attach_threads.discard(threading.current_thread())

        worker = threading.Thread(
            target=attach_worker,
            name="r0capture-child-attach-%s" % child_pid,
            daemon=True,
        )
        with child_attach_threads_lock:
            child_attach_threads.add(worker)
        worker.start()

    def scan_application_processes(attach=True):
        if main_only or not application_package:
            return
        try:
            process_list = device.enumerate_processes(scope="full")
        except Exception as error:
            logger.debug("Child process scan failed: {}", error)
            return
        for process_info in process_list:
            process_pid = int(getattr(process_info, "pid", 0) or 0)
            if (_is_webview_renderer_process(process_info)
                    and process_pid not in skipped_renderer_pids
                    and _process_matches_application(process_info, application_package)):
                skipped_renderer_pids.add(process_pid)
                logger.info("Skipping WebView renderer attach: pid={} process={}",
                            process_pid, getattr(process_info, "name", process_pid))
            if _is_safe_package_child(
                    process_info, application_package, main_pid, process_label):
                if not attach:
                    continue
                # Never synchronously attach a package child from the main
                # controller thread.  A push service or WebView renderer can
                # be a binder dependency of the foreground process; the
                # Frida attach briefly suspends it and script.load() may take
                # longer than the app's ANR window.  Queue the same complete
                # hook profile on the background attach worker instead.
                child_pid = int(getattr(process_info, "pid", 0) or 0)
                if not child_pid or child_pid == main_pid:
                    continue
                with sessions_lock:
                    if closing or child_pid in sessions or child_pid in pending_pids:
                        continue
                    pending_pids.add(child_pid)

                def attach_worker(info=process_info):
                    try:
                        attach_child_process(info, pending_reserved=True)
                    finally:
                        with child_attach_threads_lock:
                            child_attach_threads.discard(threading.current_thread())

                worker = threading.Thread(
                    target=attach_worker,
                    name="r0capture-child-scan-%s" % child_pid,
                    daemon=True,
                )
                with child_attach_threads_lock:
                    child_attach_threads.add(worker)
                worker.start()

    def monitor_application_processes():
        # Let the foreground process finish its first launch/resume cycle
        # before touching push services and WebView renderers.  Child hooks
        # are still complete; they are simply attached asynchronously after
        # the app is responsive.
        if monitor_stop.wait(2.0):
            return
        scan_application_processes()
        while not monitor_stop.wait(1.5):
            scan_application_processes()

    def close_sessions():
        nonlocal child_event_registered, closing
        closing = True
        monitor_stop.set()
        if monitor_thread and monitor_thread.is_alive():
            monitor_thread.join(timeout=1.0)
        if child_event_registered:
            _call_with_timeout(
                "remove child listener",
                lambda: device.off("child-added", on_child_added),
                timeout=0.25,
            )
            child_event_registered = False
        with child_attach_threads_lock:
            attach_threads = list(child_attach_threads)
            child_attach_threads.clear()
        # Attach workers are daemons and observe ``closing``.  Do not wait for
        # a Frida attach RPC here: on a renderer that is exiting, that RPC can
        # remain in the native binding until the device transport notices it.
        # The worker will detach a late session and then terminate on its own.
        with sessions_lock:
            active_sessions = [(pid,) + value for pid, value in sessions.items()]
            sessions.clear()
        if isSpawn:
            _call_with_timeout(
                "disable child gating",
                lambda: getattr(session, "disable_child_gating", lambda: None)(),
                timeout=0.25,
            )

        def run_shutdown_phase(label, action, timeout):
            completed = []
            for target_pid, target_session, target_script, _label in active_sessions:
                done = threading.Event()
                completed.append(done)

                def worker(pid=target_pid, target=target_session,
                           script=target_script, finished=done):
                    try:
                        action(pid, target, script)
                    except Exception:
                        pass
                    finally:
                        finished.set()

                threading.Thread(
                    target=worker,
                    name="r0capture-%s-%s" % (label, target_pid),
                    daemon=True,
                ).start()
            deadline = time.monotonic() + timeout
            for done in completed:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not done.wait(remaining):
                    logger.warning("Frida shutdown phase timed out: {} ({}s)", label, timeout)
                    break

        def flush_one(_pid, _target_session, target_script):
            try:
                target_script.exports_sync.flushcapture()
            except Exception:
                try:
                    target_script.exports.flushcapture()
                except Exception:
                    pass

        # A 32 MiB native ring plus pending host messages can legitimately
        # take longer than the old 750 ms deadline after a busy capture. Give
        # the agent time to publish its final batches before detaching.
        run_shutdown_phase("flush", flush_one, 3.0)
        run_shutdown_phase(
            "detach",
            lambda _pid, target_session, _script: target_session.detach(),
            2.0,
        )

    def close_capture_worker():
        nonlocal capture_worker_thread
        if capture_worker_thread is None:
            return
        capture_queue.put(None)
        capture_worker_thread.join(timeout=3.0)
        capture_worker_thread = None

    try:
        if not main_only:
            try:
                if isSpawn:
                    device.on("child-added", on_child_added)
                    child_event_registered = True
                    session.enable_child_gating()
                    logger.info("Frida child gating enabled for spawned pid={}", main_pid)
                else:
                    # Attach mode must never pause a live app while a WebView or
                    # isolated renderer is synchronizing. The monitor scans and
                    # attaches already-running children without a child-added
                    # callback or global gating.
                    logger.info("Frida child monitoring enabled without gating for pid={}", main_pid)
            except Exception as error:
                if child_event_registered:
                    try:
                        device.off("child-added", on_child_added)
                    except Exception:
                        pass
                    child_event_registered = False
                logger.debug("Frida child monitoring unavailable for pid={}: {}", main_pid, error)
        else:
            logger.info("Main-process-only mode enabled; child process injection disabled")
        logger.info(
            "Hook profile: complete native SSL + Java Socket/Keystore capture; native metadata {}; Java hooks {}",
            "enabled" if native_metadata else "disabled",
            "enabled" if java_hooks else "disabled",
        )
        load_hooks(session, main_pid, process_label)
        if not main_only:
            # The process-list RPC itself is cheap and keeps package children
            # visible immediately; only the potentially blocking attach and
            # script load happen on daemon workers.
            # Enumerate now for diagnostics, but defer every child attach until
            # the monitor's first delayed pass so the foreground app is never
            # suspended during its launch/binder setup window.
            scan_application_processes(attach=False)
            monitor_thread = threading.Thread(
                target=monitor_application_processes,
                name="r0capture-child-monitor",
                daemon=True,
            )
            monitor_thread.start()

        if spawned_pid is not None:
            device.resume(spawned_pid)
            logger.info("Process resumed after hooks loaded: pid={}", spawned_pid)
    except Exception:
        close_sessions()
        close_capture_worker()
        if spawned_pid is not None:
            try:
                device.kill(spawned_pid)
            except Exception:
                pass
        if pcap_file:
            pcap_file.close()
        if har_recorder:
            har_recorder.close()
        raise

    print("Press Ctrl+C to stop logging.")

    resources_closed = False

    def close_logging():
        nonlocal resources_closed
        if resources_closed:
            return
        resources_closed = True
        close_sessions()
        close_capture_worker()
        log_capture_progress(force=True)
        if pcap_file:
            pcap_file.flush()
            pcap_file.close()
        if har_recorder:
            har_recorder.close()

    stop_event = threading.Event()
    def stoplog(signum, frame):
        # Signal handlers run on Python's main thread and may interrupt a
        # Frida callback/transport operation.  Cleanup from inside the handler
        # was the reason Ctrl+C could leave both the app and terminal stuck.
        # Only set the event here; the normal finally block performs bounded
        # cleanup after the main loop yields.
        if not stop_event.is_set():
            print('You have stopped logging.')
        stop_event.set()

    signal.signal(signal.SIGINT, stoplog)
    signal.signal(signal.SIGTERM, stoplog)
    try:
        # A single event loop lets Python dispatch Ctrl+C even while a Frida
        # callback is busy. For piped/test stdin, consume EOF on a daemon
        # watcher so the main thread remains interruptible as well.
        stdin_is_tty = getattr(sys.stdin, "isatty", lambda: False)()
        if not stdin_is_tty:
            def stdin_watcher():
                try:
                    sys.stdin.read()
                except Exception:
                    pass
                stop_event.set()
            threading.Thread(target=stdin_watcher,
                             name="r0capture-stdin-watcher",
                             daemon=True).start()
        next_progress_at = time.monotonic() + 10.0
        while not stop_event.wait(0.25):
            now = time.monotonic()
            if now >= next_progress_at:
                log_capture_progress()
                next_progress_at = now + 10.0
    finally:
        stop_event.set()
        close_logging()


if __name__ == "__main__":
    show_banner()


    class ArgParser(argparse.ArgumentParser):

        def error(self, message):
            print("ssl_logger v" + __version__)
            print("by " + __author__)
            print("Modified by BigFaceCat")
            print("Error: " + message)
            print()
            print(self.format_help().replace("usage:", "Usage:"))
            self.exit(0)


    parser = ArgParser(
        add_help=False,
        description="Decrypts and logs a process's SSL traffic.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=r"""
Examples:
    %(prog)s -pcap ssl.pcap openssl
    %(prog)s -U -f -pcap ssl.pcap -har ssl.har com.example.app
    %(prog)s -verbose 31337
    %(prog)s -pcap log.pcap -verbose wget
    %(prog)s -pcap log.pcap -ssl "*libssl.so*" com.bigfacecat.testdemo
""")

    args = parser.add_argument_group("Arguments")
    args.add_argument("-pcap", '-p', metavar="<path>", required=False,
                      help="Name of PCAP file to write")
    args.add_argument("-har", "--har", metavar="<path>", required=False,
                      help="Name of HAR 1.2 file to write (HTTP/1.x and HTTP/2)")
    args.add_argument("-host", '-H', metavar="<192.168.1.1:27042>", required=False,
                      help="connect to remote frida-server on HOST")
    args.add_argument("-verbose", "-v", required=False, action="store_const", default=False,
                      const=True, help="Show verbose output")
    args.add_argument("--java-hooks", dest="java_hooks", action="store_true", default=True,
                      help="Enable complete Java Socket/Keystore capture (default)")
    args.add_argument("--no-java-hooks", dest="java_hooks", action="store_false",
                      help="Disable Java Socket/Keystore capture for diagnosis")
    args.add_argument("--main-only", action="store_true", default=False,
                      help="Hook only the selected main process; do not inject child processes")
    args.add_argument("--multi-process", dest="multi_process", action="store_true", default=True,
                      help="Capture matching package child processes (default)")
    args.add_argument("--no-multi-process", dest="multi_process", action="store_false",
                      help="Disable child-process injection for diagnosis")
    args.add_argument("--native-metadata", dest="native_metadata", action="store_true", default=True,
                      help="Enable SSL/socket endpoint and session metadata lookups (default)")
    args.add_argument("--no-native-metadata", dest="native_metadata", action="store_false",
                      help="Disable endpoint/session metadata lookups for diagnosis")
    args.add_argument("process", metavar="<process name | process id>",
                      help="Process whose SSL calls to log")
    args.add_argument("-ssl", default="", metavar="<lib>",
                      help="SSL library to hook")
    args.add_argument("--isUsb", "-U", default=False, action="store_true",
                      help="connect to USB device")
    args.add_argument("--isSpawn", "-f", default=False, action="store_true",
                      help="if spawned app")
    args.add_argument("-wait", "-w", type=int, metavar="<seconds>", default=0,
                      help="Time to wait for the process")

    parsed = parser.parse_args()
    logger.add(f"{parsed.process.replace('.','_')}-{int(time.time())}.log", rotation="500MB", encoding="utf-8", enqueue=True, retention="10 days")

    ssl_log(
        int(parsed.process) if parsed.process.isdigit() else parsed.process,
        pcap=parsed.pcap,
        har=parsed.har,
        host=parsed.host,
        verbose=parsed.verbose,
        isUsb=parsed.isUsb,
        isSpawn=parsed.isSpawn,
        ssllib=parsed.ssl,
        wait=parsed.wait,
        java_hooks=parsed.java_hooks,
        main_only=parsed.main_only,
        multi_process=parsed.multi_process,
        native_metadata=parsed.native_metadata,
    )
