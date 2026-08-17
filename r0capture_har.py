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

"""r0capture HAR 版：采集并重组 Android 应用的加密流量。

脚本通过 Frida Hook SSL_read/SSL_write、Java Socket 和相关元数据，
将解密后的应用层数据输出到控制台、PCAP 或 HAR 1.2 文件。
HTTP/2 的 HAR 解码需要 hpack；详细模式使用仓库内的 myhexdump.py。

本文件是 r0capture 的个人二次开发版本，保留上游许可证和版权声明。
"""

__author__ = "geffner@google.com (Jason Geffner)"
__version__ = "2.2.1-har"
__upstream__ = "https://github.com/r0ysue/r0capture"

# Windows 用户可按需安装以下依赖：
# pip install win_inet_pton
# HTTP/2 HAR 解码：pip install hpack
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
    # 未安装 win_inet_pton 时继续使用标准库
    pass

hexdump = None
try:
    import myhexdump as hexdump  # pylint: disable=g-import-not-at-top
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


def _safe_output_component(value):
    """生成可用于 Windows/Linux 目录名的稳定目标标识。"""
    text = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", str(value or "target"))
    text = re.sub(r"\s+", "_", text).strip(" ._")
    return (text or "target")[:96]


def build_output_paths(process, output_dir=None, pcap=None, har=None,
                       enable_pcap=True, enable_har=True, run_id=None):
    """为一次采集生成按类型和目标分类的默认输出路径。"""
    run_id = run_id or datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    target = _safe_output_component(process)
    root = (Path(output_dir).expanduser() if output_dir else
            Path(__file__).resolve().parent / "output").resolve()

    log_path = root / "logs" / target / ("r0capture_%s.log" % run_id)
    pcap_path = None
    har_path = None
    if enable_pcap:
        pcap_path = (Path(pcap).expanduser().resolve() if pcap else
                     root / "pcap" / target / ("capture_%s.pcap" % run_id))
    if enable_har:
        har_path = (Path(har).expanduser().resolve() if har else
                    root / "har" / target / ("capture_%s.har" % run_id))

    for path in (log_path, pcap_path, har_path):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
    return {"root": root, "log": log_path, "pcap": pcap_path, "har": har_path}


# ssl_sessions[<SSL_SESSION id>] =（客户端发送字节数，服务端发送字节数）
ssl_sessions = {}

HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
READ_FUNCTIONS = {"SSL_read", "SSL_read_ex", "HTTP_recv"}
WRITE_FUNCTIONS = {"SSL_write", "SSL_write_ex", "HTTP_send"}
TRAFFIC_FUNCTIONS = READ_FUNCTIONS | WRITE_FUNCTIONS


def _iter_capture_records(payload, data, received_at=None):
    """解析旧格式和批量格式的 Frida 消息，产出（时间戳、元数据、字节数据）。

    批量消息按记录逐条校验。单个 Hook 事件的错误偏移不能丢弃同一传输包中的
    其他记录，也不能终止抓包工作线程。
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
    """将 Frida 脚本输出的整数地址转换为点分十进制 IPv4。"""
    try:
        return socket.inet_ntop(socket.AF_INET, struct.pack(">I", int(value) & 0xFFFFFFFF))
    except (OSError, struct.error, TypeError, ValueError):
        return "0.0.0.0"


def _iso8601(timestamp):
    # HAR 接受带明确偏移量的 ISO-8601 时间戳。直接写 UTC（``Z``）虽然技术上正确，
    # 但会把北京时间 12:22 的抓包显示为 04:22，容易误以为是过期流量。
    # 保留相同的时间戳数值，并按采集主机的本地时区输出。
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
            # Cookie 格式错误时不能影响抓包结果保存。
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
    """返回（正文文本、编码、解码后大小、压缩方式）。"""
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
    # r0capture 会在 native 连接 ID 前加入来源 PID。
    # 同时写入显式元数据，避免 HAR 查看器和下游脚本从不透明的连接字符串推断进程来源。
    process_prefix = str(connection_id).split(":", 1)[0]
    if process_prefix.isdigit():
        entry["_r0capture"]["processId"] = int(process_prefix)
    if transaction.get("stream_id") is not None:
        entry["_r0capture"]["http2StreamId"] = transaction["stream_id"]
    if transaction.get("pushed"):
        entry["_r0capture"]["serverPush"] = True
    if transaction.get("resource_type") == "websocket":
        # HAR 1.2 本身没有 WebSocket 消息模型。Chrome 从 DevTools 76 起
        # 使用以下下划线字段导出消息；保留标准 101 握手条目的同时兼容该格式。
        entry["_resourceType"] = "websocket"
        entry["_webSocketMessages"] = transaction.setdefault("websocket_messages", [])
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


class _WebSocketParser:
    MAX_FRAME_SIZE = 64 * 1024 * 1024

    def __init__(self, message_type, sink):
        self.message_type = message_type
        self.sink = sink
        self.buffer = bytearray()
        self.buffer_start = None
        self.permessage_deflate = False
        self.fragment_opcode = None
        self.fragment_payload = bytearray()
        self.fragment_compressed = False
        self.fragment_time = None
        self.errors = []

    def feed(self, data, timestamp):
        if data:
            if not self.buffer:
                self.buffer_start = timestamp
            self.buffer.extend(data)
        self._drain(timestamp)

    @staticmethod
    def _unmask(payload, mask):
        return bytes(value ^ mask[index & 3] for index, value in enumerate(payload))

    def _message(self, opcode, payload, timestamp, compressed=False):
        raw_payload = bytes(payload)
        encoding = None
        if compressed and self.permessage_deflate:
            try:
                decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                raw_payload = decompressor.decompress(raw_payload + b"\x00\x00\xff\xff")
            except zlib.error as error:
                encoding = "base64"
                self.errors.append("WebSocket permessage-deflate decode failed: %s" % error)
        if opcode == 1 and encoding is None:
            try:
                data = raw_payload.decode("utf-8")
            except UnicodeDecodeError:
                data = base64.b64encode(raw_payload).decode("ascii")
                encoding = "base64"
        else:
            data = base64.b64encode(raw_payload).decode("ascii")
            encoding = "base64"
        message = {
            "type": self.message_type,
            "time": float(timestamp),
            "opcode": int(opcode),
            "data": data,
        }
        if encoding:
            message["_encoding"] = encoding
        if compressed:
            message["_compressed"] = True
        self.sink(message)

    def _frame(self, fin, rsv1, opcode, payload, timestamp):
        if opcode in (8, 9, 10):
            if not fin:
                self.errors.append("fragmented WebSocket control frame")
            self._message(opcode, payload, timestamp, compressed=False)
            return
        if opcode in (1, 2):
            if self.fragment_opcode is not None:
                self.errors.append("new WebSocket message before continuation completed")
                self.fragment_opcode = None
                self.fragment_payload.clear()
            if fin:
                self._message(opcode, payload, timestamp, compressed=rsv1)
            else:
                self.fragment_opcode = opcode
                self.fragment_payload = bytearray(payload)
                self.fragment_compressed = rsv1
                self.fragment_time = timestamp
            return
        if opcode == 0:
            if self.fragment_opcode is None:
                self.errors.append("unexpected WebSocket continuation frame")
                return
            self.fragment_payload.extend(payload)
            if fin:
                self._message(
                    self.fragment_opcode, self.fragment_payload,
                    self.fragment_time or timestamp,
                    compressed=self.fragment_compressed,
                )
                self.fragment_opcode = None
                self.fragment_payload.clear()
                self.fragment_compressed = False
                self.fragment_time = None
            return
        self.errors.append("unsupported WebSocket opcode=%d" % opcode)

    def _drain(self, timestamp):
        while len(self.buffer) >= 2:
            first, second = self.buffer[0], self.buffer[1]
            fin = bool(first & 0x80)
            rsv1 = bool(first & 0x40)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            position = 2
            if length == 126:
                if len(self.buffer) < position + 2:
                    return
                length = struct.unpack(">H", self.buffer[position:position + 2])[0]
                position += 2
            elif length == 127:
                if len(self.buffer) < position + 8:
                    return
                length = struct.unpack(">Q", self.buffer[position:position + 8])[0]
                position += 8
            if length > self.MAX_FRAME_SIZE:
                self.errors.append("WebSocket frame exceeds 64 MiB")
                self.buffer.clear()
                return
            mask = None
            if masked:
                if len(self.buffer) < position + 4:
                    return
                mask = bytes(self.buffer[position:position + 4])
                position += 4
            total = position + length
            if len(self.buffer) < total:
                return
            payload = bytes(self.buffer[position:total])
            del self.buffer[:total]
            frame_time = self.buffer_start or timestamp
            self.buffer_start = timestamp if self.buffer else None
            if mask:
                payload = self._unmask(payload, mask)
            self._frame(fin, rsv1, opcode, payload, frame_time)

    def close(self):
        if self.buffer:
            self.errors.append("capture ended with incomplete WebSocket frame")
        if self.fragment_opcode is not None:
            self.errors.append("capture ended with incomplete WebSocket message")


class _Http1DirectionParser:
    def __init__(self, is_request, on_message, response_body_policy=None):
        self.is_request = is_request
        self.on_message = on_message
        self.response_body_policy = response_body_policy
        self.buffer = bytearray()
        self.buffer_start = None
        self.last_timestamp = None
        self.current = None
        self.paused = False

    def feed(self, data, timestamp):
        if self.paused:
            if data:
                if not self.buffer:
                    self.buffer_start = timestamp
                self.buffer.extend(data)
            self.last_timestamp = timestamp
            return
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
            if self.paused:
                return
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
            # 没有 Content-Length 且未使用分块编码的响应，以连接关闭作为结束。
            return

    def _finish(self, body):
        current = self.current
        self.current = None
        message = current["message"]
        message["body"] = body
        message["start"] = current["start"]
        message["end"] = self.last_timestamp or current["start"]
        self.on_message(message)

    def take_buffer(self):
        data = bytes(self.buffer)
        self.buffer.clear()
        self.buffer_start = None
        return data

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
        self.websocket = False
        self.websocket_entry = None
        self.websocket_parsers = {
            "out": _WebSocketParser("send", self._on_websocket_message),
            "in": _WebSocketParser("receive", self._on_websocket_message),
        }

    def _on_websocket_message(self, message):
        if self.websocket_entry is not None:
            self.websocket_entry.setdefault("_webSocketMessages", []).append(message)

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
        if _header_value(message["headers"], "upgrade").lower() == "websocket":
            self.request_parser.paused = True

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
        request_upgrade = _header_value(transaction["request_headers"], "upgrade").lower()
        response_upgrade = _header_value(message["headers"], "upgrade").lower()
        is_websocket = (
            message["status"] == 101
            and request_upgrade == "websocket"
            and response_upgrade == "websocket"
        )
        if is_websocket:
            transaction["resource_type"] = "websocket"
            transaction["websocket_messages"] = []
        self.websocket_entry = self.entry_sink(transaction) if is_websocket else None
        if is_websocket:
            self.websocket = True
            extension = _header_value(message["headers"], "sec-websocket-extensions").lower()
            compressed = "permessage-deflate" in extension
            for parser in self.websocket_parsers.values():
                parser.permessage_deflate = compressed
            self.request_parser.paused = True
            self.response_parser.paused = True
            outgoing = self.request_parser.take_buffer()
            incoming = self.response_parser.take_buffer()
            if outgoing:
                self.websocket_parsers["out"].feed(outgoing, message["end"])
            if incoming:
                self.websocket_parsers["in"].feed(incoming, message["end"])
        elif request_upgrade == "websocket":
            self.request_parser.paused = False
            self.request_parser._drain()

    def feed(self, direction, data, timestamp):
        if self.websocket:
            self.websocket_parsers[direction].feed(data, timestamp)
            return
        if direction == "out":
            self.request_parser.feed(data, timestamp)
        else:
            self.response_parser.feed(data, timestamp)

    def close(self, timestamp):
        if self.websocket:
            for parser in self.websocket_parsers.values():
                parser.close()
                if self.websocket_entry is not None and parser.errors:
                    self.websocket_entry.setdefault("_r0capture", {}).setdefault(
                        "errors", []
                    ).extend(parser.errors)
            return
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
        self.hpack_failures = 0

    def reset_decoder(self):
        self.decoder = HpackDecoder()
        self.continuation = None
        self.hpack_failures += 1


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
            # Decoder 可能在抛错前已经更新动态表。仅重置当前连接方向，避免一个
            # 损坏 Header Block 持续污染后续 Stream 或其他连接。
            side.reset_decoder()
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

        # 不包含伪首部字段的 Header 块属于 trailers。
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
        if flags & 0x1:  # ACK 确认帧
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
        if side.continuation is not None and frame_type != self.FRAME_CONTINUATION:
            state = side.continuation
            transaction = self._transaction(state["target_stream"], timestamp)
            transaction["errors"].append(
                "HTTP/2 header block interrupted before CONTINUATION completed"
            )
            side.continuation = None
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
            # 已存在的流仍可导出，并在 close() 时完成收尾。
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
    """将 HTTP/1.x、HTTP/2 与 WebSocket 明文重组为 HAR。"""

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
        entry = _transaction_to_har(transaction)
        self.entries.append(entry)
        return entry

    @staticmethod
    def _inline_redirect_responses(entries):
        """展示最终响应，并将每个 wire 层 3xx 响应保留为独立条目。

        HAR 响应必须保持内部一致。跟随重定向后，如果只把最终正文复制到 3xx
        响应中，查看器会显示 302 状态，却显示实际由最终 2xx 请求返回的正文。
        对于无正文的重定向，先整体替换可见响应，再新增一条 HAR 条目保存原始
        3xx 状态、响应头、正文和 Location；两个表示通过 ``_r0capture`` 关联。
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
        outgoing = function in WRITE_FUNCTIONS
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

    def _write_entries(self, entries, checkpoint=False):
        entries.sort(key=lambda entry: entry["startedDateTime"])
        for entry in entries:
            metadata = entry.setdefault("_r0capture", {})
            process_id = str(metadata.get("processId") or "")
            process_name = self.process_names.get(process_id)
            if process_name:
                metadata["processName"] = process_name
        redirect_count = self._inline_redirect_responses(entries)
        local_now = datetime.datetime.now().astimezone()
        local_offset = local_now.strftime("%z")
        if len(local_offset) == 5:
            local_offset = local_offset[:3] + ":" + local_offset[3:]
        document = {
            "log": {
                "version": "1.2",
                "creator": {"name": "r0capture", "version": __version__},
                "comment": (
                    "HTTP/WebSocket plaintext reconstructed from Frida SSL/socket hooks; "
                    "startedDateTime is rendered in the capture host timezone"
                ),
                "_r0capture": {
                    "timeZoneName": local_now.tzname() or "local",
                    "utcOffset": local_offset,
                    "checkpoint": bool(checkpoint),
                },
                "entries": entries,
            }
        }
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.output_path.with_name(self.output_path.name + ".tmp")
        with temporary.open("w", encoding="utf-8", newline="\n") as output:
            json.dump(document, output, ensure_ascii=False, indent=2)
            output.write("\n")
        os.replace(str(temporary), str(self.output_path))
        return redirect_count

    def checkpoint(self):
        if self.closed:
            return
        entries = copy.deepcopy(self.entries)
        self._write_entries(entries, checkpoint=True)
        logger.info("HAR checkpoint saved: {} ({} completed entries)", self.output_path, len(entries))

    def close(self):
        if self.closed:
            return
        self.closed = True
        timestamp = time.time()
        for connection in self.connections.values():
            connection.close(timestamp)
        redirect_count = self._write_entries(self.entries, checkpoint=False)
        websocket_entries = sum(
            1 for entry in self.entries if entry.get("_resourceType") == "websocket"
        )
        websocket_messages = sum(
            len(entry.get("_webSocketMessages", [])) for entry in self.entries
        )
        logger.info(
            "HAR saved: {} ({} entries, {} redirects, {} WebSocket connections, {} messages)",
            self.output_path, len(self.entries), redirect_count,
            websocket_entries, websocket_messages,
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
# 不能让包内工作进程无限占用控制器唯一的子进程注入槽位。
# Android WebView/zygote 派生进程在注入失败后可能停留在 ptrace-stop 状态。
# 下方的渲染器过滤器会直接排除这些目标；此超时用于兜底处理应用重启期间
# 变成失效状态的其他子进程。
FRIDA_CHILD_ATTACH_TIMEOUT = 5.0


def _call_with_timeout(label, operation, timeout=FRIDA_OPERATION_TIMEOUT, cleanup=None):
    """执行 Frida 设备操作，并避免命令行无限卡住。"""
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
    """查找与包名或可见应用名称匹配的应用。"""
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
    """接受 Android 包名或应用可见名称。"""
    if _looks_like_package_identifier(target):
        return target
    application = _find_application(device, target)
    if application is not None:
        return application.identifier
    return target


def _process_matches_application(process_info, package_name):
    """判断进程是否属于目标包及其 Android WebView/子进程。"""
    if not process_info or not package_name:
        return False
    process_name = str(getattr(process_info, "name", "") or "")
    if process_name == package_name or process_name.startswith(package_name + ":"):
        return True
    parameters = getattr(process_info, "parameters", {}) or {}
    applications = parameters.get("applications", []) or []
    return package_name in applications


def _is_webview_renderer_process(process_info):
    """判断进程是否为 Chromium/WebView 沙箱渲染进程。

    Android WebView 渲染器运行在独立沙箱进程中。使用 ptrace/Frida 注入它们并不
    等同于注入宿主应用；部分厂商的 Trichrome 构建会在注入期间终止渲染器，
    若未正确处理 renderer-gone 回调，WebView 还会连带终止宿主应用。因此默认
    将这些进程排除在包进程扫描之外。
    """
    name = str(getattr(process_info, "name", "") or "").lower()
    return (
        "sandboxed_process" in name
        or "renderer" in name
        or "com.google.android.webview" in name
        or "com.android.webview" in name
    )


def _is_auxiliary_process(process_info):
    name = str(getattr(process_info, "name", "") or "").lower()
    return name.endswith((":safemode", ":crash", ":crash_handler", ":crashpad"))


def _is_safe_package_child(process_info, package_name, main_pid=0, main_name=""):
    """选择目标包的工作进程，同时排除重复主进程和渲染进程。"""
    pid = int(getattr(process_info, "pid", 0) or 0)
    if not pid or pid == int(main_pid or 0):
        return False
    if _is_webview_renderer_process(process_info):
        return False
    name = str(getattr(process_info, "name", "") or "")
    # 使用纯包名或可见应用名称的第二个进程，通常是重启或克隆出的主进程，而不是声明的工作进程。
    # 原会话仍存在时再次注入会反复停止同一个应用，尤其容易破坏 WebView 启动过程。
    if name == package_name or (main_name and name == main_name):
        return False
    return _process_matches_application(process_info, package_name)


def _looks_like_main_process(process_info, package_name, visible_name=""):
    """判断是否为可能的主进程，同时排除 Android 子进程名称。"""
    if not process_info:
        return False
    # 不能将 Chromium/WebView 渲染器（或应用元数据中带有目标包名的 provider 进程）提升为主目标。
    # 在目标 Android 16/Trichrome 构建上注入渲染器并不安全，可能导致 Crashpad 终止宿主应用。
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
    """查找主进程，不选择 :pushcore 或 WebView 子进程。"""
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
        # 部分 Android 16/MIUI 构建在前台进程重启后仍会让派生进程保留纯包名。
        # 它们的 ppid 指向同包的其他进程，旧进程退出期间 Frida attach 可能永久等待。
        # 不要将此类派生进程提升为新的主目标。
        ppid = int((getattr(process_info, "parameters", {}) or {}).get("ppid", 0) or 0)
        if ppid and ppid in package_pids:
            continue
        name = str(getattr(process_info, "name", "") or "")
        score = 100 if name == package_name else 90 if visible_name and name == visible_name else 80
        started = str((getattr(process_info, "parameters", {}) or {}).get("started", "") or "")
        candidates.append((score, started, process_info))
    if candidates:
        # OEM 元数据可能以相同可见名称同时暴露主进程和长期工作进程。
        # 优先选择最新的匹配进程，不要盲目复用应用元数据中的旧 PID。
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
    """通过 Frida Spawn Android 应用，不再使用其他启动兜底路径。"""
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


def _connect_frida_device(host=False, is_usb=False):
    manager = None
    if is_usb:
        try:
            return frida.get_usb_device(), manager
        except Exception:
            return frida.get_remote_device(), manager
    if host:
        manager = frida.get_device_manager()
        return manager.add_remote_device(host), manager
    return frida.get_local_device(), manager


def list_target_processes(process, host=False, is_usb=False):
    """仅预览主进程候选和子进程分类，不执行 attach。"""
    device, _manager = _connect_frida_device(host, is_usb)
    if isinstance(process, int):
        process_info = device.get_process_by_pid(process)
        rows = [(process_info.pid, process_info.name, "selected-pid")]
    else:
        application = _find_application(device, process)
        package = application.identifier if application is not None else _resolve_application_identifier(
            device, process
        )
        visible_name = str(getattr(application, "name", "") or process)
        main = _find_running_main_process(device, package, visible_name)
        main_pid = int(getattr(main, "pid", 0) or 0)
        rows = []
        for item in device.enumerate_processes(scope="full"):
            if not _process_matches_application(item, package):
                continue
            pid = int(getattr(item, "pid", 0) or 0)
            if pid == main_pid:
                role = "main"
            elif _is_webview_renderer_process(item):
                role = "skip-renderer"
            elif _is_auxiliary_process(item):
                role = "skip-auxiliary"
            elif _is_safe_package_child(item, package, main_pid, getattr(main, "name", "")):
                role = "child"
            else:
                role = "skip"
            rows.append((pid, str(getattr(item, "name", "") or pid), role))
    print("PID\tROLE\tPROCESS")
    for pid, name, role in sorted(rows):
        print("{}\t{}\t{}".format(pid, role, name))
    return rows


def ssl_log(process, pcap=None, host=False, verbose=False, isUsb=False,
            ssllib="", isSpawn=False, wait=0, har=None, java_hooks=True,
            main_only=False, multi_process=True, native_metadata=True,
            har_checkpoint=10.0, ssl_api="classic"):
    """采集进程的 SSL 明文流量并输出到控制台、PCAP 或 HAR。

    参数：
      process：目标进程名称（字符串）、包名或 PID（整数）。
      pcap：PCAP 输出路径。
      har：用于重组 HTTP/1.x 和 HTTP/2 流量的 HAR 1.2 输出路径。
      verbose：是否在控制台输出详细明文、调用栈和 hexdump。
      java_hooks：是否启用 Java Socket/Keystore Hook，默认开启；Java 类缺失时
        不会影响 native SSL 采集。
      main_only：是否只注入选定主进程并跳过子进程扫描。
      multi_process：Attach 模式下是否扫描并注入目标包的子进程，默认开启。
      native_metadata：是否查询 SSL/Socket 端点和会话元数据，默认开启。
      har_checkpoint：HAR 原子检查点间隔秒数，设为 0 可禁用。
      ssl_api：Native SSL 接口模式，classic 或 ex。
    """

    # 默认使用完整采集配置。主机侧抓包工作线程负责 HAR/PCAP 解析和磁盘写入，
    # 不在 Frida 消息回调中执行这些操作，使所有 Hook 数据保持排队，避免拖慢目标进程。
    if not isSpawn and not multi_process:
        main_only = True

    # 旧版仅支持 Linux/macOS 的平台限制已不再启用；当前逻辑由 Frida 运行时决定兼容性。

    def log_pcap(pcap_file, ssl_session_id, function, src_addr, src_port,
                 dst_addr, dst_port, data):
        """将捕获的数据写入 PCAP 文件。
        参数：
          pcap_file：已打开的 PCAP 文件对象。
          ssl_session_id：通信使用的 SSL 会话 ID。
          function：被拦截的函数（“SSL_read”或“SSL_write”）。
          src_addr：数据包源地址。
          src_port：数据包源端口。
          dst_addr：数据包目的地址。
          dst_port：数据包目的端口。
          data：解密后的数据包内容。
        """
        t = time.time()

        if ssl_session_id not in ssl_sessions:
            ssl_sessions[ssl_session_id] = (random.randint(0, 0xFFFFFFFF),
                                            random.randint(0, 0xFFFFFFFF))
        client_sent, server_sent = ssl_sessions[ssl_session_id]

        if function in READ_FUNCTIONS:
            seq, ack = (server_sent, client_sent)
        else:
            seq, ack = (client_sent, server_sent)

        for writes in (
                # PCAP 记录（数据包）头
                ("=I", int(t)),  # 时间戳：秒
                ("=I", int((t * 1000000) % 1000000)),  # 时间戳：微秒
                ("=I", 40 + len(data)),  # 保存的字节数
                ("=i", 40 + len(data)),  # 数据包实际长度
                # IPv4 头
                (">B", 0x45),  # 版本和头长度
                (">B", 0),  # 服务类型
                (">H", 40 + len(data)),  # 总长度
                (">H", 0),  # 标识
                (">H", 0x4000),  # 标志和分片偏移
                (">B", 0xFF),  # 生存时间
                (">B", 6),  # 协议
                (">H", 0),  # 头校验和
                (">I", src_addr),  # 源地址
                (">I", dst_addr),  # 目的地址
                # TCP 头
                (">H", src_port),  # 源端口
                (">H", dst_port),  # 目的端口
                (">I", seq),  # 序列号
                (">I", ack),  # 确认号
                (">H", 0x5018),  # 头长度和标志
                (">H", 0xFFFF),  # 窗口大小
                (">H", 0),  # 校验和
                (">H", 0)):  # 紧急指针
            pcap_file.write(struct.pack(writes[0], writes[1]))
        pcap_file.write(data)

        if function in READ_FUNCTIONS:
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
    agent_capture_stats = {}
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
        if force:
            with capture_stats_lock:
                detached = copy.deepcopy(session_detach_stats)
                agent_stats = copy.deepcopy(agent_capture_stats)
            logger.info(
                "Session reliability: detached={} crashes={} reasons={}",
                detached["total"], detached["crashes"], detached["reasons"],
            )
            logger.info("Agent reliability: {}", agent_stats)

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
            # 数据包格式错误或输出文件已关闭时，也不能让工作线程在哨兵项排空队列前退出。
            logger.exception("Capture worker rejected a fragment")

    def capture_worker():
        while True:
            item = capture_queue.get()
            if item is None:
                return
            process_capture(item)

    def on_message(message, data, source_pid=None, source_label=None):
        """处理 Frida 注入 JavaScript 发来的错误和消息。

        将收到的捕获数据写入控制台和/或 PCAP 文件。消息结构参见 Frida 文档。
        参数：
          message：包含消息类型及其他字段的字典。
          data：捕获到的解密数据。
        """
        if message["type"] == "error":
            # 单个可选 Java Hook 失败，或渲染器在复制缓冲区期间退出，都不能终止主机控制器
            # 或拉垮目标进程；native 流量消息仍由工作线程继续消费。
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

    device, manager = _connect_frida_device(host, isUsb)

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
                # 超时工作线程会被隔离；执行兜底注入前先重连，避免两个请求共享卡死的 RPC。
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
                    # 只有进程枚举失败时才保留 OEM 元数据 PID。
                    # 如果枚举结果只有嵌套或过期的包进程，使用该 PID 会重现 WebView/Crashpad 崩溃循环；
                    # 下面的包名注入会返回明确的“应用未运行”错误。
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
        print(f"等待 {wait} 秒后开始采集。")
        time.sleep(wait)

    pcap_file = None
    if pcap:
        pcap_file = open(pcap, "wb", 0)
        for writes in (
                ("=I", 0xa1b2c3d4),  # 魔数
                ("=H", 2),  # 主版本号
                ("=H", 4),  # 次版本号
                ("=i", time.timezone),  # GMT 到本地时间的修正值
                ("=I", 0),  # 时间戳精度
                ("=I", 65535),  # 捕获数据包的最大长度
                ("=I", 228)):  # 数据链路类型（LINKTYPE_IPV4）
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
    # 开始关闭后，后台子进程注入不能在主线程清理之后创建新会话。
    # 此标志也让延迟完成的注入工作线程立即分离刚创建的会话。
    closing = False
    monitor_stop = threading.Event()
    monitor_thread = None
    child_event_registered = False
    # 已出现在进程列表中的渲染器可能拒绝 Frida attach，或在退出期间超时。
    # 记录结果，避免扫描器反复停止整个应用并尝试同一个渲染器。
    # 这只是进程注入节流，不是抓包过滤。
    failed_child_pids = {}
    skipped_renderer_pids = set()
    child_attach_lock = threading.Lock()
    child_attach_threads = set()
    child_attach_threads_lock = threading.Lock()
    session_detach_stats = {"total": 0, "crashes": 0, "reasons": {}}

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
        script_source = script_source.replace(
            '"__R0CAPTURE_SSL_API__"',
            json.dumps(str(ssl_api)),
        )
        # 在脚本首次解析函数前设置库名。脚本加载后再调用 setssllib() 会安装第二组拦截器，
        # 导致每个捕获字节重复上报。
        script_source = script_source.replace(
            'var libname = "*libssl*";',
            'var libname = %s;' % json.dumps(ssllib or "*libssl*"),
        )
        script = target_session.create_script(script_source)
        def target_on_message(message, data):
            on_message(message, data, target_pid, label)

        def target_on_detached(reason, crash=None):
            reason_text = str(reason or "unknown")
            with sessions_lock:
                current = sessions.get(target_pid)
                if current is not None and current[0] is target_session:
                    sessions.pop(target_pid, None)
                pending_pids.discard(target_pid)
            with capture_stats_lock:
                session_detach_stats["total"] += 1
                session_detach_stats["reasons"][reason_text] = (
                    session_detach_stats["reasons"].get(reason_text, 0) + 1
                )
                if crash is not None:
                    session_detach_stats["crashes"] += 1
            log = logger.debug if closing else logger.warning
            log(
                "Frida session detached: pid={} process={} reason={} crash={}",
                target_pid, label, reason_text, crash,
            )

        script.on("message", target_on_message)
        target_session.on("detached", target_on_detached)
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
            # 串行执行注入。部分 Android WebView 渲染进程处于过渡状态时，并发 Frida attach
            # 可能超时并杀死渲染器。
            with child_attach_lock:
                if closing:
                    return
                # 不能让失效子进程永久阻塞控制器。超时工作线程会分离晚到的会话，
                # 避免短暂注入失败让应用或终端一直处于挂起状态。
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
                    # Frida child-gating 交付的子进程会暂停，直到控制器显式 resume。
                    # 扫描到的进程已经在运行，因此只有 child-added 路径需要设置此标志。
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
            # Attach 模式下这里通常是 WebView 渲染器；Spawn 模式下可能由 child-gating 交付。
            # 不注入而直接 resume，让 Chromium 完成自身的崩溃处理。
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
        # child-gating 会暂停刚 fork 的进程。立即 resume，并在事件回调之外执行可能耗时的 Frida attach；
        # WebView 沙箱渲染器同步 Agent 时不能阻塞或崩溃宿主进程。
        # 扫描器仍会重试已运行的包子进程，因此不会减少覆盖范围。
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
                # 不要在主控制器线程同步注入包子进程。推送服务或 WebView 渲染器可能是前台进程的 Binder 依赖；
                # Frida attach 会短暂暂停它，而 script.load() 可能超过应用的 ANR 窗口。
                # 将同一套完整 Hook 配置放入后台注入工作线程。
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
        # 等待前台进程完成首次启动/resume，再处理推送服务和 WebView 渲染器。
        # 子进程 Hook 仍然完整，只是在应用恢复响应后异步注入。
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
        # 注入工作线程是守护线程并会观察 ``closing``。这里不要等待 Frida attach RPC；
        # 正在退出的渲染器可能让 RPC 一直停留在 native 绑定中，直到设备传输层发现退出。
        # 工作线程会分离晚到的会话，然后自行结束。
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
            stats = None
            try:
                stats = target_script.exports_sync.flushcapture()
            except Exception:
                try:
                    stats = target_script.exports.flushcapture()
                except Exception:
                    pass
            if isinstance(stats, dict):
                with capture_stats_lock:
                    agent_capture_stats[str(_pid)] = stats

        # 32 MiB native ring 加上主机侧待处理消息，在高负载抓包后可能确实超过旧的 750 ms 截止时间。
        # 分离前给 Agent 足够时间发布最后一批数据。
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
                    # Attach 模式下，WebView 或独立渲染器同步期间不能暂停正在运行的应用。
                    # 监控线程扫描并注入已运行的子进程，不使用 child-added 回调或全局 gating。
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
            # 进程列表 RPC 本身开销很小，可立即发现包子进程；只有可能阻塞的 attach 和脚本加载
            # 在守护工作线程中执行。
            # 现在先枚举用于诊断，但把子进程注入延后到监控线程的第一次延迟扫描，
            # 避免前台应用在启动或 Binder 初始化期间被暂停。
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

    print("按 Ctrl+C 停止采集。")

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
        # 信号处理器运行在 Python 主线程，可能打断 Frida 回调或传输操作。
        # 在处理器内部清理会导致 Ctrl+C 后应用和终端一起卡住。
        # 这里仅设置事件，主循环让出后由 finally 代码块执行有界清理。
        if not stop_event.is_set():
            print('采集已停止。')
        stop_event.set()

    signal.signal(signal.SIGINT, stoplog)
    signal.signal(signal.SIGTERM, stoplog)
    try:
        # 单一事件循环让 Python 即使在 Frida 回调繁忙时也能分发 Ctrl+C。
        # 对管道或测试输入，在守护线程中消费 EOF，确保主线程仍可被中断。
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
        next_checkpoint_at = (
            time.monotonic() + float(har_checkpoint)
            if har_recorder and har_checkpoint and har_checkpoint > 0 else None
        )
        while not stop_event.wait(0.25):
            now = time.monotonic()
            if now >= next_progress_at:
                log_capture_progress()
                next_progress_at = now + 10.0
            if next_checkpoint_at is not None and now >= next_checkpoint_at:
                with capture_lock:
                    har_recorder.checkpoint()
                next_checkpoint_at = now + float(har_checkpoint)
    finally:
        stop_event.set()
        close_logging()


if __name__ == "__main__":
    show_banner()


    class ArgParser(argparse.ArgumentParser):

        def error(self, message):
            print("r0capture HAR Edition v" + __version__)
            print("by " + __author__)
            print("上游项目：r0ysue/r0capture")
            print("Error: " + message)
            print()
            print(self.format_help().replace("usage:", "Usage:"))
            self.exit(0)


    parser = ArgParser(
        add_help=False,
        description="采集 Android 进程的 SSL 明文，并输出为 PCAP 或 HTTP/WebSocket HAR。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=r"""
示例：
    %(prog)s -U -f com.example.app
    %(prog)s -H 192.168.1.10:886 com.example.app
    %(prog)s --output-dir D:\captures -U com.example.app
    %(prog)s --no-pcap -U -f -verbose com.example.app
""")

    args = parser.add_argument_group("参数")
    args.add_argument("--output-dir", metavar="<目录>",
                      help="默认输出根目录（默认：脚本目录/output）")
    pcap_group = args.add_mutually_exclusive_group()
    pcap_group.add_argument("-pcap", '-p', metavar="<路径>", required=False,
                            help="自定义 PCAP 输出文件路径")
    pcap_group.add_argument("--no-pcap", action="store_true", default=False,
                            help="不生成 PCAP；默认会生成并分类保存")
    har_group = args.add_mutually_exclusive_group()
    har_group.add_argument("-har", "--har", metavar="<路径>", required=False,
                           help="自定义 HAR 输出路径")
    har_group.add_argument("--no-har", action="store_true", default=False,
                           help="不生成 HAR；默认会生成并分类保存")
    args.add_argument("--har-checkpoint", type=float, default=10.0, metavar="<秒>",
                      help="HAR 原子检查点间隔，0 表示禁用（默认 10 秒）")
    args.add_argument("-host", '-H', metavar="<主机:端口>", required=False,
                      help="连接 HOST 上的远程 frida-server")
    args.add_argument("-verbose", "-v", required=False, action="store_const", default=False,
                      const=True, help="输出详细日志、调用栈和 hexdump")
    args.add_argument("--java-hooks", dest="java_hooks", action="store_true", default=True,
                      help="启用完整 Java Socket/Keystore 采集（默认）")
    args.add_argument("--no-java-hooks", dest="java_hooks", action="store_false",
                      help="关闭 Java Socket/Keystore 采集，用于故障诊断")
    args.add_argument("--main-only", action="store_true", default=False,
                      help="只 Hook 选定的主进程，不注入子进程")
    args.add_argument("--multi-process", dest="multi_process", action="store_true", default=True,
                      help="采集目标包的匹配子进程（默认）")
    args.add_argument("--no-multi-process", dest="multi_process", action="store_false",
                      help="关闭子进程注入，用于故障诊断")
    args.add_argument("--native-metadata", dest="native_metadata", action="store_true", default=True,
                      help="启用 SSL/Socket 端点和会话元数据查询（默认）")
    args.add_argument("--no-native-metadata", dest="native_metadata", action="store_false",
                      help="关闭端点和会话元数据查询，用于故障诊断")
    args.add_argument("process", metavar="<进程名 | PID>",
                      help="需要采集 SSL 调用的进程：包名、应用名或 PID")
    args.add_argument("-ssl", default="", metavar="<库匹配>",
                      help="需要 Hook 的 SSL 库匹配模式")
    args.add_argument("--ssl-api", choices=("classic", "ex"), default="classic",
                      help="Native SSL API：classic=SSL_read/write，ex=SSL_read_ex/write_ex")
    args.add_argument("--list-targets", action="store_true", default=False,
                      help="仅列出主进程、子进程和跳过项，不执行注入")
    args.add_argument("--isUsb", "-U", default=False, action="store_true",
                      help="连接 USB 设备")
    args.add_argument("--isSpawn", "-f", default=False, action="store_true",
                      help="以 Spawn 模式启动应用")
    args.add_argument("-wait", "-w", type=int, metavar="<秒数>", default=0,
                      help="开始处理前等待的秒数")

    parsed = parser.parse_args()
    selected_process = int(parsed.process) if parsed.process.isdigit() else parsed.process
    if parsed.list_targets:
        list_target_processes(
            selected_process, host=parsed.host, is_usb=parsed.isUsb,
        )
        raise SystemExit(0)
    output_paths = build_output_paths(
        parsed.process,
        output_dir=parsed.output_dir,
        pcap=parsed.pcap,
        har=parsed.har,
        enable_pcap=not parsed.no_pcap,
        enable_har=not parsed.no_har,
    )
    logger.add(
        str(output_paths["log"]), rotation="500MB", encoding="utf-8",
        enqueue=True, retention="10 days",
    )
    logger.info(
        "Output paths: log={} pcap={} har={}",
        output_paths["log"], output_paths["pcap"], output_paths["har"],
    )

    ssl_log(
        selected_process,
        pcap=str(output_paths["pcap"]) if output_paths["pcap"] else None,
        har=str(output_paths["har"]) if output_paths["har"] else None,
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
        har_checkpoint=parsed.har_checkpoint,
        ssl_api=parsed.ssl_api,
    )
