import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import r0capture_har as capture


def _frame(frame_type, flags, stream_id, payload):
    return (
        len(payload).to_bytes(3, "big")
        + bytes((frame_type, flags))
        + struct.pack(">I", stream_id)
        + payload
    )


class WebSocketTests(unittest.TestCase):
    def test_upgrade_and_messages_are_exported_to_chrome_har_extension(self):
        entries = []

        def sink(transaction):
            entry = capture._transaction_to_har(transaction)
            entries.append(entry)
            return entry

        connection = capture._Http1Connection(True, "1.2.3.4", 443, "c1", sink)
        connection.feed(
            "out",
            b"GET /chat HTTP/1.1\r\nHost: example.test\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Sec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n\r\n",
            1.0,
        )
        connection.feed(
            "in",
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
            b"Upgrade: websocket\r\nSec-WebSocket-Accept: y\r\n\r\n",
            2.0,
        )

        mask = b"\x01\x02\x03\x04"
        payload = b"hello"
        masked = bytes(value ^ mask[index & 3] for index, value in enumerate(payload))
        connection.feed("out", b"\x81\x85" + mask + masked, 3.0)
        connection.feed("in", b"\x01\x03hel", 4.0)
        connection.feed("in", b"\x80\x02lo", 5.0)
        connection.feed("in", b"\x82\x03\x00\x01\xff", 6.0)

        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["_resourceType"], "websocket")
        self.assertEqual(entry["response"]["status"], 101)
        self.assertEqual(
            [(message["type"], message["opcode"], message["data"])
            for message in entry["_webSocketMessages"]],
            [
                ("send", 1, "hello"),
                ("receive", 1, "hello"),
                ("receive", 2, "AAH/"),
            ],
        )


class Http2Tests(unittest.TestCase):
    @unittest.skipIf(capture.HpackDecoder is None, "hpack is not installed")
    def test_headers_continuation_is_decoded_only_after_end_headers(self):
        from hpack import Encoder

        transactions = []
        connection = capture._Http2Connection(True, "1.2.3.4", 443, "h2", transactions.append)
        request_block = Encoder().encode([
            (":method", "GET"), (":scheme", "https"),
            (":authority", "example.test"), (":path", "/"),
        ])
        split = max(1, len(request_block) // 2)
        outgoing = (
            capture.HTTP2_PREFACE
            + _frame(capture._Http2Connection.FRAME_HEADERS, 0, 1, request_block[:split])
            + _frame(
                capture._Http2Connection.FRAME_CONTINUATION,
                capture._Http2Connection.FLAG_END_HEADERS,
                1,
                request_block[split:],
            )
        )
        connection.feed("out", outgoing, 1.0)

        response_block = Encoder().encode([(':status', '200'), ('content-length', '0')])
        connection.feed(
            "in",
            _frame(
                capture._Http2Connection.FRAME_HEADERS,
                capture._Http2Connection.FLAG_END_HEADERS
                | capture._Http2Connection.FLAG_END_STREAM,
                1,
                response_block,
            ),
            2.0,
        )
        self.assertEqual(len(transactions), 1)
        self.assertEqual(transactions[0]["url"], "https://example.test/")
        self.assertEqual(transactions[0]["status"], 200)

    @unittest.skipIf(capture.HpackDecoder is None, "hpack is not installed")
    def test_hpack_failure_resets_only_the_current_direction(self):
        connection = capture._Http2Connection(True, "1.2.3.4", 443, "h2", lambda _: None)
        connection._decode_headers("in", 1, "headers", b"\xff\xff\xff\xff", False, 1.0)
        self.assertEqual(connection.sides["in"].hpack_failures, 1)
        self.assertEqual(connection.sides["out"].hpack_failures, 0)
        self.assertTrue(connection.streams[1]["errors"])


class CheckpointTests(unittest.TestCase):
    @unittest.skipIf(capture.HpackDecoder is None, "hpack is not installed")
    def test_checkpoint_is_atomic_and_does_not_close_recorder(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.har"
            recorder = capture.HarRecorder(path)
            transaction = capture._new_transaction("HTTP/1.1", "1.2.3.4", "c1")
            transaction.update({
                "method": "GET",
                "url": "https://example.test/",
                "request_start": 1.0,
                "request_end": 1.0,
                "response_start": 2.0,
                "response_end": 2.0,
                "status": 200,
                "complete": True,
            })
            recorder._add_entry(transaction)
            recorder.checkpoint()
            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertTrue(document["log"]["_r0capture"]["checkpoint"])
            self.assertEqual(len(document["log"]["entries"]), 1)
            self.assertFalse(recorder.closed)


class OutputPathTests(unittest.TestCase):
    def test_default_paths_are_grouped_by_type_and_target(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = capture.build_output_paths(
                "com.example:worker/test", output_dir=directory,
                run_id="20260818_010203_456",
            )
            target = "com.example_worker_test"
            self.assertEqual(
                paths["log"],
                Path(directory).resolve() / "logs" / target
                / "r0capture_20260818_010203_456.log",
            )
            self.assertEqual(paths["pcap"].parent.name, target)
            self.assertEqual(paths["pcap"].parent.parent.name, "pcap")
            self.assertEqual(paths["har"].parent.parent.name, "har")
            self.assertTrue(paths["log"].parent.is_dir())

    def test_outputs_can_be_independently_disabled(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = capture.build_output_paths(
                "target", output_dir=directory,
                enable_pcap=False, enable_har=False, run_id="run",
            )
            self.assertIsNone(paths["pcap"])
            self.assertIsNone(paths["har"])
            self.assertTrue(paths["log"].parent.is_dir())


class TargetPreviewTests(unittest.TestCase):
    def test_list_targets_classifies_without_attaching(self):
        def process(pid, name, applications=None):
            return type("Process", (), {
                "pid": pid,
                "name": name,
                "parameters": {"applications": applications or ["com.example"]},
            })()

        main = process(1, "com.example")
        child = process(2, "com.example:worker")
        auxiliary = process(3, "com.example:safemode")
        renderer = process(4, "com.example:renderer")
        application = type("Application", (), {
            "identifier": "com.example", "name": "Example", "pid": 1,
        })()

        class Device:
            def enumerate_applications(self, scope="minimal"):
                return [application]

            def enumerate_processes(self, scope="full"):
                return [main, child, auxiliary, renderer]

            def get_process_by_pid(self, pid):
                return {1: main, 2: child, 3: auxiliary, 4: renderer}[pid]

        with mock.patch.object(capture, "_connect_frida_device", return_value=(Device(), None)):
            rows = capture.list_target_processes("com.example")
        roles = {pid: role for pid, _name, role in rows}
        self.assertEqual(roles[1], "main")
        self.assertEqual(roles[2], "child")
        self.assertEqual(roles[3], "skip-auxiliary")
        self.assertEqual(roles[4], "skip-renderer")


if __name__ == "__main__":
    unittest.main()
