"""UDP syslog listener.

A socketserver thread only receives packets and puts them on a bounded queue; a separate worker
thread runs the (slower) pipeline. A slow threat-intel lookup therefore never stops us reading
the socket, and if the queue ever fills up, messages are counted as dropped instead of piling up.
"""
import ipaddress
import logging
import queue
import socket
import socketserver
import threading
import time

from app.timeutils import utc_now

logger = logging.getLogger(__name__)
MAX_DATAGRAM = 65535  # the largest possible UDP payload, so no packet is ever too big to read


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data, _socket = self.request
        self.server.listener.enqueue(data, self.client_address[0])


class _UDPServer(socketserver.UDPServer):
    max_packet_size = MAX_DATAGRAM  # socketserver's default is 8192

    def __init__(self, address, listener):
        self.listener = listener
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, _Handler)


class SyslogListener:
    def __init__(self, pipeline, host: str = "0.0.0.0", port: int = 5140,
                 allowed_senders=(), queue_size: int = 10_000):
        self.pipeline = pipeline
        self.host = host
        self.port = port
        self.allowed = [ipaddress.ip_network(entry, strict=False) for entry in allowed_senders]
        self.queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._counts = {"received": 0, "processed": 0, "failed": 0, "dropped": 0, "rejected": 0}
        self._in_flight = 0
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._server = None
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        try:
            self._server = _UDPServer((self.host, self.port), self)
        except OSError as exc:
            raise RuntimeError(
                f"Can't listen for syslog on UDP {self.host}:{self.port} ({exc}). Is another copy "
                "already running? You can pick another port with SYSLOG_PORT in Backend/.env."
            ) from exc
        self.port = self._server.server_address[1]  # the real port if 0 ("any free port") was asked
        self._threads = [
            threading.Thread(target=self._server.serve_forever, name="syslog-receiver", daemon=True),
            threading.Thread(target=self._work, name="syslog-worker", daemon=True),
        ]
        for thread in self._threads:
            thread.start()
        logger.info("Listening for syslog on udp://%s:%d", self.host, self.port)

    def stop(self) -> None:
        self._stopping.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)

    @property
    def running(self) -> bool:
        return bool(self._threads) and all(thread.is_alive() for thread in self._threads)

    def snapshot(self) -> dict:
        with self._lock:
            counts = dict(self._counts)
        return {"running": self.running, "host": self.host, "port": self.port,
                "queued": self.queue.qsize(), **counts}

    def wait_until_idle(self, timeout: float = 10.0) -> bool:
        """Block until every received message has been processed (used by tests and demos)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if self._in_flight == 0:
                    return True
            time.sleep(0.02)
        return False

    def enqueue(self, data: bytes, sender: str) -> None:
        with self._lock:
            self._counts["received"] += 1
        if self.allowed and not self._is_allowed(sender):
            self._count("rejected")
            return
        with self._lock:
            self._in_flight += 1
        try:
            self.queue.put_nowait((data, sender, utc_now()))
        except queue.Full:
            with self._lock:
                self._in_flight -= 1
                self._counts["dropped"] += 1

    def _is_allowed(self, sender: str) -> bool:
        try:
            address = ipaddress.ip_address(sender)
        except ValueError:
            return False
        return any(address in network for network in self.allowed)

    def _count(self, name: str) -> None:
        with self._lock:
            self._counts[name] += 1

    def _work(self) -> None:
        while not self._stopping.is_set():
            try:
                data, sender, received_at = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.pipeline.process(data.decode("utf-8", errors="replace"), sender, received_at)
                self._count("processed")
            except Exception:  # one bad message must never stop the listener
                self._count("failed")
                logger.exception("Failed to process a syslog message from %s", sender)
            finally:
                with self._lock:
                    self._in_flight -= 1
