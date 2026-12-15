"""
Multi-Segment Lab Testbed Simulator (Project #16: Network Segmentation Verification)
Spins up real local TCP socket listeners for the 5 host VMs across 4 segments:
  - users-pc   (192.168.10.10) : SSH 22
  - web-server (192.168.20.10) : HTTP 80, HTTPS 443, SSH 22
  - db-server  (192.168.20.20) : MySQL 3306, SSH 22
  - guest-pc   (192.168.30.10) : SSH 22
  - mgmt-pc    (192.168.40.10) : SSH 22

Supports two firewall profiles:
  - 'misconfigured' (Before Fix): includes the 3 planted mistakes (M1, M2, M3)
    producing 5 of 21 mismatches across users (4), guest (1), mgmt (0).
  - 'corrected' (After Fix): enforces the intended policy (0 of 21 mismatches).
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Dict, List, Tuple


# 3 planted mistakes -> 5 mismatched test keys under the misconfigured firewall
MISCONFIGURED_ALLOWS: Dict[str, str] = {
    "users>web>22": "M1",    # F1: whole Servers subnet allowed
    "users>db>3306": "M1",   # F1: whole Servers subnet allowed
    "users>db>22": "M1",     # F1: whole Servers subnet allowed
    "guest>db>3306": "M2",   # F2: leftover guest->db:3306 rule
    "users>mgmt>22": "M3",   # F3: temporary users->mgmt:22 rule
}


class LabTestbedSimulator:
    """Manages real TCP listener sockets for all 5 lab hosts."""

    def __init__(self, topology_path: Path, profile: str = "misconfigured") -> None:
        self.topology_path = topology_path
        self.profile = profile
        self.topology = json.loads(topology_path.read_text(encoding="utf-8"))
        self._servers: List[socket.socket] = []
        self._threads: List[threading.Thread] = []
        self._running = False
        self.bound_endpoints: Dict[Tuple[str, int], Tuple[str, int]] = {}

    def _handle_client(self, conn: socket.socket, banner: bytes) -> None:
        try:
            conn.settimeout(0.8)
            conn.sendall(banner)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop(self, srv: socket.socket, service_name: str, host_name: str) -> None:
        banner = f"LAB-SVC {host_name} ({service_name}) READY\r\n".encode("utf-8")
        while self._running:
            try:
                srv.settimeout(0.25)
                conn, _ = srv.accept()
                t = threading.Thread(
                    target=self._handle_client, args=(conn, banner), daemon=True
                )
                t.start()
            except socket.timeout:
                continue
            except OSError:
                break

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        for seg in self.topology.get("segments", []):
            for host in seg.get("hosts", []):
                demo_host = host.get("demo_host", "127.0.0.1")
                for svc in host.get("services", []):
                    demo_port = int(svc["demo_port"])
                    logical_port = int(svc["port"])
                    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        srv.bind((demo_host, demo_port))
                    except OSError:
                        srv.bind((demo_host, 0))
                    srv.listen(16)
                    actual_port = srv.getsockname()[1]
                    self.bound_endpoints[(host["hostname"], logical_port)] = (
                        demo_host,
                        actual_port,
                    )
                    self._servers.append(srv)
                    t = threading.Thread(
                        target=self._accept_loop,
                        args=(srv, svc["name"], host["hostname"]),
                        daemon=True,
                    )
                    t.start()
                    self._threads.append(t)

    def stop(self) -> None:
        self._running = False
        for srv in self._servers:
            try:
                srv.close()
            except OSError:
                pass
        self._servers.clear()
        self._threads.clear()

    def is_forwarding_permitted(self, rule_key: str, intended: str) -> bool:
        if self.profile in ("corrected", "hardened"):
            return intended.upper() == "ALLOWED"
        if rule_key in MISCONFIGURED_ALLOWS:
            return True
        return intended.upper() == "ALLOWED"


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    sim = LabTestbedSimulator(root / "config" / "lab_topology.json", profile="misconfigured")
    sim.start()
    print("Lab Simulator active endpoints:")
    for key, val in sim.bound_endpoints.items():
        print(f"  {key[0]}:{key[1]} -> {val[0]}:{val[1]}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sim.stop()
        print("\nSimulator stopped.")
