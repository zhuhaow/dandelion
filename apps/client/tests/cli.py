"""--tun requires an empty Linux netns or an elevated macOS/Windows runner."""

from contextlib import contextmanager
import http.client
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


# Keep routes narrow outside a netns. Never change the host's DNS settings.
MACOS = sys.platform == "darwin"
WINDOWS = os.name == "nt"
V4 = ipaddress.ip_network("198.18.0.0/15" if sys.platform == "linux" else "198.19.253.0/28")
V6 = ipaddress.ip_network("fd42:da7e:11::/64")


@contextmanager
def running_client(binary, config):
    log = config.with_suffix(".log")

    def wait_for(message, count=1):
        deadline = time.monotonic() + (45 if WINDOWS else 12)
        while time.monotonic() < deadline and client.poll() is None:
            if log.read_text(encoding="utf-8", errors="replace").count(message) >= count:
                return
            time.sleep(0.05)
        raise RuntimeError(f"expected {message!r} {count} time(s)")

    with log.open("w") as output:
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
        client = subprocess.Popen([binary, "-c", config], stderr=output, creationflags=flags)
    try:
        wait_for("client running")
        if MACOS or WINDOWS:
            wait_for("monitoring primary network interfaces")
        yield wait_for
        assert client.poll() is None, "client exited before shutdown"
        if WINDOWS:
            client.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            client.terminate()
        status = client.wait(timeout=10)
        assert status == 0, status
    finally:
        if client.poll() is None:
            client.kill()
            client.wait()
        print(log.read_text(encoding="utf-8", errors="replace"))


def check_local_geoip(binary, config):
    # A malformed database distinguishes a successful open from a missing file.
    (config.parent / "local.mmdb").write_bytes(b"invalid database")
    config.write_text("""
        export default ({geoip, reject}) => {
            geoip.open("./local.mmdb");
            return {route: () => reject};
        }
    """, encoding="utf-8")
    result = subprocess.run([binary, "-c", config], capture_output=True, timeout=10)
    assert result.returncode != 0 and b"metadata" in result.stderr.lower(), result.stderr


def check_proxy(proxy):
    with socket.create_server(("127.0.0.1", 0)) as origin:
        origin.settimeout(5)
        target = f"127.0.0.1:{origin.getsockname()[1]}"
        with socket.create_connection(proxy, timeout=5) as conn:
            conn.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            response = http.client.HTTPResponse(conn)
            response.begin()
            assert response.status == 200
            response.close()
            peer, _ = origin.accept()
            with peer, peer.makefile("rb") as upstream, conn.makefile("rb") as downstream:
                peer.settimeout(5)
                conn.sendall(b"ping")
                assert upstream.read(4) == b"ping"
                peer.sendall(b"pong")
                assert downstream.read(4) == b"pong"


def check_dns(label):
    # A over IPv4/UDP and AAAA over IPv6/TCP, both synthesized locally.
    for network, kind in [(V4, 1), (V6, 28)]:
        server = (str(network[2]), 53)
        query = struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0)
        query += bytes([len(label)]) + label + b"\x04test\x00" + struct.pack("!HH", kind, 1)
        if kind == 1:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                sock.connect(server)
                sock.send(query)
                reply = sock.recv(512)
        else:
            with socket.create_connection(server, timeout=5) as sock:
                sock.sendall(struct.pack("!H", len(query)) + query)
                with sock.makefile("rb") as stream:
                    (length,) = struct.unpack("!H", stream.read(2))
                    reply = stream.read(length)
                    assert len(reply) == length
        tx, flags, *counts = struct.unpack_from("!6H", reply)
        assert tx == 42 and flags & 0x820F == 0x8000 and counts == [1, 1, 0, 0], reply
        assert reply[12:len(query)] == query[12:], reply
        # The only answer ends the packet, regardless of owner name compression.
        expected = network[4].packed
        rr_type, rr_class, _, size = struct.unpack_from("!HHIH", reply, -10 - len(expected))
        assert (rr_type, rr_class, size) == (kind, 1, len(expected)), reply
        assert reply.endswith(expected), reply


def mac_route(address):
    family = "-inet" if address.version == 4 else "-inet6"
    result = subprocess.run(
        ["/sbin/route", "-n", "get", family, str(address)],
        capture_output=True, text=True, timeout=5,
    )
    # Runners without an IPv6 default may have no route before or after utun.
    if "not in table" in result.stderr:
        return None
    result.check_returncode()
    for line in result.stdout.splitlines():
        if line.strip().startswith("interface:"):
            return line.split()[1]
    raise RuntimeError(f"no interface for {address}: {result.stdout}")


def check_macos_tun(binary, config):
    # Check both the DNS endpoint and the first address the client allocates.
    addresses = [net[offset] for net in (V4, V6) for offset in (2, 4)]
    original = [mac_route(addr) for addr in addresses]
    for label in (b"before", b"after"):
        existing = {name for _, name in socket.if_nameindex()}
        with running_client(binary, config):
            routes = [mac_route(addr) for addr in addresses]
            interface = routes[0]
            assert interface and interface.startswith("utun") and interface not in existing, routes
            assert all(route == interface for route in routes), routes
            check_dns(label)

        # Darwin can finish detaching the interface after the process exits.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if interface not in dict(socket.if_nameindex()).values():
                if [mac_route(addr) for addr in addresses] == original:
                    break
            time.sleep(0.05)
        else:
            raise RuntimeError(f"{interface} or its test routes remained after shutdown")


def windows_routes():
    # Connecting a UDP socket selects a source address without sending data.
    for network, family in [(V4, socket.AF_INET), (V6, socket.AF_INET6)]:
        for offset in (2, 4):
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                try:
                    sock.connect((str(network[offset]), 53))
                except OSError:
                    yield None  # The runner may have no IPv6 default route.
                else:
                    yield ipaddress.ip_address(sock.getsockname()[0])


def check_windows_tun(binary, config):
    expected = [V4[1], V4[1], V6[1], V6[1]]
    original = list(windows_routes())
    assert original != expected
    for label in (b"before", b"after"):
        with running_client(binary, config):
            assert list(windows_routes()) == expected
            check_dns(label)
        deadline = time.monotonic() + 10
        while list(windows_routes()) != original:
            if time.monotonic() >= deadline:
                raise RuntimeError("Wintun routes remained after shutdown")
            time.sleep(0.1)


def ip(*args):
    return subprocess.check_output(["ip", *args], timeout=5)


def check_linux_tun(binary, config, proxy):
    baseline = set(socket.if_nameindex())
    ip("route", "add", "default", "dev", "lo")
    with running_client(binary, config) as wait_for:
        check_proxy(proxy)
        check_dns(b"before")
        ip("route", "del", "default", "dev", "lo")
        wait_for("waiting for a default route")
        assert set(socket.if_nameindex()) == baseline
        # Hold the old port through one attempt, then allow a full restart.
        with socket.create_server(proxy):
            ip("route", "add", "default", "dev", "lo")
            wait_for("binding local proxy")
        wait_for("client running", 2)
        check_proxy(proxy)
        check_dns(b"after")
    assert set(socket.if_nameindex()) == baseline


def main():
    tun = "--tun" in sys.argv
    binary = sys.argv[1]
    if WINDOWS:
        import ctypes
        # A headless runner needs a console to send Ctrl+Break to the child group.
        kernel = ctypes.windll.kernel32
        if not kernel.GetConsoleCP() and not kernel.AllocConsole():
            raise ctypes.WinError()
        if not binary.lower().endswith(".exe"):
            binary += ".exe"
    if tun and sys.platform == "linux":
        # An empty namespace can include dormant kernel tunnel devices.
        links = json.loads(ip("-j", "link", "show"))
        active = {link["ifname"] for link in links if "UP" in link["flags"]}
        if active - {"lo"} or ip("-4", "route") or ip("-6", "route"):
            sys.exit("Run --tun in an empty network namespace")
        ip("link", "set", "lo", "up")

    with socket.create_server(("127.0.0.1", 0)) as listener:
        proxy = listener.getsockname()

    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "test.mjs"
        if not tun:
            check_local_geoip(binary, config)
        (config.parent / "local.txt").write_bytes(b"127.0.0.1\t::1\r\n")
        config.write_text(f"""
            export default ({{ dns, inbound, outbound, ipList }}) => {{
                const resolver = dns.udp({{ servers: ["192.0.2.53"] }});
                const direct = outbound.direct({{ resolver }});
                const local = ipList.open("./local.txt");
                const gateway = outbound.gateway({{ host: "192.0.2.1", token: "test-token" }});
                inbound.http("127.0.0.1:{proxy[1]}");
                if ({str(tun).lower()}) inbound.tun({{
                    resolver, trySetupDNS: false,
                    fakeIp: {{ ipv4: "{V4}", ipv6: "{V6}", capacity: 8 }},
                }});
                return {{
                    route: host => local.contains(host) ? direct : gateway,
                    tryMonitorNetworkChange: {str(tun or MACOS or WINDOWS).lower()},
                }};
            }};
        """, encoding="utf-8")
        if not tun:
            with running_client(binary, config):
                check_proxy(proxy)
        elif MACOS:
            check_macos_tun(binary, config)
        elif WINDOWS:
            check_windows_tun(binary, config)
        elif sys.platform == "linux":
            check_linux_tun(binary, config, proxy)
        else:
            sys.exit("TUN tests require Linux, macOS or Windows")


if __name__ == "__main__":
    main()
