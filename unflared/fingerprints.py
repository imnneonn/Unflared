"""Service fingerprinting (v2.5): JA4S-style TLS server fingerprint, an
HTTP header-order fingerprint, and banner grabs on open ports.

JARM needs ten handshakes; a JA4S-style ServerHello fingerprint needs one
and still separates nginx-from-Apache-from-IIS origins. The HTTP fingerprint
hashes header *order* + server banner, which survives content changes.
Banners (SSH/SMTP/FTP/POP3/IMAP/MySQL) identify the actual daemon version.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import socket
import struct

CONNECT_TIMEOUT = 4.0
BANNER_PORTS = [21, 22, 25, 110, 143, 3306]


def _client_hello(sni: str) -> bytes:
    """Minimal TLS 1.2 ClientHello with SNI, groups, sigalgs and ALPN."""
    host = sni.encode()
    sni_ext = struct.pack(">H", len(host) + 3) + \
        struct.pack(">BH", 0, len(host)) + host
    exts = b""
    for etype, payload in (
        (0x0000, sni_ext),
        (0x000a, struct.pack(">H", 4) + b"\x00\x17\x00\x18"),
        (0x000b, struct.pack(">B", 1) + b"\x00"),
        (0x000d, struct.pack(">H", 8) + b"\x04\x03\x05\x03\x06\x03\x08\x04"),
        (0x0010, struct.pack(">H", 12) + b"\x02h2\x08http/1.1"),
    ):
        exts += struct.pack(">HH", etype, len(payload)) + payload
    body = struct.pack(">H", 0x0303) + os.urandom(32) + b"\x00" + \
        struct.pack(">H", 2) + b"\xc0\x2f" + b"\x01\x00" + \
        struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _parse_server_hello(data: bytes) -> dict | None:
    if len(data) < 5 or data[0] != 0x16:
        return None
    rec_len = struct.unpack(">H", data[3:5])[0]
    msg = data[5:5 + rec_len]
    if len(msg) < 4 or msg[0] != 0x02:
        return None
    ln = int.from_bytes(msg[1:4], "big")
    msg = msg[4:4 + ln]
    if len(msg) < 35:
        return None
    ver = msg[0:2].hex()
    sid_len = msg[34]
    off = 35 + sid_len
    if len(msg) < off + 3:
        return None
    cipher = msg[off:off + 2].hex()
    off += 3                                   # cipher + compression
    ext_ids, alpn = [], ""
    if len(msg) >= off + 2:
        ext_len = struct.unpack(">H", msg[off:off + 2])[0]
        off += 2
        end = off + ext_len
        while off + 4 <= min(end, len(msg)):
            et, el = struct.unpack(">HH", msg[off:off + 4])
            payload = msg[off + 4:off + 4 + el]
            ext_ids.append(f"{et:04x}")
            if et == 0x0010 and len(payload) > 3:
                alpn = payload[3:3 + payload[2]].decode("ascii", "replace")
            off += 4 + el
    return {"ver": ver, "cipher": cipher, "exts": ext_ids, "alpn": alpn}


def ja4s_of(parsed: dict) -> str:
    a = f"t{parsed['ver']}{parsed['cipher']}{len(parsed['exts']):02d}"
    b = hashlib.sha256(",".join(parsed["exts"]).encode()).hexdigest()[:12]
    c = hashlib.sha256(parsed["alpn"].encode()).hexdigest()[:12]
    return f"{a}_{b}_{c}"


async def ja4s(host: str, port: int = 443, sni: str | None = None) -> str | None:
    def _do():
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT) as s:
            s.sendall(_client_hello(sni or host))
            data = s.recv(8192)
        p = _parse_server_hello(data)
        return ja4s_of(p) if p else None
    try:
        return await asyncio.get_running_loop().run_in_executor(None, _do)
    except Exception:
        return None


def http_fingerprint(status: int | None, headers: dict) -> str | None:
    """JA4H-style: status + hash of header names in wire order."""
    if status is None or not headers:
        return None
    names = ",".join(k.lower() for k in headers.keys())
    return f"{status}_{hashlib.sha256(names.encode()).hexdigest()[:12]}"


async def banners(ip: str, ports: list[int] | None = None) -> dict:
    """Read the greeting banner of services that speak first (plus SMTP
    EHLO and the MySQL handshake). Returns {port: banner-string}."""
    out: dict[int, str] = {}

    async def one(p: int):
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, p), CONNECT_TIMEOUT)
        except Exception:
            return
        try:
            if p == 25:
                writer.write(b"EHLO unflared.local\r\n")
                await writer.drain()
            data = await asyncio.wait_for(reader.read(256), CONNECT_TIMEOUT)
            if not data:
                return
            text = data.decode("utf-8", "replace")
            if p == 3306:
                m = re.search(rb"([0-9]+\.[0-9]+\.[0-9]+[-\w]*)", data)
                text = f"MySQL {m.group(1).decode()}" if m else "MySQL handshake"
            text = re.sub(r"\s+", " ", text).strip()[:120]
            if text:
                out[p] = text
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    await asyncio.gather(*(one(p) for p in (ports or BANNER_PORTS)))
    return dict(sorted(out.items()))
