"""What encryption a site's web server uses: its key, the keys of the authorities that signed it, and whether it can agree on a key in a way
a quantum computer can't undo.

Two connections to the server itself (never to where the name points), and no request is sent over either:

* `openssl s_client -showcerts` prints the chain with each key's type ("a:PKEY: EC, (prime256v1); ..." in OpenSSL 3.5,
  "a:PKEY: id-ecPublicKey, 256 (bit); ..." in 3.0; both tried, 2027-01-01). Python's own ssl module can't list a chain before 3.13.
  For an elliptic curve 3.0 prints only the size. A public authority may use only P-256, P-384 and P-521 (CA/Browser Forum Baseline
  Requirements, 6.1.1.5), so the size names the curve.
* A TLS 1.3 ClientHello (RFC 8446, 4.1.2) that offers a single group, X25519MLKEM768 (0x11EC, IANA "TLS Supported Groups"), with no key
  share. A server that has it answers with a HelloRetryRequest, which is a ServerHello (4.1.4); one that hasn't sends an alert. OpenSSL
  before 3.5 doesn't know this group, so it can't be asked.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import struct

HYBRID = 0x11EC
TIMEOUT = 8.0
NAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_-]{1,63})*$")
CURVES = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "256": "P-256", "384": "P-384", "521": "P-521"}
KEY = re.compile(r"^\s+a:PKEY: ([\w.-]+)(?:, \(?([\w-]+)\)?)?")
SIGNATURES = struct.pack(">11H", 0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0904)
MAX_CHAIN = 10
MAX_OUTPUT = 1 << 18


class ProbeFailed(Exception):
    pass


def key_name(kind: str, size: str | None) -> str:
    """"P-256", "RSA 2048", "Ed25519" or "ML-DSA-65" for what openssl calls it; its own word for anything else."""
    low = kind.lower()
    if low in ("ec", "id-ecpublickey"):
        return CURVES.get(size or "", f"EC {size}" if size else "EC")
    if low in ("rsa", "rsaencryption", "rsassapss"):
        return f"RSA {size}" if size else "RSA"
    if low in ("ed25519", "ed448"):
        return kind.capitalize()
    return kind.upper() if low.startswith("ml-dsa") else f"{kind} {size}".strip() if size else kind


def parse_chain(text: str) -> dict:
    """{"keys": [the server's key, then each authority's], "public": whether a public authority vouches for it}"""
    keys = [key_name(m[1], m[2]) for m in map(KEY.match, text.splitlines()) if m][:MAX_CHAIN]
    if not keys:
        raise ProbeFailed("no certificate came back")
    if "Verify return code: " not in text:
        raise ProbeFailed("openssl's answer was cut short")
    return {"keys": keys, "public": "Verify return code: 0 (ok)" in text}


async def chain(addr: str, port: int, name: str) -> dict:
    tool = shutil.which("openssl")
    if tool is None:
        raise ProbeFailed("openssl isn't installed")
    to = f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
    proc = await asyncio.create_subprocess_exec(tool, "s_client", "-connect", to, "-servername", name, "-showcerts", stdin=asyncio.subprocess.DEVNULL,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})
    try:
        async with asyncio.timeout(TIMEOUT):
            out = b""
            while part := await proc.stdout.read(1 << 16):      # a read gives what is there so far, not everything
                out += part if len(out) < MAX_OUTPUT else b""
            await proc.wait()
    except TimeoutError:
        raise ProbeFailed("no answer") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    return parse_chain(out.decode("utf-8", "replace"))


def hello(name: str, group: int = HYBRID) -> bytes:
    def ext(kind: int, body: bytes) -> bytes:
        return struct.pack(">HH", kind, len(body)) + body
    sni = name.encode("ascii")
    exts = (ext(0, struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni) + ext(10, struct.pack(">HH", 2, group))
            + ext(13, struct.pack(">H", len(SIGNATURES)) + SIGNATURES) + ext(43, b"\x02\x03\x04") + ext(51, b"\x00\x00"))
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    msg = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(msg)) + msg


async def has_hybrid(addr: str, port: int, name: str) -> bool:
    writer = None
    try:
        async with asyncio.timeout(TIMEOUT):
            reader, writer = await asyncio.open_connection(addr, port)
            writer.write(hello(name))
            await writer.drain()
            head = await reader.readexactly(6)
    except TimeoutError:
        raise ProbeFailed("no answer") from None
    except (OSError, asyncio.IncompleteReadError) as exc:
        raise ProbeFailed("it closed the connection" if isinstance(exc, asyncio.IncompleteReadError) else exc.strerror or type(exc).__name__) from None
    finally:
        if writer is not None:
            writer.close()
    if head[0] == 0x16 and head[5] == 2:
        return True
    if head[0] == 0x15:
        return False
    raise ProbeFailed("it doesn't speak TLS")


async def probe(addr: str, port: int, name: str) -> dict:
    """{"name", "keys", "public", "hybrid", "error"}: what one site uses. Never raises for a site that doesn't answer."""
    out = {"name": name, "keys": [], "public": None, "hybrid": None, "error": None}
    try:
        out.update(await chain(addr, port, name))
        out["hybrid"] = await has_hybrid(addr, port, name)
    except (ProbeFailed, OSError) as exc:
        out["error"] = str(exc)[:120] or type(exc).__name__
    return out


async def probe_all(targets: list[tuple[str, int, str]], at_once: int = 4) -> list[dict]:
    gate = asyncio.Semaphore(at_once)

    async def one(t):
        async with gate:
            return await probe(*t)
    return list(await asyncio.gather(*(one(t) for t in targets)))
