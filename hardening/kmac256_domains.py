"""Domain-separated KMAC256 primitives (NIST SP 800-185).

Pure-Python reference implementation. No HMAC fallback. Replace the sponge
backend only with a vetted native implementation while preserving vectors.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Final

_RATE: Final = 136
_MASK: Final = (1 << 64) - 1
_RC: Final = (
0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008)
_ROT = ((0,36,3,41,18),(1,44,10,45,2),(62,6,43,15,61),(28,55,25,21,56),(27,20,39,8,14))

def _rol(x: int, n: int) -> int:
    return x if n == 0 else ((x << n) | (x >> (64-n))) & _MASK

def _permute(a: list[int]) -> None:
    for rc in _RC:
        c=[a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20] for x in range(5)]
        d=[c[(x-1)%5]^_rol(c[(x+1)%5],1) for x in range(5)]
        for y in range(5):
            for x in range(5): a[x+5*y]^=d[x]
        b=[0]*25
        for y in range(5):
            for x in range(5): b[y+5*((2*x+3*y)%5)] = _rol(a[x+5*y],_ROT[x][y])
        for y in range(5):
            for x in range(5): a[x+5*y]=b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y])
        a[0]^=rc

def _left_encode(x: int) -> bytes:
    n=max(1,(x.bit_length()+7)//8); return bytes([n])+x.to_bytes(n,"big")
def _right_encode(x: int) -> bytes:
    n=max(1,(x.bit_length()+7)//8); return x.to_bytes(n,"big")+bytes([n])
def _encode_string(s: bytes) -> bytes: return _left_encode(len(s)*8)+s
def _bytepad(x: bytes, w: int) -> bytes:
    z=_left_encode(w)+x
    return z+bytes((-len(z))%w)

def _cshake256(data: bytes, out_len: int, function_name: bytes, customization: bytes) -> bytes:
    if not function_name and not customization:
        prefix=b""; suffix=0x1F
    else:
        prefix=_bytepad(_encode_string(function_name)+_encode_string(customization),_RATE)
        suffix=0x04
    msg=prefix+data
    padded=msg+bytes([suffix])
    padded+=bytes((_RATE-1-len(padded)%_RATE)%_RATE)
    padded+=b"\x80"
    state=[0]*25
    for off in range(0,len(padded),_RATE):
        block=padded[off:off+_RATE]
        for i in range(_RATE//8): state[i]^=int.from_bytes(block[8*i:8*i+8],"little")
        _permute(state)
    out=bytearray()
    while len(out)<out_len:
        for i in range(_RATE//8): out.extend(state[i].to_bytes(8,"little"))
        if len(out)<out_len: _permute(state)
    return bytes(out[:out_len])

def kmac256(key: bytes, message: bytes, customization: bytes, output_length: int=64) -> bytes:
    if not isinstance(key,bytes) or len(key)<32: raise ValueError("KMAC256 key must be at least 32 bytes")
    if not isinstance(message,bytes) or not isinstance(customization,bytes): raise TypeError("message and customization must be bytes")
    if not 1 <= output_length <= 4096: raise ValueError("invalid KMAC output length")
    framed=_bytepad(_encode_string(key),_RATE)+message+_right_encode(output_length*8)
    return _cshake256(framed,output_length,b"KMAC",customization)

@dataclass(frozen=True)
class KMACProfile:
    name: str
    customization: bytes
    output_length: int=64

RATCHET = KMACProfile("ratchet-derivation",b"SOV-KMAC256-RATCHET-v1",64)
OP_AUTH = KMACProfile("operation-authentication",b"SOV-KMAC256-OPAUTH-v1",64)
SESSION = KMACProfile("session-binding",b"SOV-KMAC256-SESSION-v1",64)
PROFILES: Final = (RATCHET,OP_AUTH,SESSION)

def derive_ratchet(key: bytes, context: bytes) -> bytes:
    return kmac256(key,b"RATCHET\x00"+context,RATCHET.customization,RATCHET.output_length)
def authenticate_operation(key: bytes, operation_frame: bytes) -> bytes:
    return kmac256(key,b"OPAUTH\x00"+operation_frame,OP_AUTH.customization,OP_AUTH.output_length)
def bind_session(key: bytes, session_frame: bytes) -> bytes:
    return kmac256(key,b"SESSION\x00"+session_frame,SESSION.customization,SESSION.output_length)
