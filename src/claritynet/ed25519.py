# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signatures (RFC 8032) in plain Python: the standard library has no Ed25519.

ClarityNet checks with `verify` that an update was signed by LucidaraSoft; the release job signs with `sign`
(tools/sign_update.py). A check takes a few milliseconds, which is fine for one file a day.

Based on the Python code in RFC 8032 section 6. Copyright (c) 2017 IETF Trust and the persons identified as
authors of the code. All rights reserved. Redistribution and use in source and binary forms, with or without
modification, is permitted pursuant to, and subject to the license terms contained in, the Simplified BSD
License set forth in Section 4.c of the IETF Trust's Legal Provisions Relating to IETF Documents
(https://trustee.ietf.org/license-info)."""

import hashlib

P = 2 ** 255 - 19                                     # the field
L = 2 ** 252 + 27742317777372353535851937790883648493  # the group order
D = -121665 * pow(121666, P - 2, P) % P
ROOT_M1 = pow(2, (P - 1) // 4, P)                     # a square root of -1


def _add(a, b):
    """Two points in extended coordinates (X, Y, Z, T), added."""
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    pa, pb = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    pc, pd = 2 * t1 * t2 * D % P, 2 * z1 * z2 % P
    e, f, g, h = pb - pa, pd - pc, pd + pc, pb + pa
    return e * f % P, g * h % P, f * g % P, e * h % P


def _times(s, point):
    result = (0, 1, 1, 0)                             # the neutral point
    while s:
        if s & 1:
            result = _add(result, point)
        point = _add(point, point)
        s >>= 1
    return result


def _same(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _x_for(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * ROOT_M1 % P
    if (x * x - x2) % P:
        return None
    return P - x if (x & 1) != sign else x


GY = 4 * pow(5, P - 2, P) % P
GX = _x_for(GY, 0)
BASE = (GX, GY, 1, GX * GY % P)


def _encode(point):
    zinv = pow(point[2], P - 2, P)
    x, y = point[0] * zinv % P, point[1] * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decode(data):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _x_for(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def _hash(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _secret(seed):
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    return (a & ((1 << 254) - 8)) | (1 << 254), digest[32:]


def public_key(seed):
    """The 32-byte public key for a 32-byte private seed."""
    return _encode(_times(_secret(seed)[0], BASE))


def sign(seed, message):
    """The 64-byte signature of `message` (bytes) with a 32-byte private seed."""
    a, prefix = _secret(seed)
    public = _encode(_times(a, BASE))
    r = _hash(prefix + message) % L
    first = _encode(_times(r, BASE))
    s = (r + _hash(first + public + message) % L * a) % L
    return first + int.to_bytes(s, 32, "little")


def verify(public, message, signature):
    """True when `signature` is a valid signature of `message` by `public`. Never raises on bad input."""
    if not (isinstance(public, bytes) and isinstance(signature, bytes) and len(public) == 32 and len(signature) == 64):
        return False
    point, first = _decode(public), _decode(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if point is None or first is None or s >= L:
        return False
    h = _hash(signature[:32] + public + message) % L
    return _same(_times(s, BASE), _add(first, _times(h, point)))
