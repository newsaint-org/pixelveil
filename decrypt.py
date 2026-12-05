#!/usr/bin/env python3
"""
PixelVeil standalone recovery script (format v1)
=================================================

Recovers a file hidden with PixelVeil's "Encrypt" mode, or reverses a
"Scramble" mode image, without needing the PixelVeil web page itself.

See PIXELVEIL_FORMAT.md in this same folder for the full format spec and
for how to re-derive every constant used below.

Install dependencies once:
    pip install argon2-cffi cryptography pillow

Usage:
    python3 decrypt.py IMAGE PASSWORD [-o OUTPUT] [--method encrypt|scramble|auto]

Examples:
    python3 decrypt.py secret.png "my password"
    python3 decrypt.py scrambled.webp "my password" --method scramble -o restored.png
"""
import argparse
import struct
import sys
import unicodedata
from pathlib import Path

from PIL import Image
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ENC_SALT, ENC_NONCE, ENC_TAG, ENC_VERSION = 16, 12, 16, 1
PBKDF2_ITERATIONS = 600_000


# ---------------------------------------------------------------- Encrypt --

def argon2id_key(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=unicodedata.normalize('NFKC', password).encode('utf-8'),
        salt=salt, time_cost=3, memory_cost=65536, parallelism=1,
        hash_len=32, type=Type.ID,
    )


def image_to_rgb_stream(img: Image.Image) -> bytes:
    """Row-major R,G,B bytes for every pixel; alpha is not part of the stream."""
    rgb = img.convert('RGB')
    return rgb.tobytes()  # PIL already gives row-major (y outer, x inner) R,G,B order


def try_decrypt_encrypt_mode(rgb_stream: bytes, password: str):
    """Returns (name, file_bytes) on success, or None if the password is wrong
    for Encrypt mode (this is NEVER a guess: AES-GCM authentication either
    passes or it doesn't)."""
    if len(rgb_stream) < ENC_SALT + ENC_NONCE + ENC_TAG + 6:
        return None
    salt = rgb_stream[:ENC_SALT]
    nonce = rgb_stream[ENC_SALT:ENC_SALT + ENC_NONCE]
    ciphertext = rgb_stream[ENC_SALT + ENC_NONCE:]
    key = argon2id_key(password, salt)
    try:
        pt = AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception:
        return None  # wrong password, or not an Encrypt-mode image at all
    if pt[0] != ENC_VERSION:
        return None
    name_len = pt[1]
    name = pt[2:2 + name_len].decode('utf-8', errors='replace')
    file_len = struct.unpack('>I', pt[2 + name_len:6 + name_len])[0]
    file_bytes = pt[6 + name_len:6 + name_len + file_len]
    if len(file_bytes) != file_len:
        return None
    return name, file_bytes


# ---------------------------------------------------------------- Scramble --

def pbkdf2_key(password: str, width: int, height: int) -> bytes:
    salt = f'pixelveil-v1|{width}x{height}'.encode('utf-8')
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS)
    return kdf.derive(unicodedata.normalize('NFKC', password).encode('utf-8'))


class ChaChaWordStream:
    """32-bit little-endian words from ChaCha20 (RFC7539 convention: 4-byte LE
    block counter + 12 zero-byte nonce, counter starting at 0) — confirmed
    byte-for-byte identical to PixelVeil's hand-rolled JS keystream."""
    def __init__(self, key: bytes):
        self._key = key
        self._counter = 0
        self._buf = b''
        self._pos = 0

    def _refill(self):
        nonce = struct.pack('<I', self._counter) + b'\x00' * 12
        self._counter += 1
        cipher = Cipher(algorithms.ChaCha20(self._key, nonce), mode=None)
        self._buf = cipher.encryptor().update(b'\x00' * 64)  # one block = 16 words
        self._pos = 0

    def next_u32(self) -> int:
        if self._pos >= len(self._buf):
            self._refill()
        v = struct.unpack_from('<I', self._buf, self._pos)[0]
        self._pos += 4
        return v


def rand_below(n: int, stream: ChaChaWordStream) -> int:
    limit = (2 ** 32 // n) * n
    while True:
        v = stream.next_u32()
        if v < limit:
            return v % n


def make_permutation(n: int, stream: ChaChaWordStream):
    p = list(range(n))
    for i in range(n - 1, 0, -1):
        j = rand_below(i + 1, stream)
        p[i], p[j] = p[j], p[i]
    return p


def unscramble(rgb_stream: bytes, width: int, height: int, password: str) -> bytes:
    n = width * height
    key = pbkdf2_key(password, width, height)
    perm = make_permutation(n, ChaChaWordStream(key))
    out = bytearray(len(rgb_stream))
    for i in range(n):
        out[perm[i] * 3: perm[i] * 3 + 3] = rgb_stream[i * 3: i * 3 + 3]
    return bytes(out)


def smoothness_score(rgb_stream: bytes, width: int, height: int, sample_cap: int = 60_000) -> float:
    """Same heuristic PixelVeil's web UI uses: ~1.0 means the pixel order looks
    random/scrambled; well under 1 means it looks like an ordinary photo."""
    import random as _random

    def luma(i):
        o = i * 3
        return (rgb_stream[o] * 299 + rgb_stream[o + 1] * 587 + rgb_stream[o + 2] * 114) / 1000

    n = width * height
    if n < 4 or width < 2:
        return 1.0
    total_adj = (width - 1) * height
    step = max(1, total_adj // sample_cap)
    adj_sum, adj_count = 0.0, 0
    for y in range(height):
        base = y * width
        x = 0
        while x < width - 1:
            i = base + x
            adj_sum += abs(luma(i) - luma(i + 1))
            adj_count += 1
            if adj_count >= sample_cap:
                break
            x += step
        if adj_count >= sample_cap:
            break
    avg_adj = adj_sum / max(1, adj_count)

    rnd = _random.Random(0xC0FFEE ^ n)
    pairs = min(sample_cap, 60_000)
    rand_sum = sum(abs(luma(rnd.randrange(n)) - luma(rnd.randrange(n))) for _ in range(pairs))
    avg_rand = rand_sum / pairs
    if avg_rand < 1e-6:
        return 0.0
    return min(1.5, avg_adj / avg_rand)


# --------------------------------------------------------------------- CLI --

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('image', help='the PixelVeil image to recover (.png, .webp, or .jxl if Pillow supports it)')
    ap.add_argument('password')
    ap.add_argument('-o', '--output', help='output path (default: derived from the result)')
    ap.add_argument('--method', choices=['encrypt', 'scramble', 'auto'], default='auto',
                     help='which PixelVeil mode produced this image (default: try Encrypt, then Scramble)')
    args = ap.parse_args()

    img = Image.open(args.image)
    w, h = img.size
    stream = image_to_rgb_stream(img)
    print(f'Read {args.image}: {w}x{h} pixels ({len(stream)} RGB bytes).')

    if args.method in ('encrypt', 'auto'):
        print('Trying Encrypt mode (AES-256-GCM)...')
        result = try_decrypt_encrypt_mode(stream, args.password)
        if result:
            name, file_bytes = result
            out_path = args.output or name or 'restored.bin'
            Path(out_path).write_bytes(file_bytes)
            print(f'Success — password confirmed by authentication, not guessed.')
            print(f'Recovered original filename: {name!r} ({len(file_bytes)} bytes) -> wrote {out_path}')
            return
        print('  Not an Encrypt-mode match (wrong password, or this image used Scramble).')
        if args.method == 'encrypt':
            sys.exit('Failed: Encrypt mode did not authenticate. Check the password.')

    print('Trying Scramble mode (pixel permutation)...')
    restored = unscramble(stream, w, h, args.password)
    score = smoothness_score(restored, w, h)
    verdict = ('looks like an ordinary photo — almost certainly correct' if score <= 0.45 else
               'still looks scrambled/random — the password is probably wrong' if score >= 0.75 else
               "unclear — could be right, could be a busy/noisy photo; look at the output")
    print(f'  Smoothness score: {score:.3f} ({verdict})')

    out_path = args.output or (Path(args.image).stem + '.restored.png')
    # Always write real PNG bytes regardless of the extension on out_path, so an
    # unusual --output choice can't crash the save.
    Image.frombytes('RGB', (w, h), restored).save(out_path, format='PNG')
    print(f'Wrote {out_path} — open it and check by eye; Scramble mode has no way to prove success.')


if __name__ == '__main__':
    main()
