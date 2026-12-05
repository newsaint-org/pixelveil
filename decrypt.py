#!/usr/bin/env python3
"""
PixelVeil standalone recovery kit (format v1, PixelVeil 1.1)
============================================================

Recovers PixelVeil data without the PixelVeil web page:

  reveal   Recover a file hidden with Scrambler > Encrypt, or reverse
           Scrambler > Scramble.
  extract  Read text hidden with Steganography (plain or password-protected).
  recover  Dictionary search for your own forgotten Scrambler password
           (Fast = exact list, --slow = also common variations).
  detect   Report what an image appears to contain (no password needed).
  selftest Check this script against the test vectors in PIXELVEIL.md.

See PIXELVEIL.md in this folder for the full byte-level format spec.

Dependencies:
    pip install pillow cryptography argon2-cffi
(argon2-cffi is only needed for Encrypt mode and password-protected
 steganography; Scramble and plain steganography work without it.)

Examples:
    python3 decrypt.py reveal secret.png                 # prompts for the password
    python3 decrypt.py reveal scrambled.webp -p "pw" --method scramble -o restored.png
    python3 decrypt.py extract photo.stego.png           # prompts only if protected
    python3 decrypt.py recover secret.png --wordlist guesses.txt --slow
    python3 decrypt.py detect mystery.png
    python3 decrypt.py selftest

The v1.0 form `python3 decrypt.py IMAGE PASSWORD` still works (same as reveal).
"""
import argparse
import datetime
import getpass
import random
import struct
import sys
import time
import unicodedata
import zlib
from pathlib import Path

from PIL import Image
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ENC_SALT, ENC_NONCE, ENC_TAG, ENC_VERSION = 16, 12, 16, 1
PBKDF2_ITERATIONS = 600_000
STEGO_MAGIC = b'PVST'
STEGO_HEADER = 13            # magic(4) | version(1) | length(4, BE) | CRC-32(4, BE)
STEGO_AAD = b'PVST2'         # additional authenticated data for protected (v2) messages


def nfkc(password: str) -> bytes:
    return unicodedata.normalize('NFKC', password).encode('utf-8')


# ------------------------------------------------------------- image input --

def load_rgb(path):
    """Decode a lossless image to row-major R,G,B bytes (alpha is not part of any PixelVeil stream)."""
    try:
        img = Image.open(path)
    except Exception as e:
        sys.exit(f'Could not open {path}: {e}\n'
                 '(JPEG XL needs a Pillow JXL plugin, e.g. `pip install pillow-jxl-plugin`, '
                 'or convert it losslessly to PNG first.)')
    if img.format == 'JPEG':
        print('Warning: this is a JPEG. JPEG is lossy, so any PixelVeil data in it has almost certainly been destroyed.')
    w, h = img.size
    return img.convert('RGB').tobytes(), w, h


# --------------------------------------------------------- Encrypt (Argon2) --

def argon2id_key(password: str, salt: bytes) -> bytes:
    try:
        from argon2.low_level import hash_secret_raw, Type
    except ImportError:
        sys.exit('This needs argon2-cffi: pip install argon2-cffi')
    return hash_secret_raw(secret=nfkc(password), salt=salt, time_cost=3, memory_cost=65536,
                           parallelism=1, hash_len=32, type=Type.ID)


def try_decrypt_encrypt_mode(rgb_stream: bytes, password: str):
    """(name, file_bytes) on success, or None. Never a guess: the AES-GCM tag either verifies or it doesn't."""
    if len(rgb_stream) < ENC_SALT + ENC_NONCE + ENC_TAG + 6:
        return None
    salt = rgb_stream[:ENC_SALT]
    nonce = rgb_stream[ENC_SALT:ENC_SALT + ENC_NONCE]
    try:
        pt = AESGCM(argon2id_key(password, salt)).decrypt(nonce, rgb_stream[ENC_SALT + ENC_NONCE:], None)
    except Exception:
        return None
    if pt[0] != ENC_VERSION:
        return None
    name_len = pt[1]
    name = pt[2:2 + name_len].decode('utf-8', errors='replace')
    file_len = struct.unpack('>I', pt[2 + name_len:6 + name_len])[0]
    file_bytes = pt[6 + name_len:6 + name_len + file_len]
    if len(file_bytes) != file_len:
        return None
    return name, file_bytes


def safe_name(name: str) -> str:
    """Strip any directory parts and characters that are unsafe in filenames."""
    name = name.replace('\\', '/').split('/')[-1]
    name = ''.join('_' if (c in '<>:"|?*' or ord(c) < 32) else c for c in name).strip(' .')
    return name or 'restored.bin'


# ------------------------------------------------------ Scramble (PBKDF2) --

def pbkdf2_key(password: str, width: int, height: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=f'pixelveil-v1|{width}x{height}'.encode('utf-8'), iterations=PBKDF2_ITERATIONS)
    return kdf.derive(nfkc(password))


class ChaChaWordStream:
    """32-bit LE words from ChaCha20 (RFC 7539 framing: 4-byte LE counter from 0 + 12 zero bytes)."""
    def __init__(self, key: bytes):
        self._key, self._counter, self._buf, self._pos = key, 0, b'', 0

    def next_u32(self) -> int:
        if self._pos >= len(self._buf):
            nonce = struct.pack('<I', self._counter) + b'\x00' * 12
            self._counter += 1
            # Generate many blocks at once for speed; the counter framing is identical.
            enc = Cipher(algorithms.ChaCha20(self._key, nonce), mode=None).encryptor()
            self._buf = enc.update(b'\x00' * 64 * 1024)
            self._counter += 1023
            self._pos = 0
        v = struct.unpack_from('<I', self._buf, self._pos)[0]
        self._pos += 4
        return v


def rand_below(n: int, stream: ChaChaWordStream) -> int:
    limit = (2 ** 32 // n) * n
    while True:
        v = stream.next_u32()
        if v < limit:
            return v % n


def make_permutation(n: int, key: bytes):
    stream, p = ChaChaWordStream(key), list(range(n))
    for i in range(n - 1, 0, -1):
        j = rand_below(i + 1, stream)
        p[i], p[j] = p[j], p[i]
    return p


def unscramble(rgb_stream: bytes, width: int, height: int, password: str) -> bytes:
    perm = make_permutation(width * height, pbkdf2_key(password, width, height))
    out = bytearray(len(rgb_stream))
    for i, j in enumerate(perm):
        out[j * 3:j * 3 + 3] = rgb_stream[i * 3:i * 3 + 3]
    return bytes(out)


def smoothness_score(rgb: bytes, width: int, height: int, sample_cap: int = 60_000) -> float:
    """~1.0 = pixel order looks random/scrambled; well under 1 = looks like an ordinary photo. Heuristic only."""
    def luma(i):
        o = i * 3
        return (rgb[o] * 299 + rgb[o + 1] * 587 + rgb[o + 2] * 114) / 1000
    n = width * height
    if n < 4 or width < 2:
        return 1.0
    step = max(1, ((width - 1) * height) // sample_cap)
    adj_sum, adj_count = 0.0, 0
    for y in range(height):
        for x in range(0, width - 1, step):
            i = y * width + x
            adj_sum += abs(luma(i) - luma(i + 1)); adj_count += 1
            if adj_count >= sample_cap: break
        if adj_count >= sample_cap: break
    rnd = random.Random(0xC0FFEE ^ n)
    pairs = min(sample_cap, 60_000)
    avg_rand = sum(abs(luma(rnd.randrange(n)) - luma(rnd.randrange(n))) for _ in range(pairs)) / pairs
    return 0.0 if avg_rand < 1e-6 else min(1.5, (adj_sum / max(1, adj_count)) / avg_rand)


def verdict(score: float) -> str:
    return ('looks like an ordinary photo' if score <= 0.45 else
            'looks scrambled or random' if score >= 0.75 else 'unclear')


# ---------------------------------------------------------- Steganography --

def stego_read(rgb: bytes):
    """Return (version, body) from PixelVeil LSB steganography, or raise ValueError."""
    def read(nbytes):
        out = bytearray(nbytes)
        for bit in range(nbytes * 8):
            # bit k lives in pixel k//3, channel k%3; with alpha dropped that is simply rgb[k]
            out[bit >> 3] |= (rgb[bit] & 1) << (7 - (bit & 7))
        return bytes(out)
    capacity = len(rgb) // 8 - STEGO_HEADER                 # = floor(pixels*3/8) - 13
    if capacity < 0:
        raise ValueError('This image is too small to contain a hidden message.')
    head = read(STEGO_HEADER)
    ver = head[4]
    if head[:4] != STEGO_MAGIC or ver not in (1, 2):
        raise ValueError('No PixelVeil hidden text was found in this image.')
    length, crc = struct.unpack('>II', head[5:13])
    if length > capacity:
        raise ValueError('The hidden-message header is damaged, or the image was altered.')
    body = read(STEGO_HEADER + length)[STEGO_HEADER:]
    if zlib.crc32(body) & 0xFFFFFFFF != crc:
        raise ValueError('The hidden message failed its integrity check (image resized, edited or recompressed?).')
    return ver, body


def stego_open(body: bytes, password: str) -> str:
    if len(body) < 16 + 12 + 16:
        raise ValueError('The protected message is damaged.')
    key = argon2id_key(password, body[:16])
    try:
        pt = AESGCM(key).decrypt(body[16:28], body[28:], STEGO_AAD)
    except Exception:
        raise ValueError('Wrong password, or the image was altered.')
    return pt.decode('utf-8')


# ------------------------------------------------------- Recovery helpers --

BUILTIN_PASSWORDS = [
    '123456', 'password', '123456789', '12345678', '12345', 'qwerty', 'abc123', 'password1',
    '111111', '123123', '1234567', 'admin', 'letmein', 'welcome', 'monkey', 'login', 'princess',
    'qwertyuiop', 'solo', 'starwars', 'dragon', 'master', 'hello', 'freedom', 'whatever',
    'qazwsx', 'trustno1', 'batman', 'zaq1zaq1', '121212', '000000', 'iloveyou', 'sunshine',
    'football', 'baseball', 'shadow', 'michael', 'jennifer', 'jordan', 'superman', 'harley',
    'ranger', 'buster', 'soccer', 'hockey', 'killer', 'george', 'andrew', 'charlie', 'amanda',
    'internet', '1q2w3e4r', 'hunter', 'computer', 'hannah', 'thomas', 'summer', 'taylor',
    'bailey', 'mustang', 'access', 'yankees', '987654321', 'test', 'asdf1234', 'jessica',
    'nicole', 'daniel', 'maggie', 'matthew', 'cookie', 'mickey', 'ashley', 'tigger', 'pepper',
    'chelsea', 'samantha', 'jasmine', 'pokemon', 'banana', '11111111', 'q1w2e3r4', 'phoenix',
    'aaaaaa', 'snoopy', '12341234', 'login123', 'welcome1', 'admin123', 'root', 'toor',
    'changeme', 'passw0rd', 'Password1', 'P@ssw0rd', '123qwe', 'qweasdzxc', 'asdfghjkl',
    'zxcvbnm', '1qaz2wsx', 'qwe123', 'abcd1234', 'iloveyou1', 'aaaaaaaa', '00000000',
    '121212121', '55555', '7777777', '1234567890', 'qwerty123', '123123123',
    'correcthorsebatterystaple'
]


def password_variations(pw: str, year: int = None):
    """Same rules as PixelVeil's Slow recovery, in the same order."""
    yr = year or datetime.date.today().year
    lower = pw.lower()
    cap = lambda s: s[:1].upper() + s[1:]
    leet = lambda s: s.translate(str.maketrans({'a': '@', 'o': '0', 'e': '3', 'i': '1', 's': '$',
                                                'A': '@', 'O': '0', 'E': '3', 'I': '1', 'S': '$'}))
    bases = [pw, lower, pw.upper(), cap(lower), leet(lower), cap(leet(lower))]
    suffixes = ['', '1', '12', '123', '1234', '!', '1!', '123!', '?', '#',
                str(yr), str(yr - 1), str(yr - 2), str(yr)[2:], str(yr - 1)[2:]]
    out = dict.fromkeys(b + s for b in bases for s in suffixes)
    out[pw[::-1]] = None
    out.pop(pw, None)
    return list(out)


def build_candidates(lists, slow: bool):
    seen, base = set(), []
    for lst in lists:
        for raw in lst:
            pw = raw.rstrip('\r\n')
            if pw and pw not in seen:
                seen.add(pw); base.append(pw)
    if not slow:
        return base
    extra = []
    for pw in base:
        for v in password_variations(pw):
            if v not in seen:
                seen.add(v); extra.append(v)
    return base + extra                       # exact passwords first, then variations


# ------------------------------------------------------------------ commands --

def ask_password(args, prompt='Password: '):
    return args.password if args.password is not None else getpass.getpass(prompt)


def cmd_reveal(args):
    rgb, w, h = load_rgb(args.image)
    pw = ask_password(args)
    print(f'Read {args.image}: {w}x{h} pixels.')
    if args.method in ('encrypt', 'auto'):
        print('Trying Encrypt (Argon2id + AES-256-GCM)...')
        res = try_decrypt_encrypt_mode(rgb, pw)
        if res:
            name, data = res
            out = Path(args.output or safe_name(name))
            out.write_bytes(data)
            print(f'Success (confirmed by authentication). Original name {name!r}, {len(data)} bytes -> {out}')
            return 0
        print('  No match (wrong password, or this image used Scramble).')
        if args.method == 'encrypt':
            print('Failed: Encrypt did not authenticate. Check the password.', file=sys.stderr); return 1
    print('Trying Scramble (pixel permutation)...')
    restored = unscramble(rgb, w, h, pw)
    score = smoothness_score(restored, w, h)
    print(f'  Smoothness score {score:.3f}: {verdict(score)}')
    out = args.output or (Path(args.image).stem + '.restored.png')
    Image.frombytes('RGB', (w, h), restored).save(out, format='PNG')
    print(f'Wrote {out}. Scramble has no built-in check, so open it and confirm by eye.')
    return 0


def cmd_extract(args):
    rgb, w, h = load_rgb(args.image)
    try:
        ver, body = stego_read(rgb)
        if ver == 1:
            text = body.decode('utf-8')
            print('(not password-protected)', file=sys.stderr)
        else:
            print('(password-protected message)', file=sys.stderr)
            text = stego_open(body, ask_password(args))
    except ValueError as e:
        print(f'Failed: {e}', file=sys.stderr); return 1
    if args.output:
        Path(args.output).write_text(text, encoding='utf-8'); print(f'Wrote {args.output}', file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_recover(args):
    rgb, w, h = load_rgb(args.image)
    lists = []
    if not args.no_builtin: lists.append(BUILTIN_PASSWORDS)
    for wl in args.wordlist or []:
        lists.append(Path(wl).read_text(encoding='utf-8', errors='replace').split('\n'))
    cands = build_candidates(lists, args.slow)
    if not cands:
        print('No passwords to try: add --wordlist or drop --no-builtin.', file=sys.stderr); return 1
    try_enc = args.method in ('encrypt', 'both')
    try_scr = args.method in ('scramble', 'both')
    methods = ', '.join(m for m, on in (('Encrypt', try_enc), ('Scramble', try_scr)) if on)
    print(f'{len(cands):,} passwords to try{" (including variations)" if args.slow else ""}; methods: {methods}.')
    top, t0 = [], time.time()
    try:
        for i, pw in enumerate(cands, 1):
            if try_enc:
                res = try_decrypt_encrypt_mode(rgb, pw)
                if res:
                    print(f'\nFound it after {i:,} attempts: the password is {pw!r}')
                    print(f'Run: python3 decrypt.py reveal "{args.image}" --method encrypt  (and enter that password)')
                    return 0
            if try_scr:
                score = smoothness_score(unscramble(rgb, w, h, pw), w, h, sample_cap=8_000)
                top = sorted(top + [(score, pw)])[:5]
            if i % 5 == 0 or i == len(cands):
                rate = i / max(1e-3, time.time() - t0)
                print(f'\r  {i:,}/{len(cands):,}  ({rate:.1f}/s, ~{(len(cands) - i) / rate:,.0f}s left)   ', end='', flush=True)
    except KeyboardInterrupt:
        print('\nStopped.')
    print()
    if try_scr and top:
        print('No certain match (Scramble has no built-in check). Best-looking Scramble candidates (lower = smoother):')
        for score, pw in top:
            print(f'  {score:.3f}  {verdict(score):30s} {pw!r}')
        print('Check the best one with: python3 decrypt.py reveal IMAGE --method scramble')
    else:
        print('No match found.')
    return 1


def cmd_detect(args):
    rgb, w, h = load_rgb(args.image)
    print(f'{args.image}: {w}x{h} pixels')
    try:
        ver, body = stego_read(rgb)
        print(f'  Steganography: PixelVeil hidden text found ({len(body):,} bytes, '
              f'{"password-protected" if ver == 2 else "not protected"}). Use: decrypt.py extract')
    except ValueError:
        print('  Steganography: no PixelVeil hidden text.')
    score = smoothness_score(rgb, w, h)
    print(f'  Smoothness score {score:.3f}: {verdict(score)}.')
    if score >= 0.75:
        print('  Could be a Scrambler image (Encrypt or Scramble). Use: decrypt.py reveal  (or recover)')
    return 0


def cmd_selftest(args):
    ok = True
    def check(name, cond):
        nonlocal ok; ok &= bool(cond); print(f'  {"PASS" if cond else "FAIL"}  {name}')
    print('PixelVeil self-test (vectors from PIXELVEIL.md §B.6):')
    pw = 'correct horse battery staple'
    key = pbkdf2_key(pw, 4, 3)
    check('PBKDF2 key', key.hex() == '233897bbe1b4a54e741f4a6a89a34dca5a9e0a4c7945af88c738960296a0eef7')
    s = ChaChaWordStream(key)
    check('ChaCha20 block-0 words', [s.next_u32() for _ in range(16)] == [
        1549727634, 1042463194, 3524311180, 4041291525, 2765598132, 1724521123, 1889269922, 377420710,
        2518991847, 1441166576, 702597940, 798024281, 110833303, 3598060350, 2739049832, 3192066777])
    check('Permutation (4x3)', make_permutation(12, key) == [1, 7, 5, 8, 9, 2, 10, 4, 11, 0, 3, 6])
    rgb = bytes(range(80)) * 3
    pkt = STEGO_MAGIC + bytes([1]) + struct.pack('>II', 2, zlib.crc32(b'hi')) + b'hi'
    bits = [(b >> (7 - k)) & 1 for b in pkt for k in range(8)]
    carrier = bytes((v & 0xFE) | bits[i] if i < len(bits) else v for i, v in enumerate(rgb))
    check('Steganography v1 read', stego_read(carrier) == (1, b'hi'))
    check('Steganography v1 packet', pkt.hex() == '505653540100000002d8932aac6869')
    try:
        import argon2  # noqa: F401
        check('Argon2id key', argon2id_key(pw, bytes(range(16))).hex() ==
              '0d1a3c6523c8f06e4e0af9c515aa5b5448cfebd6838f2d52c3d8b6ef8ddc3c2e')
        stream = bytes.fromhex('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf' 'b0b1b2b3b4b5b6b7b8b9babb'
                               '808d9dc087156a8013dc4027c197128b81a192618c3ef7655234065998ecbbe9')
        check('Encrypt example decrypts', try_decrypt_encrypt_mode(stream, 'hunter2') == ('a.txt', b'hi\n'))
        check('Encrypt example rejects wrong password', try_decrypt_encrypt_mode(stream, 'hunter3') is None)
        body = bytes.fromhex('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf' 'b0b1b2b3b4b5b6b7b8b9babb'
                             'e9e18f29a27d88bc3a020957df4570a208ba')
        check('Protected steganography example decrypts', stego_open(body, 'hunter2') == 'hi')
    except ImportError:
        print('  SKIP  Argon2id / Encrypt vectors (pip install argon2-cffi to run them)')
    print('All checks passed.' if ok else 'SOME CHECKS FAILED.')
    return 0 if ok else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    commands = {'reveal', 'extract', 'recover', 'detect', 'selftest', '-h', '--help'}
    if argv and argv[0] not in commands:          # v1.0 compatibility: decrypt.py IMAGE PASSWORD [...]
        argv = ['reveal', argv[0]] + (['-p', argv[1]] if len(argv) > 1 and not argv[1].startswith('-') else []) + \
               argv[2 if len(argv) > 1 and not argv[1].startswith('-') else 1:]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)

    p = sub.add_parser('reveal', help='recover an Encrypt or Scramble image')
    p.add_argument('image'); p.add_argument('-p', '--password', help='password (omit to be prompted; safer)')
    p.add_argument('-o', '--output'); p.add_argument('--method', choices=['auto', 'encrypt', 'scramble'], default='auto')
    p.set_defaults(fn=cmd_reveal)

    p = sub.add_parser('extract', help='read steganography hidden text')
    p.add_argument('image'); p.add_argument('-p', '--password', help='only needed for protected messages')
    p.add_argument('-o', '--output', help='write the text to a file instead of printing it')
    p.set_defaults(fn=cmd_extract)

    p = sub.add_parser('recover', help='dictionary search for your own forgotten Scrambler password')
    p.add_argument('image'); p.add_argument('-w', '--wordlist', action='append', help='text file, one password per line (repeatable)')
    p.add_argument('--slow', action='store_true', help='also try ~60 common variations per password')
    p.add_argument('--no-builtin', action='store_true', help="don't include the built-in common-password list")
    p.add_argument('--method', choices=['encrypt', 'scramble', 'both'], default='encrypt')
    p.set_defaults(fn=cmd_recover)

    p = sub.add_parser('detect', help='report what an image appears to contain'); p.add_argument('image'); p.set_defaults(fn=cmd_detect)
    p = sub.add_parser('selftest', help='verify this script against the spec test vectors'); p.set_defaults(fn=cmd_selftest)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == '__main__':
    sys.exit(main())
