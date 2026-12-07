# PixelVeil: Private image tools that run entirely in your browser

_Created for fun with the use of generative AI._

<img width="600" height="600" alt="Screenshot of PixelVeil v1.3" src="https://github.com/user-attachments/assets/8bc271bd-3a70-4b2e-bb46-146e5ad37b71" />

---

## Disclaimer & Limitation of Liability

_PixelVeil_ is an experimental, non-commercial hobby project developed for educational and recreational purposes. It is provided strictly "as-is" and "as-available", without warranties or guarantees of any kind, whether express or implied. The authors and contributors make no representations regarding its functionality, reliability, accuracy, security, suitability, or fitness for any particular purpose. The software is not intended to be relied upon for critical, commercial, security-sensitive, or professional applications. Use of this project is entirely at your own risk.

To the fullest extent permitted by applicable law, the authors and contributors disclaim liability for any damages, data loss, security incidents, or other consequences arising from the use, misuse, or inability to use this software. Nothing about the project constitutes a promise of functionality, continued maintenance, support, or availability. The maintainers reserve the right to modify, discontinue, archive, or remove the project at any time, without prior notice or obligation.

---

## License Disclaimer

This repository is dedicated to the public domain under the CC0 1.0 Universal license. However, this license applies only to the original work contained in this repository. Third-party libraries, dependencies, and other incorporated components may be subject to their own licenses and restrictions.

Before using, copying, modifying, or redistributing this project, please review the applicable licenses of all third-party components. CC0 does not override or grant additional rights to materials owned by others.

---

## Part A: Summary

### A.1 What PixelVeil is

PixelVeil is a single self-contained HTML file containing a selection of local image manipulation tools. Everything runs locally in the browser. Nothing is uploaded, there is no telemetry, and it works completely offline.

### A.2 Tools

The ☰ menu groups the tools:

| Group | Tool | What it does | Reversible with `decrypt.py`? |
|---|---|---|---|
| Protect | **Scrambler** | Hides an image (or any file) behind a password. Method: **Encrypt** or **Scramble**. Mode: **Hide** or **Reveal**. **Recovery** (in Reveal) runs a dictionary search for your own forgotten password, at **Fast** or **Slow** speed. | Yes: `reveal`, `recover` |
| Protect | **Steganography** | Hides a text message in the lowest bit of each colour channel. Optional **Password** protection encrypts the text first. | Yes: `extract` |
| Clean | **Metadata** | Lists EXIF, GPS, XMP, IPTC, PNG text and other metadata, highlighting identifying items, then writes a fresh, verified metadata-free copy. Accepts several images at once and returns a ZIP. | Not applicable (one-way) |
| Clean | **Redact** | Drag boxes over areas to **Black box**, **Pixelate** or **Blur** them, with Undo and Clear all. Saves a fresh file without the original's metadata. | No (one-way by design) |
| Inspect | **Bit Viewer** | Shows one bit plane (0–7) of all channels or of R, G or B, and reports whether PixelVeil hidden text is present and protected. | Not applicable (`detect` gives a similar report) |
| Inspect | **Checksum** | SHA-256, SHA-512 or SHA-1 of any file. Can compare against a second file, or against a pasted checksum (algorithm detected from its length). | Not applicable |
| More | **Fun** | Sorts pixels by brightness, hue or a channel. | No (one-way) |
| More | **About** | Explanations, and the note "Created with the use of generative AI." | — |

### A.3 Interface

- **Options:** two-way choices are segmented buttons laid out in a responsive grid. On desktop they sit in equal columns; below about 520 px they stack into one column. Each option has a short hint underneath. Choices that don't apply (for example Recovery while in Hide mode) are greyed out rather than hidden, so the layout doesn't shift.
- **Selected file:** shown as a thumbnail with the filename, size and a ✕ to remove it.
- **Passwords:** cleared whenever you change tools, Hide ↔ Reveal, or Embed ↔ Extract. The selected image stays.
- **Password strength meter:** appears under the Scrambler's Hide password and the Steganography password (see B.7.4).
- **Password generator:** produces a random password of 4–64 characters from the classes you choose, unbiased via rejection sampling.

### A.4 Security properties at a glance

| Feature | Confidential? | Tamper/wrong-password detection |
|---|---|---|
| Encrypt | Yes: AES-256-GCM, Argon2id key | Certain (GCM tag) |
| Scramble | **No**: obscurity only; the colour histogram is unchanged | None (judge by eye; smoothness heuristic helps) |
| Steganography, no password | **No**: anyone who knows the method can read it | CRC-32 detects damage |
| Steganography, password | Yes: AES-256-GCM, Argon2id key | CRC-32 for damage, GCM tag for wrong password |
| Redact: Black box | Removed pixels are gone | — |
| Redact: Pixelate or Blur | Small or predictable content (especially text) can sometimes be partly recovered | — |

Every hiding feature needs the carrier to stay **strictly lossless**. Re-saving as JPEG, resizing, cropping, editing, or uploading to a site that recompresses images permanently destroys the hidden data.

### A.5 Output formats

- **Same as original** keeps PNG, WebP and JPEG XL. Lossy originals (JPEG, AVIF, GIF…) are saved as lossless PNG.
- **WebP** (lossless) and **JPEG XL** (lossless, bundled encoder). JPEG XL can only be read back in browsers with native support. Otherwise PixelVeil says so, and falls back to PNG if encoding fails.
- **PNG for Encrypt** uses a minimal uncompressed writer, because encrypted noise can't be compressed. A standard compressor only adds about 15% overhead.
- Every lossless output is decoded again and compared byte for byte before it is offered for download.
- Steganography and the Bit Viewer always write PNG.

> **Fixed in 1.1:** from v0.6 to v1.0 a naming clash disabled the compact PNG writer, so Encrypt output silently used the browser's encoder (about 15% larger). Files from those versions are valid and decrypt exactly. Version 1.1 restores the compact writer.

### A.6 Companion recovery kit

- **`readme.md`** (this file): summary and full specification.
- **`decrypt.py`**: standalone Python implementation. Dependencies: `pip install pillow cryptography argon2-cffi`. Argon2 is only needed for Encrypt and password-protected steganography.

| Command | Purpose |
|---|---|
| `decrypt.py reveal IMAGE [-p PW] [--method auto\|encrypt\|scramble] [-o OUT]` | Recover an Encrypt file (exact bytes and original name) or unscramble an image. |
| `decrypt.py extract IMAGE [-p PW] [-o OUT.txt]` | Read steganography text. Asks for a password only if the message is protected. |
| `decrypt.py recover IMAGE [-w LIST]... [--slow] [--no-builtin] [--method encrypt\|scramble\|both]` | Dictionary search, matching the web Recovery tool, including the same 112 built-in passwords and the same Slow variations. |
| `decrypt.py detect IMAGE` | Reports steganography presence and protection, plus the smoothness score. |
| `decrypt.py selftest` | Checks the script against the vectors in §B.6. |

If `-p` is omitted, the script prompts for the password, which keeps it out of shell history. The v1.0 form `decrypt.py IMAGE PASSWORD` still works. Recovered filenames are stripped of directory parts and unsafe characters before writing.

### A.7 Testing approach

- **Browser:** every feature was tested end to end in headless Chromium driving the shipped HTML at desktop (1280 px) and phone (390 px) widths: uploads, clicks, downloads and pixel-level checks.
- **Pure functions:** tested in Node, including round-trips and fuzzing (1,500 corrupted files through the metadata reader with no crashes).
- **Python kit:** checked against files produced by the live page: Encrypt (with a Unicode password typed in a different normalisation form), Scramble, and protected and unprotected steganography. Recovery variations were confirmed identical to the JavaScript, including order.
- **Argon2:** PixelVeil's in-browser Argon2id reproduces the published vector in §B.6.1.

### A.8 Known limitations

- Hidden data does not survive any lossy step (see A.4).
- Scramble and unprotected steganography are not secure.
- Steganography uses plain sequential LSB embedding. It is invisible to the eye but statistically detectable, and the Bit Viewer itself can reveal it in smooth areas.
- The metadata reader covers JPEG, PNG and WebP. GIF, AVIF/HEIC and JPEG XL are reported as "not inspected", but scrubbing still rewrites them without metadata.
- Batch scrubbing, Checksum and Recovery work in memory, so very large inputs may be slow, especially on phones.
- The password meter is an estimate, not a guarantee.

---

## Part B: Format specification

### B.1 Conventions used throughout

- **Lossless carrier:** only decoded pixel values matter. The container (PNG, WebP or JPEG XL) is irrelevant as long as it is lossless. PixelVeil writes no headers, magic bytes or metadata into the file for Encrypt or Scramble.
- **Pixel order:** row-major, top row first, left to right. Pixel `i` of a `w`×`h` image is at `x = i % w`, `y = i // w` (as `ImageData` and Pillow's `.tobytes()` lay it out).
- **RGB byte stream:** each pixel's R, G, B bytes in that order with alpha dropped, so `stream[3i], stream[3i+1], stream[3i+2]` are pixel `i`'s R, G, B and the length is `w*h*3`. All Scrambler and steganography outputs are fully opaque (alpha 255), and alpha never carries data.
- **Passwords:** Unicode **NFKC**-normalised, then UTF-8 encoded, everywhere.
- **Integers:** big-endian unless stated otherwise.

### B.2 Scrambler › Encrypt

#### B.2.1 Pixel stream layout

```
offset  length   content
0       16       salt (random), for Argon2id
16      12       nonce (random), for AES-GCM
28      N-28     AES-256-GCM ciphertext including its 16-byte tag   (N = w*h*3)
```

The plaintext is exactly `N − 28 − 16` bytes: the envelope (B.2.4) followed by zero padding. The encoder picks a rectangle near the original's aspect ratio that is just large enough. Everything after the salt and nonce, padding included, is authenticated ciphertext.

#### B.2.2 Key derivation

```
key = Argon2id(password = NFKC→UTF-8, salt = 16 salt bytes,
               parallelism = 1, iterations (time cost) = 3,
               memory = 65536 KiB (64 MiB), hashLength = 32)
```

#### B.2.3 Decryption

`plaintext = AES-256-GCM-Decrypt(key, nonce, ciphertext‖tag, AAD = none)`. A tag failure means a wrong password, a Scramble image, or altered pixels. It is never a guess.

#### B.2.4 Envelope

```
offset              length     content
0                   1          version = 1
1                   1          nameLen (0–255)
2                   nameLen    original filename, UTF-8
2+nameLen           4          fileLen (uint32 BE)
6+nameLen           fileLen    original file bytes (exact)
6+nameLen+fileLen   rest       zero padding: discard
```

### B.3 Scrambler › Scramble

Scramble only reorders pixels, so there is no way to verify a password. See B.5 for the heuristic.

1. **Key:** `PBKDF2-HMAC-SHA256(password = NFKC→UTF-8, salt = UTF-8 of "pixelveil-v1|{w}x{h}", iterations = 600000, length = 32)`. The `w` and `h` are the scrambled image's own dimensions, for example `pixelveil-v1|1920x1080`.
2. **Keystream:** use the ChaCha20 block function (20 rounds, standard constants) purely as a generator of 32-bit words. The key is the 32 bytes above. The 64-bit block counter starts at 0 and the 64-bit nonce is 0. In RFC 7539 terms, that is a 4-byte little-endian counter from 0 followed by 12 zero bytes, which is equivalent to encrypting zero bytes with standard ChaCha20. Each 64-byte block yields 16 little-endian `uint32` words, consumed in order across blocks.
3. **Unbiased integer in [0, n):** `limit = floor(2^32 / n) * n`. Draw words until `v < limit`, then return `v % n`. Never use a bare `v % n`.
4. **Permutation (Fisher–Yates):** `p = [0..n-1]` with `n = w*h`. For `i` from `n−1` down to `1`: `j = rand(i+1)`, then swap `p[i]` and `p[j]`.
5. **Apply and invert:** `scrambled[i] = original[p[i]]`, so `restored[p[i]] = scrambled[i]`.

### B.4 Steganography

#### B.4.1 Bit placement

The packet (B.4.2) is written MSB-first into the least significant bit of the **R, G, B** channels in RGB-stream order: packet bit `k` (bit `7 − (k mod 8)` of byte `k div 8`) goes into the LSB of `stream[k]`, which is pixel `k div 3`, channel `k mod 3`. Alpha is not used. Before embedding, the cover image is flattened onto white, so every pixel is opaque. The output is always PNG.

- **Capacity:** `floor(w*h*3 / 8) − 13` bytes of body.
- **Protected messages:** the usable text capacity is a further 44 bytes smaller.

#### B.4.2 Packet

```
offset  length   content
0       4        magic "PVST" (50 56 53 54)
4       1        version: 1 = plain text, 2 = password-protected
5       4        bodyLen (uint32 BE)
9       4        CRC-32 of body (uint32 BE; standard IEEE/zlib CRC-32)
13      bodyLen  body
```

Readers must reject the image if the magic is wrong, the version is not 1 or 2, `bodyLen` exceeds capacity, or the CRC doesn't match.

#### B.4.3 Body

- **Version 1:** UTF-8 text.
- **Version 2:**

  ```
  offset  length   content
  0       16       salt (random)
  16      12       nonce (random)
  28      rest     AES-256-GCM ciphertext + 16-byte tag of the UTF-8 text
  ```

  - **Key:** Argon2id with exactly the parameters in B.2.2, using this salt.
  - **AAD:** the 5 ASCII bytes `PVST2`.
  - **Overhead:** 44 bytes beyond the text.

  The CRC detects accidental damage; the GCM tag proves the password.

### B.5 Smoothness heuristic (informational)

```
score = mean |luma(p) − luma(right neighbour)|  ÷  mean |luma(a) − luma(b)| over random pairs a, b
luma  = 0.299 R + 0.587 G + 0.114 B
```

Sampling is capped at 60,000 pairs of each kind.

| Score | Classification |
|---|---|
| ≤ 0.45 | Looks like an ordinary photo |
| ≥ 0.75 | Looks scrambled or random |
| Between | Unclear |

It is a hint for a human, not a proof. Encrypt never needs it.

### B.6 Test vectors

`decrypt.py selftest` checks all of these. They were computed by the shipped implementation and cross-checked independently.

#### B.6.1 Argon2id

```
password "correct horse battery staple", salt 000102030405060708090a0b0c0d0e0f
→ 0d1a3c6523c8f06e4e0af9c515aa5b5448cfebd6838f2d52c3d8b6ef8ddc3c2e
```

#### B.6.2 Scramble (w = 4, h = 3)

```
password "correct horse battery staple"
PBKDF2 key   233897bbe1b4a54e741f4a6a89a34dca5a9e0a4c7945af88c738960296a0eef7
ChaCha words [1549727634, 1042463194, 3524311180, 4041291525, 2765598132, 1724521123,
              1889269922, 377420710, 2518991847, 1441166576, 702597940, 798024281,
              110833303, 3598060350, 2739049832, 3192066777]
permutation  [1, 7, 5, 8, 9, 2, 10, 4, 11, 0, 3, 6]
```

#### B.6.3 Encrypt (fixed salt and nonce; 5×4 image, 60 bytes)

```
password "hunter2", file "a.txt" containing 68690a ("hi\n")
salt  a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
nonce b0b1b2b3b4b5b6b7b8b9babb
ciphertext+tag 808d9dc087156a8013dc4027c197128b81a192618c3ef7655234065998ecbbe9
```

The stream is salt ‖ nonce ‖ ciphertext. Decrypting must yield name `a.txt` and content `hi\n`.

#### B.6.4 Steganography, version 1 (text "hi")

```
packet 50565354 01 00000002 d8932aac 6869
```

#### B.6.5 Steganography, version 2 (text "hi", password "hunter2")

```
Argon2id key (salt a0…af)  7bd2fc99bd75e18d43720133f700685899cc44f9cc85948e7911068ebdaeb403
body   a0a1a2a3a4a5a6a7a8a9aaabacadaeaf  b0b1b2b3b4b5b6b7b8b9babb  e9e18f29a27d88bc3a020957df4570a208ba
packet 50565354 02 0000002e 1f1ee699 <body>
```

PixelVeil v1.1 extracts "hi" from a 16×16 carrier made from this packet.

### B.7 Other behaviour (not needed for recovery)

#### B.7.1 Recovery: candidate order and Slow variations

- **Candidates:** the built-in list (112 common passwords), then typed guesses, then the dictionary file. Duplicates are removed, keeping first occurrence, with a cap of 50,000 base passwords.
- **Slow mode:** all exact passwords are tried first, then the variations of each one, skipping duplicates. For a password `pw`, with `Y` = the current year:
  - **Bases:** `pw`, `lower(pw)`, `upper(pw)`, `Cap(lower)`, `leet(lower)`, `Cap(leet(lower))`. Here `Cap` uppercases only the first character, and `leet` maps a→@, o→0, e→3, i→1, s→$.
  - **Suffixes:** `""`, `1`, `12`, `123`, `1234`, `!`, `1!`, `123!`, `?`, `#`, `Y`, `Y−1`, `Y−2`, the last two digits of `Y`, and the last two digits of `Y−1`.
  - **Generation:** every base followed by every suffix, in that order, plus the reversed password. `pw` itself is excluded.

  That gives about 30–90 variations per password, around 60 for typical words.

  For non-ASCII letters, the browser's and Python's case mapping can differ in rare edge cases.

#### B.7.2 Metadata scrubbing and batch ZIP

- **Scrubbing:** the image is decoded to pixels and re-encoded, so no container data is copied. EXIF orientation is applied by the decoder and baked into the pixels. The output is re-read with the metadata reader and reported as verified.
- **Batch output:** one ZIP using the "stored" method (no compression), with the UTF-8 filename flag set. Each entry is named `{name}.clean.{ext}`; name collisions get `-2`, `-3`, and so on.

#### B.7.3 Redaction

Each box records the effect it was drawn with:

| Effect | What it does |
|---|---|
| Black box | Sets RGB to 0 and alpha to 255. |
| Pixelate | Averages blocks of `max(6, round(max(boxW, boxH) / 10))` px. |
| Blur | Three passes of a separable box blur, radius `max(3, round(min(boxW, boxH) / 8))`, confined to the box. |

Undo and Clear all re-render from the untouched original.

#### B.7.4 Password strength estimate

1. **Base estimate:** about `effective length × log2(character pool)`. Repeated characters and runs of consecutive characters count a quarter.
2. **Penalties:**
   - A common password, including after leet and trailing-digit stripping: capped at about 10 bits.
   - Containing a common password: −15 bits.
   - A year: −5 bits.
   - A keyboard run: −10 bits.
   - The "Word123" shape: −10 bits.
3. **Rating:**

| Estimated bits | Rating |
|---|---|
| Below 28 | Very weak |
| 28–35 | Weak |
| 36–49 | Fair |
| 50–69 | Strong |
| 70 or more | Very strong |

#### B.7.5 Checksum

Uses Web Crypto `SHA-1`, `SHA-256` or `SHA-512` over the whole file. A pasted checksum is normalised (case, spaces, colons, an optional `sha256:`-style prefix), and its algorithm is chosen by length: 40, 64 or 128 hex characters.

### B.8 Version history

| Version | Changes |
|---|---|
| 0.5 | Hide, Reveal, Recover and Sort tabs; Encrypt and Scramble; recovery kit v1. |
| 0.6–0.8 | Metadata scrubbing; LSB steganography (v1 packets); hamburger menu; Scrambler page with Method, Mode and Recovery. |
| 0.9 | Metadata viewer; Fast/Slow recovery; file preview chip; passwords cleared on tool change. |
| 1.0 | Responsive option grid with segmented controls; About page; AI credit. |
| 1.1 | Password-protected steganography (v2 packets); Redact; Bit Viewer; Checksum; password strength meter; batch metadata scrubbing to ZIP; compact Encrypt PNG writer restored. |
| 1.3 | Added Day / Night mode; Added download button and GitHub link; Simplified JPEG-XL and WEBP exporting |
