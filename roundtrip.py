#!/usr/bin/env python3
"""π-Cipher v3.2 — AEAD + файлы + AES-запечатанный pi.b64.

Требуется: pip install cryptography
"""

import argparse
import base64
import hashlib
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
except ImportError:
    sys.exit("Установите: pip install cryptography")

VERSION = 3
SALT_LEN = 16
NONCE_LEN = 12
CHACHA_KEY_LEN = 32
MASTER_KEY_LEN = 256
ALPH = "0123456789ABCDEFGHIJ"
ALPH_IDX = {c: i for i, c in enumerate(ALPH)}

FILE_MAGIC = b"PIFILE"
FILE_VERSION = 1
FILE_BASE_NONCE_LEN = 8
CHUNK_SIZE = 64 * 1024
MAX_CHUNK_CT = CHUNK_SIZE + 16

PI_FILE = Path(__file__).resolve().parent / "pi.b64"

EXPECTED_PI_B64_SHA256 = "17d9aa290f3f5c5e58663a2d3607bbed9c44e55831b9aadcc1ca9abfdbc1a4c9"
AES_KEY_HEX = "d4e7b2a9f1c8e3d6b5a2f9c4e7d1b8a3c6f9e2d5b8a1f4c7e3d6b9a2f5c8e1d4"
AES_KEY = bytes.fromhex(AES_KEY_HEX)
PI_SEAL_MAGIC = b"PISEAL"
PI_SEAL_AAD = b"pi.b64-seal-v1"


# ---------- AES-256 запечатывание pi.b64 ----------

def _aes_seal(data: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(AES_KEY).encrypt(nonce, data, PI_SEAL_AAD)
    return PI_SEAL_MAGIC + nonce + ct


def _aes_unseal(blob: bytes) -> bytes:
    if not blob.startswith(PI_SEAL_MAGIC):
        raise ValueError("не запечатан")
    off = len(PI_SEAL_MAGIC)
    nonce = blob[off:off + NONCE_LEN]
    ct = blob[off + NONCE_LEN:]
    return AESGCM(AES_KEY).decrypt(nonce, ct, PI_SEAL_AAD)


def _load_pi() -> str:
    if not PI_FILE.exists():
        sys.exit(f"Файл {PI_FILE} не найден.")
    blob = PI_FILE.read_bytes()
    if blob.startswith(PI_SEAL_MAGIC):
        try:
            plain = _aes_unseal(blob)
        except Exception as e:
            sys.exit(f"Не удалось расшифровать pi.b64: {e}")
    else:
        print("ВНИМАНИЕ: pi.b64 не запечатан. Выполните `seal`.", file=sys.stderr)
        plain = blob
    got = hashlib.sha256(plain).hexdigest()
    if got != EXPECTED_PI_B64_SHA256:
        sys.exit(
            "SHA-256 pi.b64 не совпадает!\n"
            f"  ожидалось: {EXPECTED_PI_B64_SHA256}\n"
            f"  получено:  {got}"
        )
    cleaned = plain.replace(b"\r", b"").replace(b"\n", b"") \
                   .replace(b" ", b"").replace(b"\t", b"")
    try:
        pi = base64.b64decode(cleaned, validate=True).decode("ascii")
    except Exception as e:
        sys.exit(f"pi.b64 не декодируется как base64: {e}")
    if not pi.isdigit():
        sys.exit("Содержимое pi.b64 должно быть из цифр 0-9.")
    return pi


PI = _load_pi()
PI_HASH = hashlib.sha256(PI.encode()).digest()
AAD = b"pi-cipher-v3" + bytes([VERSION]) + PI_HASH


# ---------- KDF ----------

def derive_master_from_pw(pw: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        pw.encode("utf-8"), salt=salt,
        n=2 ** 15, r=8, p=1, maxmem=128 * 1024 * 1024,
        dklen=MASTER_KEY_LEN,
    )


def derive_enc_key(master: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=CHACHA_KEY_LEN,
        salt=salt, info=b"pi-cipher-v3-enc",
    ).derive(master)


# ---------- AEAD для текста ----------

def _encrypt_raw(pt: bytes, master: bytes, salt: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    key = derive_enc_key(master, salt)
    ct = ChaCha20Poly1305(key).encrypt(nonce, pt, AAD)
    return bytes([VERSION]) + salt + nonce + ct


def _decrypt_raw(blob: bytes, master: bytes) -> bytes:
    if len(blob) < 1 + SALT_LEN + NONCE_LEN + 16:
        raise ValueError("данные слишком короткие")
    if blob[0] != VERSION:
        raise ValueError(f"версия {blob[0]} не поддерживается")
    salt = blob[1:1 + SALT_LEN]
    nonce = blob[1 + SALT_LEN:1 + SALT_LEN + NONCE_LEN]
    ct = blob[1 + SALT_LEN + NONCE_LEN:]
    key = derive_enc_key(master, salt)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, AAD)


# ---------- визуальный формат ----------

def encode_visual(data: bytes) -> str:
    chars = []
    for b in data:
        chars.append(ALPH[b // 20])
        chars.append(ALPH[b % 20])
    s = "".join(chars)
    return "-".join(s[i:i + 5] for i in range(0, len(s), 5))


def decode_visual(s: str) -> bytes:
    s = "".join(s.split()).replace("-", "")
    if len(s) % 2:
        raise ValueError("нечётная длина")
    out = bytearray()
    for i in range(0, len(s), 2):
        a = ALPH_IDX.get(s[i])
        b = ALPH_IDX.get(s[i + 1])
        if a is None or b is None:
            raise ValueError(f"недопустимый символ в позиции {i}")
        val = a * 20 + b
        if val > 255:
            raise ValueError(f"байт > 255 в позиции {i}")
        out.append(val)
    return bytes(out)


# ---------- файлы ----------

def _encrypt_file_binary(in_path: Path, out_path: Path, master: bytes, salt: bytes):
    key = derive_enc_key(master, salt)
    base_nonce = os.urandom(FILE_BASE_NONCE_LEN)
    aead = ChaCha20Poly1305(key)

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        fout.write(FILE_MAGIC)
        fout.write(bytes([FILE_VERSION]))
        fout.write(salt)
        fout.write(base_nonce)

        counter = 0
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            nonce = base_nonce + counter.to_bytes(4, "big")
            aad = AAD + b"|chunk|" + counter.to_bytes(8, "big")
            ct = aead.encrypt(nonce, chunk, aad)
            fout.write(len(ct).to_bytes(4, "big"))
            fout.write(ct)
            counter += 1

        nonce = base_nonce + counter.to_bytes(4, "big")
        aad = AAD + b"|end|" + counter.to_bytes(8, "big")
        final = aead.encrypt(nonce, b"", aad)
        fout.write(len(final).to_bytes(4, "big"))
        fout.write(final)


def _decrypt_file_binary(in_path: Path, out_path: Path, args):
    with open(in_path, "rb") as fin:
        if fin.read(6) != FILE_MAGIC:
            raise ValueError("не PIFILE")
        ver = fin.read(1)[0]
        if ver != FILE_VERSION:
            raise ValueError(f"версия {ver} не поддерживается")
        salt = fin.read(SALT_LEN)
        base_nonce = fin.read(FILE_BASE_NONCE_LEN)
        master = _get_master(args, salt)
        key = derive_enc_key(master, salt)
        aead = ChaCha20Poly1305(key)

        counter = 0
        with open(out_path, "wb") as fout:
            while True:
                len_b = fin.read(4)
                if len(len_b) < 4:
                    raise ValueError("файл обрезан (нет длины чанка)")
                ct_len = int.from_bytes(len_b, "big")
                if ct_len < 16 or ct_len > MAX_CHUNK_CT:
                    raise ValueError(f"некорректная длина чанка: {ct_len}")
                ct = fin.read(ct_len)
                if len(ct) < ct_len:
                    raise ValueError("файл обрезан (нет данных чанка)")

                nonce = base_nonce + counter.to_bytes(4, "big")
                aad_data = AAD + b"|chunk|" + counter.to_bytes(8, "big")
                try:
                    pt = aead.decrypt(nonce, ct, aad_data)
                except Exception:
                    aad_end = AAD + b"|end|" + counter.to_bytes(8, "big")
                    try:
                        pt = aead.decrypt(nonce, ct, aad_end)
                    except Exception as e:
                        raise ValueError(f"ошибка аутентификации: {e}")
                    if pt != b"":
                        raise ValueError("некорректный терминатор")
                    if fin.read(1) != b"":
                        raise ValueError("лишние данные после терминатора")
                    break

                fout.write(pt)
                counter += 1


def _encrypt_file_visual(in_path: Path, out_path: Path, master: bytes, salt: bytes):
    size = in_path.stat().st_size
    if size > 10 * 1024 * 1024:
        print(
            f"ВНИМАНИЕ: файл {size} байт → визуальный формат удвоит размер. "
            "Может занять время и много RAM.",
            file=sys.stderr,
        )
    with open(in_path, "rb") as f:
        data = f.read()
    blob = _encrypt_raw(data, master, salt)
    out = encode_visual(blob)
    with open(out_path, "w", encoding="ascii", newline="\n") as f:
        f.write(out + "\n")


def _decrypt_file_visual(in_path: Path, out_path: Path, args):
    with open(in_path, "r", encoding="ascii") as f:
        text = f.read()
    blob = decode_visual(text)
    if len(blob) < 1 + SALT_LEN + NONCE_LEN + 16:
        raise ValueError("данные слишком короткие")
    salt = blob[1:1 + SALT_LEN]
    master = _get_master(args, salt)
    pt = _decrypt_raw(blob, master)
    out_path.write_bytes(pt)


# ---------- ключи ----------

def _read_key_file(path: str) -> bytes:
    p = Path(path)
    if not p.exists():
        sys.exit(f"Файл ключа не найден: {p}")
    try:
        data = base64.b64decode(p.read_text().strip(), validate=True)
    except Exception as e:
        sys.exit(f"Не удалось загрузить ключ: {e}")
    if len(data) != MASTER_KEY_LEN:
        sys.exit(f"Ключ должен быть {MASTER_KEY_LEN} байт, получено {len(data)}")
    return data


def _parse_key_b64(s: str) -> bytes:
    try:
        data = base64.b64decode(s, validate=True)
    except Exception as e:
        sys.exit(f"Неверный --key: {e}")
    if len(data) != MASTER_KEY_LEN:
        sys.exit(f"--key должен быть {MASTER_KEY_LEN} байт, получено {len(data)}")
    return data


def _get_master(args, salt: bytes) -> bytes:
    provided = sum(x is not None for x in
                   [args.pw, args.pw_file, args.key, args.key_file])
    if provided == 0:
        sys.exit("Укажите один из: --pw / --pw-file / --key / --key-file")
    if provided > 1:
        sys.exit("Укажите ТОЛЬКО один из: --pw / --pw-file / --key / --key-file")
    if args.key_file:
        return _read_key_file(args.key_file)
    if args.key:
        return _parse_key_b64(args.key)
    if args.pw is not None:
        return derive_master_from_pw(args.pw, salt)
    return derive_master_from_pw(
        Path(args.pw_file).read_text().rstrip("\r\n"), salt)


# ---------- команды ----------

def cmd_keygen(args) -> int:
    master = os.urandom(MASTER_KEY_LEN)
    b64 = base64.b64encode(master).decode()
    if args.out:
        Path(args.out).write_text(b64 + "\n")
        print(f"Ключ сохранён: {args.out}", file=sys.stderr)
    else:
        print(b64)
    return 0


def cmd_seal(args) -> int:
    if not PI_FILE.exists():
        sys.exit(f"{PI_FILE} не найден")
    blob = PI_FILE.read_bytes()
    if blob.startswith(PI_SEAL_MAGIC):
        print("pi.b64 уже запечатан.", file=sys.stderr)
        return 0
    got = hashlib.sha256(blob).hexdigest()
    if got != EXPECTED_PI_B64_SHA256:
        sys.exit("SHA-256 pi.b64 не совпадает, запечатывать нельзя.\n"
                 f"  ожидалось: {EXPECTED_PI_B64_SHA256}\n"
                 f"  получено:  {got}")
    sealed = _aes_seal(blob)
    PI_FILE.write_bytes(sealed)
    print(f"OK: pi.b64 запечатан AES-256-GCM ({len(blob)} → {len(sealed)} байт)")
    return 0


def cmd_unseal(args) -> int:
    if not PI_FILE.exists():
        sys.exit("pi.b64 не найден")
    blob = PI_FILE.read_bytes()
    if not blob.startswith(PI_SEAL_MAGIC):
        print("pi.b64 не запечатан.", file=sys.stderr)
        return 0
    try:
        plain = _aes_unseal(blob)
    except Exception as e:
        sys.exit(f"Не удалось распечатать: {e}")
    PI_FILE.write_bytes(plain)
    print(f"OK: pi.b64 распечатан ({len(blob)} → {len(plain)} байт)")
    return 0


def cmd_verify_pi(args) -> int:
    if not PI_FILE.exists():
        sys.exit("pi.b64 не найден")
    blob = PI_FILE.read_bytes()
    sealed = blob.startswith(PI_SEAL_MAGIC)
    if sealed:
        try:
            plain = _aes_unseal(blob)
        except Exception as e:
            print(f"FAIL: не расшифровывается: {e}")
            return 1
    else:
        plain = blob
    got = hashlib.sha256(plain).hexdigest()
    ok = got == EXPECTED_PI_B64_SHA256
    print(f"sealed:    {sealed}")
    print(f"size:      {len(plain)} байт")
    print(f"SHA-256:   {got}")
    print(f"expected:  {EXPECTED_PI_B64_SHA256}")
    print(f"result:    {'OK' if ok else 'MISMATCH'}")
    return 0 if ok else 1


def cmd_enc(args) -> int:
    pt = sys.stdin.buffer.read() if args.data == "-" else args.data.encode("utf-8")
    salt = os.urandom(SALT_LEN)
    master = _get_master(args, salt)
    blob = _encrypt_raw(pt, master, salt)
    out = encode_visual(blob)
    if args.out:
        Path(args.out).write_text(out + "\n")
    else:
        print(out)
    return 0


def cmd_dec(args) -> int:
    text = args.data if args.data != "-" else sys.stdin.read()
    try:
        blob = decode_visual(text)
    except ValueError as e:
        print(f"Ошибка формата: {e}", file=sys.stderr)
        return 1
    if len(blob) < 1 + SALT_LEN + NONCE_LEN + 16:
        print("Ошибка: данные слишком короткие", file=sys.stderr)
        return 1
    salt = blob[1:1 + SALT_LEN]
    master = _get_master(args, salt)
    try:
        pt = _decrypt_raw(blob, master)
    except Exception as e:
        print(f"Ошибка расшифровки: {e}", file=sys.stderr)
        return 1
    if args.out:
        Path(args.out).write_bytes(pt)
    else:
        try:
            print(pt.decode("utf-8"))
        except UnicodeDecodeError:
            sys.stdout.buffer.write(pt)
    return 0


def cmd_encf(args) -> int:
    in_path = Path(args.input)
    if not in_path.exists():
        print(f"Файл не найден: {in_path}", file=sys.stderr)
        return 1
    if not in_path.is_file():
        print(f"Не файл: {in_path}", file=sys.stderr)
        return 1

    if args.output:
        out_path = Path(args.output)
    else:
        ext = ".pitxt" if args.visual else ".pi"
        out_path = in_path.with_name(in_path.name + ext)

    if out_path.exists() and not args.force:
        print(f"Файл существует: {out_path}. Используйте -f.", file=sys.stderr)
        return 1

    salt = os.urandom(SALT_LEN)
    master = _get_master(args, salt)

    try:
        if args.visual:
            _encrypt_file_visual(in_path, out_path, master, salt)
        else:
            _encrypt_file_binary(in_path, out_path, master, salt)
    except Exception as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 1

    in_size = in_path.stat().st_size
    out_size = out_path.stat().st_size
    fmt = "visual" if args.visual else "binary"
    print(f"OK [{fmt}]: {in_path.name} → {out_path.name} "
          f"({in_size} → {out_size} байт)")
    return 0


def cmd_decf(args) -> int:
    in_path = Path(args.input)
    if not in_path.exists():
        print(f"Файл не найден: {in_path}", file=sys.stderr)
        return 1

    with open(in_path, "rb") as f:
        head = f.read(6)
    is_binary = (head == FILE_MAGIC)

    if args.output:
        out_path = Path(args.output)
    else:
        name = in_path.name
        for suf in (".pitxt", ".pi"):
            if name.endswith(suf):
                out_path = in_path.with_name(name[:-len(suf)])
                break
        else:
            out_path = in_path.with_name(name + ".dec")

    if out_path.exists() and not args.force:
        print(f"Файл существует: {out_path}. Используйте -f.", file=sys.stderr)
        return 1

    try:
        if is_binary:
            _decrypt_file_binary(in_path, out_path, args)
        else:
            _decrypt_file_visual(in_path, out_path, args)
    except Exception as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 1

    in_size = in_path.stat().st_size
    out_size = out_path.stat().st_size
    fmt = "binary" if is_binary else "visual"
    print(f"OK [{fmt}]: {in_path.name} → {out_path.name} "
          f"({in_size} → {out_size} байт)")
    return 0


def cmd_fileinfo(args) -> int:
    in_path = Path(args.input)
    if not in_path.exists():
        print(f"Не найден: {in_path}", file=sys.stderr)
        return 1
    size = in_path.stat().st_size
    with open(in_path, "rb") as f:
        head = f.read(6)
    if head == FILE_MAGIC:
        with open(in_path, "rb") as f:
            f.read(6)
            ver = f.read(1)[0]
            salt = f.read(SALT_LEN)
            base_nonce = f.read(FILE_BASE_NONCE_LEN)
            chunks = 0
            while True:
                len_b = f.read(4)
                if len(len_b) < 4:
                    break
                ct_len = int.from_bytes(len_b, "big")
                f.seek(ct_len, 1)
                chunks += 1
        print(f"Формат:      PIFILE v{ver}")
        print(f"Размер:      {size} байт")
        print(f"Чанков:      {chunks} (последний — терминатор)")
        print(f"salt:        {salt.hex()}")
        print(f"base_nonce:  {base_nonce.hex()}")
    else:
        print("Формат:      не PIFILE (предположительно visual)")
        print(f"Размер:      {size} байт")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        description="π-Cipher v3.2 (AEAD + файлы + AES-запечатанный pi.b64)")
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("keygen", help="сгенерировать 256-байтовый ключ")
    pk.add_argument("-o", "--out")
    pk.set_defaults(func=cmd_keygen)

    sub.add_parser("seal", help="запечатать pi.b64").set_defaults(func=cmd_seal)
    sub.add_parser("unseal", help="распечатать pi.b64").set_defaults(func=cmd_unseal)
    sub.add_parser("verify-pi", help="проверить SHA-256 pi.b64") \
        .set_defaults(func=cmd_verify_pi)

    keygrp = argparse.ArgumentParser(add_help=False)
    keygrp.add_argument("--pw")
    keygrp.add_argument("--pw-file")
    keygrp.add_argument("--key")
    keygrp.add_argument("--key-file")

    pe = sub.add_parser("enc", parents=[keygrp], help="зашифровать текст")
    pe.add_argument("data")
    pe.add_argument("-o", "--out")
    pe.set_defaults(func=cmd_enc)

    pd = sub.add_parser("dec", parents=[keygrp], help="расшифровать текст")
    pd.add_argument("data")
    pd.add_argument("-o", "--out")
    pd.set_defaults(func=cmd_dec)

    pef = sub.add_parser("encf", parents=[keygrp], help="зашифровать файл")
    pef.add_argument("input", help="входной файл")
    pef.add_argument("-o", "--output", help="выходной файл")
    pef.add_argument("-f", "--force", action="store_true", help="перезаписать")
    pef.add_argument("--visual", action="store_true",
                     help="визуальный формат (для маленьких файлов)")
    pef.set_defaults(func=cmd_encf)

    pdf = sub.add_parser("decf", parents=[keygrp], help="расшифровать файл")
    pdf.add_argument("input", help="зашифрованный файл")
    pdf.add_argument("-o", "--output", help="выходной файл")
    pdf.add_argument("-f", "--force", action="store_true", help="перезаписать")
    pdf.set_defaults(func=cmd_decf)

    pfi = sub.add_parser("fileinfo", help="информация о зашифрованном файле")
    pfi.add_argument("input")
    pfi.set_defaults(func=cmd_fileinfo)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())