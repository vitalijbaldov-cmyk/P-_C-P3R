#!/usr/bin/env python3
"""π-Cipher v4.1 — AEAD (ChaCha20-Poly1305), ключ в OS keyring (шардинг).

Мастер-ключ: 1024 байта, хранится в keyring частями по 512 байт
(обход лимита Windows Credential Manager 2560 байт на credential blob).
Парольный режим удалён.

Требуется: pip install cryptography keyring
"""

import argparse
import base64
import hashlib
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
except ImportError:
    sys.exit("Установите: pip install cryptography")

try:
    import keyring
    HAS_KEYRING = True
except ImportError:
    HAS_KEYRING = False

# --- константы ---
VERSION = 3
SALT_LEN = 16
NONCE_LEN = 12
CHACHA_KEY_LEN = 32
MASTER_KEY_LEN = 1024
ALPH = "0123456789ABCDEFGHIJ"
ALPH_IDX = {c: i for i, c in enumerate(ALPH)}

FILE_MAGIC = b"PIFILE"
FILE_VERSION = 1
FILE_BASE_NONCE_LEN = 8
CHUNK_SIZE = 64 * 1024
MAX_CHUNK_CT = CHUNK_SIZE + 16

PI_FILE = Path(__file__).resolve().parent / "pi.b64"
EXPECTED_PI_B64_SHA256 = "17d9aa290f3f5c5e58663a2d3607bbed9c44e55831b9aadcc1ca9abfdbc1a4c9"

KEYRING_SERVICE = "pi-cipher-python"
KEYRING_USER = "master-1024b"
KEYRING_CHUNK_BYTES = 512        # base64 ≈ 684 симв → UTF-16 1368 < 2560

PI_SEAL_MAGIC = b"PISEAL"


# ---------- memory ----------

def _zero(buf: bytearray) -> None:
    """Best-effort зануление bytearray."""
    for i in range(len(buf)):
        buf[i] = 0


# ---------- pi.b64 (plain base64 + SHA-256) ----------

def _load_pi() -> str:
    if not PI_FILE.exists():
        sys.exit(f"Файл {PI_FILE} не найден.")
    blob = PI_FILE.read_bytes()

    if blob.startswith(PI_SEAL_MAGIC):
        sys.exit(
            "pi.b64 запечатан старой версией (PISEAL).\n"
            "Перед установкой v4.x распечатайте его старым скриптом:\n"
            "  python pi_cipher.py unseal\n"
            "затем замените скрипт на v4.x."
        )

    got = hashlib.sha256(blob).hexdigest()
    if got != EXPECTED_PI_B64_SHA256:
        sys.exit(
            f"SHA-256 pi.b64 не совпадает!\n"
            f"  ожидалось: {EXPECTED_PI_B64_SHA256}\n"
            f"  получено:  {got}\n"
            "pi.b64 подменён или повреждён."
        )

    cleaned = blob.replace(b"\r", b"").replace(b"\n", b"") \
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

def derive_enc_key(master: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=CHACHA_KEY_LEN,
        salt=salt, info=b"pi-cipher-v3-enc",
    ).derive(master)


# ---------- AEAD ----------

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


# ---------- visual ----------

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


# ---------- keyring (шардинг) ----------

def _chunk_name(i: int) -> str:
    return f"{KEYRING_USER}_{i}"


def _count_name() -> str:
    return f"{KEYRING_USER}_count"


def keyring_store(master: bytes, force: bool = False) -> None:
    if not HAS_KEYRING:
        sys.exit("Установите: pip install keyring")
    n = (len(master) + KEYRING_CHUNK_BYTES - 1) // KEYRING_CHUNK_BYTES
    if not force and keyring.get_password(KEYRING_SERVICE, _chunk_name(0)) is not None:
        sys.exit("Ключ уже есть в keyring. Используйте --force для перезаписи.")
    for i in range(n):
        chunk = master[i * KEYRING_CHUNK_BYTES:(i + 1) * KEYRING_CHUNK_BYTES]
        keyring.set_password(KEYRING_SERVICE, _chunk_name(i),
                             base64.b64encode(chunk).decode())
    keyring.set_password(KEYRING_SERVICE, _count_name(), str(n))


def keyring_load() -> bytearray:
    if not HAS_KEYRING:
        sys.exit("Установите: pip install keyring")
    count_s = keyring.get_password(KEYRING_SERVICE, _count_name())
    if count_s is None:
        sys.exit("Ключ не найден в keyring. Запустите: pi_cipher.py keygen")
    try:
        n = int(count_s)
    except ValueError:
        sys.exit(f"Повреждённый манифест в keyring: {count_s!r}")
    master = bytearray()
    for i in range(n):
        s = keyring.get_password(KEYRING_SERVICE, _chunk_name(i))
        if s is None:
            _zero(master)
            sys.exit(f"Чанк {i}/{n} отсутствует в keyring — ключ повреждён.")
        try:
            master.extend(base64.b64decode(s, validate=True))
        except Exception as e:
            _zero(master)
            sys.exit(f"Чанк {i}/{n} не декодируется: {e}")
    if len(master) != MASTER_KEY_LEN:
        got = len(master)
        _zero(master)
        sys.exit(f"Собранный ключ неверного размера: {got} "
                 f"(нужно {MASTER_KEY_LEN})")
    return master


def keyring_delete() -> None:
    if not HAS_KEYRING:
        sys.exit("Установите: pip install keyring")
    count_s = keyring.get_password(KEYRING_SERVICE, _count_name())
    if count_s is None:
        sys.exit("Ключа нет в keyring.")
    try:
        n = int(count_s)
    except ValueError:
        sys.exit(f"Повреждённый манифест: {count_s!r}")
    deleted = 0
    for i in range(n):
        try:
            keyring.delete_password(KEYRING_SERVICE, _chunk_name(i))
            deleted += 1
        except Exception:
            pass
    try:
        keyring.delete_password(KEYRING_SERVICE, _count_name())
    except Exception:
        pass
    print(f"Удалено чанков: {deleted}/{n} (+ манифест)")


def keyring_info() -> int:
    if not HAS_KEYRING:
        print("keyring не установлен", file=sys.stderr)
        return 1
    count_s = keyring.get_password(KEYRING_SERVICE, _count_name())
    if count_s is None:
        print("В keyring ключа нет.")
        return 0
    try:
        n = int(count_s)
    except ValueError:
        print(f"Повреждённый манифест: {count_s!r}")
        return 1
    print(f"Сервис:       {KEYRING_SERVICE}")
    print(f"Пользователь: {KEYRING_USER}")
    print(f"Чанков:       {n} (по {KEYRING_CHUNK_BYTES} байт)")
    total = 0
    ok = True
    for i in range(n):
        s = keyring.get_password(KEYRING_SERVICE, _chunk_name(i))
        if s is None:
            print(f"  [{i}] ОТСУТСТВУЕТ")
            ok = False
        else:
            try:
                data = base64.b64decode(s, validate=True)
                total += len(data)
                print(f"  [{i}] {len(s)} симв. base64 → {len(data)} байт")
            except Exception as e:
                print(f"  [{i}] не декодируется: {e}")
                ok = False
    print(f"Итого:        {total} байт (ожидается {MASTER_KEY_LEN})")
    if total != MASTER_KEY_LEN:
        ok = False
    print(f"Статус:       {'OK' if ok else 'ОШИБКА'}")
    return 0 if ok else 1


# ---------- files ----------

def _encrypt_file_binary(in_path: Path, out_path: Path,
                         master: bytes, salt: bytes) -> None:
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


def _decrypt_file_binary(in_path: Path, out_path: Path, master: bytes) -> None:
    with open(in_path, "rb") as fin:
        if fin.read(6) != FILE_MAGIC:
            raise ValueError("не PIFILE")
        ver = fin.read(1)[0]
        if ver != FILE_VERSION:
            raise ValueError(f"версия {ver} не поддерживается")
        salt = fin.read(SALT_LEN)
        base_nonce = fin.read(FILE_BASE_NONCE_LEN)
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


def _encrypt_file_visual(in_path: Path, out_path: Path,
                         master: bytes, salt: bytes) -> None:
    size = in_path.stat().st_size
    if size > 10 * 1024 * 1024:
        print(f"ВНИМАНИЕ: файл {size} байт → визуальный формат удвоит размер.",
              file=sys.stderr)
    with open(in_path, "rb") as f:
        data = f.read()
    blob = _encrypt_raw(data, master, salt)
    out = encode_visual(blob)
    with open(out_path, "w", encoding="ascii", newline="\n") as f:
        f.write(out + "\n")


def _decrypt_file_visual(in_path: Path, out_path: Path, master: bytes) -> None:
    with open(in_path, "r", encoding="ascii") as f:
        text = f.read()
    blob = decode_visual(text)
    if len(blob) < 1 + SALT_LEN + NONCE_LEN + 16:
        raise ValueError("данные слишком короткие")
    pt = _decrypt_raw(blob, master)
    out_path.write_bytes(pt)


# ---------- key loading ----------

def _read_key_file(path: str) -> bytearray:
    p = Path(path)
    if not p.exists():
        sys.exit(f"Файл ключа не найден: {p}")
    try:
        data = base64.b64decode(p.read_text().strip(), validate=True)
    except Exception as e:
        sys.exit(f"Не удалось загрузить ключ: {e}")
    if len(data) != MASTER_KEY_LEN:
        sys.exit(f"Ключ должен быть {MASTER_KEY_LEN} байт, получено {len(data)}")
    return bytearray(data)


def _parse_key_b64(s: str) -> bytearray:
    try:
        data = base64.b64decode(s, validate=True)
    except Exception as e:
        sys.exit(f"Неверный --key: {e}")
    if len(data) != MASTER_KEY_LEN:
        sys.exit(f"--key должен быть {MASTER_KEY_LEN} байт, получено {len(data)}")
    return bytearray(data)


def _get_master(args) -> bytearray:
    if getattr(args, "key_file", None):
        return _read_key_file(args.key_file)
    if getattr(args, "key", None):
        return _parse_key_b64(args.key)
    return keyring_load()


# ---------- commands ----------

def cmd_keygen(args) -> int:
    master = bytearray(os.urandom(MASTER_KEY_LEN))
    try:
        if args.out:
            b64 = base64.b64encode(bytes(master)).decode()
            Path(args.out).write_text(b64 + "\n")
            print(f"Ключ сохранён в файл: {args.out} ({MASTER_KEY_LEN} байт)")
        elif HAS_KEYRING:
            keyring_store(bytes(master), force=args.force)
            print(f"Ключ сохранён в keyring: "
                  f"{KEYRING_SERVICE}/{KEYRING_USER} "
                  f"({(MASTER_KEY_LEN + KEYRING_CHUNK_BYTES - 1) // KEYRING_CHUNK_BYTES} чанков)")
        else:
            print("keyring не установлен. Используйте -o FILE или pip install keyring",
                  file=sys.stderr)
            return 1
    finally:
        _zero(master)
    return 0


def cmd_import_key(args) -> int:
    master = _read_key_file(args.input)
    try:
        keyring_store(bytes(master), force=args.force)
        print(f"Ключ импортирован в keyring: "
              f"{KEYRING_SERVICE}/{KEYRING_USER} "
              f"({(MASTER_KEY_LEN + KEYRING_CHUNK_BYTES - 1) // KEYRING_CHUNK_BYTES} чанков)")
    finally:
        _zero(master)
    return 0


def cmd_export_key(args) -> int:
    master = keyring_load()
    try:
        b64 = base64.b64encode(bytes(master)).decode()
        Path(args.out).write_text(b64 + "\n")
        print(f"Ключ экспортирован: {args.out} ({MASTER_KEY_LEN} байт)")
    finally:
        _zero(master)
    return 0


def cmd_delete_key(args) -> int:
    keyring_delete()
    return 0


def cmd_keyring_info(args) -> int:
    return keyring_info()


def cmd_verify_pi(args) -> int:
    if not PI_FILE.exists():
        sys.exit("pi.b64 не найден")
    blob = PI_FILE.read_bytes()
    sealed = blob.startswith(PI_SEAL_MAGIC)
    if sealed:
        print("sealed:    True (старая версия PISEAL — запустите unseal старым скриптом)")
        return 1
    got = hashlib.sha256(blob).hexdigest()
    ok = got == EXPECTED_PI_B64_SHA256
    print(f"sealed:    False")
    print(f"size:      {len(blob)} байт")
    print(f"SHA-256:   {got}")
    print(f"expected:  {EXPECTED_PI_B64_SHA256}")
    print(f"result:    {'OK' if ok else 'MISMATCH'}")
    return 0 if ok else 1


def cmd_enc(args) -> int:
    if args.data == "-":
        pt = sys.stdin.buffer.read()
    else:
        pt = args.data.encode("utf-8")
        print("ВНИМАНИЕ: текст передан аргументом — виден в ps/истории. "
              "Используйте `-` и stdin.", file=sys.stderr)

    salt = os.urandom(SALT_LEN)
    master = _get_master(args)
    try:
        blob = _encrypt_raw(pt, bytes(master), salt)
    finally:
        _zero(master)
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
    master = _get_master(args)
    try:
        pt = _decrypt_raw(blob, bytes(master))
    finally:
        _zero(master)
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

    out_path = Path(args.output) if args.output else in_path.with_name(
        in_path.name + (".pitxt" if args.visual else ".pi"))
    if out_path.exists() and not args.force:
        print(f"Файл существует: {out_path}. Используйте -f.", file=sys.stderr)
        return 1

    salt = os.urandom(SALT_LEN)
    master = _get_master(args)
    try:
        if args.visual:
            _encrypt_file_visual(in_path, out_path, bytes(master), salt)
        else:
            _encrypt_file_binary(in_path, out_path, bytes(master), salt)
    except Exception as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 1
    finally:
        _zero(master)

    print(f"OK [{'visual' if args.visual else 'binary'}]: "
          f"{in_path.name} → {out_path.name} "
          f"({in_path.stat().st_size} → {out_path.stat().st_size} байт)")
    return 0


def cmd_decf(args) -> int:
    in_path = Path(args.input)
    if not in_path.exists():
        print(f"Файл не найден: {in_path}", file=sys.stderr)
        return 1

    with open(in_path, "rb") as f:
        is_binary = (f.read(6) == FILE_MAGIC)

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

    master = _get_master(args)
    try:
        if is_binary:
            _decrypt_file_binary(in_path, out_path, bytes(master))
        else:
            _decrypt_file_visual(in_path, out_path, bytes(master))
    except Exception as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 1
    finally:
        _zero(master)

    print(f"OK [{'binary' if is_binary else 'visual'}]: "
          f"{in_path.name} → {out_path.name} "
          f"({in_path.stat().st_size} → {out_path.stat().st_size} байт)")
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
        description="π-Cipher v4.1 (AEAD, keyring-шардинг, без парольного режима)")
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("keygen", help="сгенерировать 1024-байтовый ключ")
    pk.add_argument("-o", "--out", help="сохранить в файл вместо keyring")
    pk.add_argument("--force", action="store_true", help="перезаписать в keyring")
    pk.set_defaults(func=cmd_keygen)

    pi = sub.add_parser("import-key", help="импортировать файл ключа в keyring")
    pi.add_argument("input", help="файл ключа (base64)")
    pi.add_argument("--force", action="store_true")
    pi.set_defaults(func=cmd_import_key)

    pe = sub.add_parser("export-key", help="экспортировать ключ из keyring в файл")
    pe.add_argument("out", help="файл для сохранения")
    pe.set_defaults(func=cmd_export_key)

    sub.add_parser("delete-key", help="удалить ключ из keyring") \
        .set_defaults(func=cmd_delete_key)
    sub.add_parser("keyring-info", help="показать чанки в keyring") \
        .set_defaults(func=cmd_keyring_info)

    sub.add_parser("verify-pi", help="проверить SHA-256 pi.b64") \
        .set_defaults(func=cmd_verify_pi)

    keygrp = argparse.ArgumentParser(add_help=False)
    keygrp.add_argument("--key-file", help="файл ключа (вместо keyring)")
    keygrp.add_argument("--key", help="ключ в base64 (осторожно: ps/history)")

    pa = sub.add_parser("enc", parents=[keygrp], help="зашифровать текст")
    pa.add_argument("data", help="текст или - для stdin")
    pa.add_argument("-o", "--out")
    pa.set_defaults(func=cmd_enc)

    pb = sub.add_parser("dec", parents=[keygrp], help="расшифровать текст")
    pb.add_argument("data", help="шифротекст или - для stdin")
    pb.add_argument("-o", "--out")
    pb.set_defaults(func=cmd_dec)

    pc = sub.add_parser("encf", parents=[keygrp], help="зашифровать файл")
    pc.add_argument("input")
    pc.add_argument("-o", "--output")
    pc.add_argument("-f", "--force", action="store_true")
    pc.add_argument("--visual", action="store_true")
    pc.set_defaults(func=cmd_encf)

    pd = sub.add_parser("decf", parents=[keygrp], help="расшифровать файл")
    pd.add_argument("input")
    pd.add_argument("-o", "--output")
    pd.add_argument("-f", "--force", action="store_true")
    pd.set_defaults(func=cmd_decf)

    pfi = sub.add_parser("fileinfo")
    pfi.add_argument("input")
    pfi.set_defaults(func=cmd_fileinfo)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())