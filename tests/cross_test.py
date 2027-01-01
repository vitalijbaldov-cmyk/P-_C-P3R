#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Сквозные тесты совместимости C-версии pi-cipher с эталонной pi_cipher.py.

Запуск:
    python cross_test.py --py-script /path/pi_cipher.py \
                         --pi-b64 /path/pi.b64 \
                         --c-bin /path/to/pi-cipher [--skip-keyring]

Безопасность:
  - Скрипт НИКОГДА не читает существующие пользовательские .key файлы: все ключи
    создаются заново во временном каталоге, удаляемом в конце.
  - Тесты keyring выполняются ТОЛЬКО с сервисом "pi-cipher-c-test-<pid>" (проверяется
    assert-ом в каждом обращении к keyring). Реальный сервис "pi-cipher-python"
    никогда не используется и не проверяется. Все созданные записи удаляются в finally.
"""

import argparse
import base64
import hashlib
import importlib.util
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_PI_SHA256 = "17d9aa290f3f5c5e58663a2d3607bbed9c44e55831b9aadcc1ca9abfdbc1a4c9"
TEST_SERVICE_PREFIX = "pi-cipher-c-test-"

g_passed = 0
g_failed = 0
_fail_msgs = []


def ok(cond, msg):
    global g_passed, g_failed
    if cond:
        g_passed += 1
    else:
        g_failed += 1
        _fail_msgs.append(msg)
        print(f"  [FAIL] {msg}", flush=True)


def norm_nl(b: bytes) -> bytes:
    return b.replace(b"\r\n", b"\n")


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.strip(), validate=True)


def assert_no_tmp_left(directory: Path):
    leftovers = list(directory.rglob("*.tmp-*"))
    ok(not leftovers, f"Остались временные файлы *.tmp-*: {leftovers}")


class Runner:
    def __init__(self, py_script: Path, pi_b64: Path, c_bin: Path, root: Path):
        self.root = root
        self.ref_dir = root / "ref"
        self.ref_dir.mkdir(parents=True, exist_ok=True)
        self.py_copy = self.ref_dir / "pi_cipher.py"
        shutil.copyfile(py_script, self.py_copy)
        shutil.copyfile(pi_b64, self.ref_dir / "pi.b64")
        self.pi_copy = self.ref_dir / "pi.b64"

        self.c_bin = c_bin.resolve()
        # pi.b64 рядом с бинарём C — проверяем поиск <папка exe>/pi.b64 из чужого cwd
        c_pi = self.c_bin.parent / "pi.b64"
        if not c_pi.exists():
            shutil.copyfile(pi_b64, c_pi)

        # Изолированный cwd без pi.b64
        self.empty_cwd = root / "empty_cwd"
        self.empty_cwd.mkdir(parents=True, exist_ok=True)

        # Раннер для Python CLI с подменой KEYRING_SERVICE / KEYRING_USER
        self.kr_runner = root / "kr_runner.py"
        self.kr_runner.write_text(
            "import sys, importlib.util\n"
            "spec = importlib.util.spec_from_file_location('pi_ref_mod', sys.argv[1])\n"
            "m = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(m)\n"
            "m.KEYRING_SERVICE = sys.argv[2]\n"
            "m.KEYRING_USER = sys.argv[3]\n"
            "rc = m.main(sys.argv[4:])\n"
            "sys.exit(0 if rc is None else rc)\n",
            encoding="utf-8",
        )

        # Импортируем эталонный модуль для генерации/проверки векторов (из копии в temp!)
        spec = importlib.util.spec_from_file_location("pi_ref", str(self.py_copy))
        self.py_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.py_mod)

    def base_env(self, extra_env=None):
        env = dict(os.environ)
        env.pop("PI_CIPHER_KEY", None)
        env.pop("PI_B64_PATH", None)
        env.pop("PI_CIPHER_KEYRING", None)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        return env

    def py(self, args, input_bytes=b"", env=None, cwd=None, kr=None):
        if kr is None:
            cmd = [sys.executable, "-X", "utf8", str(self.py_copy)] + [str(a) for a in args]
        else:
            service, user_base = kr
            assert service.startswith(TEST_SERVICE_PREFIX), f"Небезопасный service: {service}"
            cmd = [
                sys.executable, "-X", "utf8", str(self.kr_runner),
                str(self.py_copy), service, user_base,
            ] + [str(a) for a in args]
        p = subprocess.run(
            cmd, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(cwd or self.ref_dir), env=self.base_env(env), timeout=120,
        )
        return p

    def c(self, args, input_bytes=b"", env=None, cwd=None):
        p = subprocess.run(
            [str(self.c_bin)] + [str(a) for a in args],
            input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(cwd or self.empty_cwd), env=self.base_env(env), timeout=120,
        )
        return p


def test_verify_pi(r: Runner, tmp: Path):
    print("== verify-pi и проверка pi.b64 ==")
    p_c = r.c(["verify-pi"])
    p_py = r.py(["verify-pi"])
    ok(p_c.returncode == 0 and p_py.returncode == 0, "verify-pi должен возвращать 0")
    ok(norm_nl(p_c.stdout) == norm_nl(p_py.stdout),
       f"verify-pi вывод различается:\nC: {p_c.stdout!r}\nPy: {p_py.stdout!r}")

    bad_pi = tmp / "bad_pi.b64"
    raw_pi = r.pi_copy.read_bytes()
    bad_pi.write_bytes(raw_pi + b"\n")

    p = r.c(["verify-pi", "--pi-file", bad_pi])
    ok(p.returncode == 1 and b"MISMATCH" in p.stdout, f"verify-pi на битом pi.b64: {p.returncode} {p.stdout}")

    p = r.c(["enc", "test", "--key-file", tmp / "nonexistent.key", "--pi-file", bad_pi])
    ok(p.returncode == 1 and "SHA-256 pi.b64 не совпадает".encode("utf-8") in p.stderr,
       f"enc с неверным SHA-256 pi.b64: {p.stderr}")

    p = r.c(["enc", "test", "--key-file", tmp / "nonexistent.key"],
            env={"PI_B64_PATH": str(bad_pi)})
    ok(p.returncode == 1 and b"SHA-256" in p.stderr, "PI_B64_PATH должен использоваться")

    # --pi-file имеет приоритет над PI_B64_PATH
    p = r.c(["--pi-file", r.pi_copy, "--key-file", tmp / "k1.key", "enc", "abc"],
            env={"PI_B64_PATH": str(bad_pi)})
    # ключ k1.key ещё не создан -> упадёт уже на ключе, но НЕ на pi.b64
    ok(b"SHA-256" not in p.stderr and "не найден".encode("utf-8") in p.stderr,
       f"--pi-file должен перекрывать PI_B64_PATH: {p.stderr}")

    seal_pi = tmp / "seal_pi.b64"
    seal_pi.write_bytes(b"PISEAL" + raw_pi[6:])
    p = r.c(["verify-pi", "--pi-file", seal_pi])
    ok(p.returncode == 1 and b"sealed:    True" in p.stdout, f"PISEAL verify-pi: {p.stdout}")
    p = r.c(["enc", "abc", "--pi-file", seal_pi, "--key", b64e(os.urandom(1024))])
    ok(p.returncode == 1 and b"PISEAL" in p.stderr, f"PISEAL enc должен отклоняться: {p.stderr}")


def test_keys_and_raw(r: Runner, tmp: Path):
    print("== keygen, приоритет ключей, enc/dec (Python <-> C) ==")
    k_c = tmp / "ключ_c.key"
    k_py = tmp / "ключ_py.key"
    k_other = tmp / "other.key"

    # keygen C -> читает Python и C; keygen Python -> читает C и Python
    p = r.c(["keygen", "-o", k_c])
    ok(p.returncode == 0, f"C keygen -o: {p.stderr}")
    p = r.py(["keygen", "-o", k_py])
    ok(p.returncode == 0, f"Python keygen -o: {p.stderr}")

    for kf in (k_c, k_py):
        raw = b64d(kf.read_text(encoding="ascii"))
        ok(len(raw) == 1024, f"Файл ключа {kf.name} должен содержать base64 от 1024 байт")
    if os.name != "nt":
        # C ставит 0600 принудительно; Python-эталон использует write_text (права по umask, обычно 0644).
        mode_c = k_c.stat().st_mode & 0o777
        ok(mode_c == 0o600, f"Права на файл ключа от C должны быть 0600, получено {oct(mode_c)}")

    key_c_raw = b64d(k_c.read_text(encoding="ascii"))
    key_py_raw = b64d(k_py.read_text(encoding="ascii"))
    key_c_b64 = b64e(key_c_raw)
    other_raw = os.urandom(1024)
    other_b64 = b64e(other_raw)
    k_other.write_text(b64e(other_raw), encoding="ascii")

    # verify-pi работает без ключа и без pi.b64 проверки через --key-file (ленивая загрузка)
    p = r.c(["verify-pi"], cwd=r.empty_cwd)
    ok(p.returncode == 0, "verify-pi не должен требовать ключ")

    samples = [
        ("Привет, мир! π-Cipher ✓", "text_arg"),
        ("", "empty_stdin"),
        ("Строка 1\nСтрока 2\r\nСтрока 3 — тире — π", "multiline"),
        ("x" * 5000, "long_arg"),
    ]
    for text, name in samples:
        if name == "long_arg":
            # через stdin, чтобы не упираться в лимиты cmdline
            data = text.encode("utf-8")
            c_enc = r.c(["enc", "-", "--key-file", k_c], input_bytes=data)
            ok(c_enc.returncode == 0, f"C enc long: {c_enc.stderr}")
            py_dec = r.py(["dec", "-", "--key-file", k_c], input_bytes=c_enc.stdout)
            ok(py_dec.returncode == 0 and norm_nl(py_dec.stdout) == data + b"\n",
               f"Py dec C-long: {py_dec.stderr} out={py_dec.stdout[:80]!r}")
            continue
        # C шифрует ключом из k_c -> Python расшифровывает тем же ключом из k_c (читает файл keygen C)
        c_enc = r.c(["enc", text, "--key-file", k_c], cwd=r.empty_cwd)
        ok(c_enc.returncode == 0, f"C enc ({name}): {c_enc.stderr}")
        ok("ВНИМАНИЕ".encode("utf-8") in c_enc.stderr, "C enc аргументом должен писать предупреждение")
        py_dec = r.py(["dec", "-", "--key-file", k_c], input_bytes=c_enc.stdout)
        # На Windows print() переводит \n -> \r\n (norm_nl восстанавливает); на POSIX перевода нет.
        expected_dec = norm_nl(py_dec.stdout).decode("utf-8") if os.name == "nt" else py_dec.stdout.decode("utf-8")
        ok(py_dec.returncode == 0 and expected_dec == text + "\n",
           f"Py dec C ({name}): {py_dec.stderr} -> {py_dec.stdout!r}")

        # Python шифрует ключом из k_py -> C расшифровывает тем же ключом из k_py (читает файл keygen Python)
        py_enc = r.py(["enc", text, "--key-file", k_py])
        ok(py_enc.returncode == 0, f"Py enc ({name}): {py_enc.stderr}")
        ok("ВНИМАНИЕ".encode("utf-8") in py_enc.stderr, "Python enc аргументом должен писать предупреждение")
        c_dec = r.c(["dec", "-", "--key-file", k_py], input_bytes=py_enc.stdout)
        ok(c_dec.returncode == 0 and c_dec.stdout.decode("utf-8") == text + "\n",
           f"C dec Py ({name}): {c_dec.stderr} -> {c_dec.stdout!r}")

        # Визуальный формат: проверка алфавита и группировки
        vis_s = c_enc.stdout.decode("ascii").strip()
        ok(re.fullmatch(r"[0-9A-J-]+", vis_s) is not None, "visual содержит только 0-9A-J и '-'")
        clean = vis_s.replace("-", "")
        expected_hyphens = "".join(
            ("-" if (i > 0 and i % 5 == 0) else "") + ch for i, ch in enumerate(clean)
        )
        ok(vis_s == expected_hyphens, "дефисы должны стоять ровно через 5 символов строки")

    # Бинарные данные (невалидный UTF-8) и -o выходной файл
    for size in (0, 1, 44, 45, 46, 63, 64, 65, 4097):
        data = os.urandom(size)
        c_enc = r.c(["enc", "-", "--key-file", k_c], input_bytes=data)
        ok(c_enc.returncode == 0, f"C enc bin {size}: {c_enc.stderr}")
        py_dec_file = tmp / f"py_dec_{size}.bin"
        py_dec = r.py(["dec", "-", "-o", py_dec_file, "--key-file", k_c], input_bytes=c_enc.stdout)
        ok(py_dec.returncode == 0 and py_dec_file.read_bytes() == data,
           f"Py dec -o C bin {size}: {py_dec.stderr}")

        py_enc = r.py(["enc", "-", "--key-file", k_py], input_bytes=data)
        ok(py_enc.returncode == 0, f"Py enc bin {size}: {py_enc.stderr}")
        c_dec_file = tmp / f"c_dec_{size}.bin"
        c_dec = r.c(["dec", "-", "--key-file", k_py, "-o", c_dec_file], input_bytes=py_enc.stdout)
        ok(c_dec.returncode == 0 and c_dec_file.read_bytes() == data,
           f"C dec -o Py bin {size}: {c_dec.stderr}")

        # Без -o: если невалидный UTF-8 — сырые байты без \n
        c_dec_stdout = r.c(["dec", "-", "--key-file", k_py], input_bytes=py_enc.stdout)
        if size == 0:
            ok(c_dec_stdout.stdout == b"\n", f"Пустой UTF-8 plaintext -> '\\n', получено {c_dec_stdout.stdout!r}")

    # Проверка поведения stdout без -o для не-UTF8 данных
    raw_nonutf = b"\xff\xfe\x80\x01\x00binary"
    py_enc = r.py(["enc", "-", "--key-file", k_py], input_bytes=raw_nonutf)
    c_out = r.c(["dec", "-", "--key-file", k_py], input_bytes=py_enc.stdout)
    py_out = r.py(["dec", "-", "--key-file", k_py], input_bytes=py_enc.stdout)
    ok(c_out.stdout == raw_nonutf and py_out.stdout == raw_nonutf,
       f"Невалидный UTF-8 без -o: C={c_out.stdout!r}, Py={py_out.stdout!r}")

    # Приоритет ключей: --key-file > --key > PI_CIPHER_KEY
    p = r.c(["enc", "-", "--key-file", k_c, "--key", other_b64],
            input_bytes=b"priority1", env={"PI_CIPHER_KEY": b64e(key_py_raw)})
    ok(p.returncode == 0, f"Приоритет --key-file: {p.stderr}")
    p_dec = r.py(["dec", "-", "--key-file", k_c], input_bytes=p.stdout)
    ok(p_dec.returncode == 0 and norm_nl(p_dec.stdout) == b"priority1\n", "--key-file должен перекрывать --key и PI_CIPHER_KEY")

    p = r.c(["enc", "-", "--key", key_c_b64], input_bytes=b"priority2",
            env={"PI_CIPHER_KEY": other_b64})
    ok(p.returncode == 0 and "ВНИМАНИЕ: ключ передан в --key".encode("utf-8") in p.stderr,
       f"--key должен работать и печатать предупреждение: {p.stderr}")
    p_dec = r.c(["dec", "-", "--key-file", k_c], input_bytes=p.stdout)
    ok(p_dec.stdout == b"priority2\n", "--key должен перекрывать PI_CIPHER_KEY")

    # --key "" пропускается (как в Python if args.key:)
    p = r.c(["enc", "-", "--key", ""], input_bytes=b"emptykeyarg", env={"PI_CIPHER_KEY": key_c_b64})
    ok(p.returncode == 0, f"--key \"\" должен пропускаться: {p.stderr}")
    p_dec = r.py(["dec", "-", "--key-file", k_c], input_bytes=p.stdout)
    ok(p_dec.returncode == 0 and norm_nl(p_dec.stdout) == b"emptykeyarg\n", "При пустом --key должен использоваться PI_CIPHER_KEY")

    # PI_CIPHER_KEY с пробельными символами
    wrapped_env_key = "\n" + key_c_b64[:100] + " \r\n" + key_c_b64[100:] + "\n"
    p = r.c(["enc", "-"], input_bytes=b"env_ws_test", env={"PI_CIPHER_KEY": wrapped_env_key})
    ok(p.returncode == 0, f"PI_CIPHER_KEY с пробелами: {p.stderr}")
    p_dec = r.py(["dec", "-", "--key-file", k_c], input_bytes=p.stdout)
    ok(p_dec.returncode == 0 and norm_nl(p_dec.stdout) == b"env_ws_test\n", "PI_CIPHER_KEY с пробелами должен декодироваться")

    # Опции до подкоманды, --opt=val, -oFILE, --out=FILE
    out_vis = tmp / "inline_out.txt"
    p = r.c(["--key-file", k_c, "enc", "-", f"--out={out_vis}"], input_bytes=b"opts_before")
    ok(p.returncode == 0 and out_vis.exists(), f"--opt=val и --out=...: {p.stderr}")
    out_vis2 = tmp / "inline_out2.txt"
    p2 = r.c(["--key-file=" + str(k_c), f"-o{out_vis2}", "enc", "-"], input_bytes=b"opts_short")
    ok(p2.returncode == 0 and out_vis2.exists(), f"-oFILE и --key-file=...: {p2.stderr}")
    p_dec = r.py(["dec", "-", "--key-file", k_c], input_bytes=out_vis2.read_bytes())
    ok(p_dec.returncode == 0 and norm_nl(p_dec.stdout) == b"opts_short\n", "Python читает файл, записанный через -oFILE")

    # Ошибки ключей
    bad_b64_cases = [
        (["--key", "not_base64!!!"], "Неверный --key"),
        (["--key", b64e(b"short")], "1024"),
        (["--key-file", tmp / "no_such_key.key"], "не найден"),
    ]
    short_key_file = tmp / "short.key"
    short_key_file.write_text(b64e(b"123"), encoding="ascii")
    bad_b64_cases.append((["--key-file", short_key_file], "1024"))
    garbage_key_file = tmp / "garbage.key"
    garbage_key_file.write_text("!!!not-base64!!!\n", encoding="ascii")
    bad_b64_cases.append((["--key-file", garbage_key_file], "base64"))

    for opts, needle in bad_b64_cases:
        pc = r.c(["enc", "abc"] + opts)
        ok(pc.returncode == 1 and needle.encode("utf-8") in pc.stderr,
           f"Ошибка ключа {opts}: rc={pc.returncode}, err={pc.stderr}")

    # Негативные visual / raw
    for bad_vis, needle in [
        ("000", "нечётная длина"),
        ("00-0!00", "недопустимый символ"),
        ("CG", "байт > 255"),
        ("0000", "слишком короткие"),
        ("00" * 44, "слишком короткие"),
    ]:
        pc = r.c(["dec", bad_vis, "--key-file", k_c])
        ok(pc.returncode == 1 and needle.encode("utf-8") in pc.stderr,
           f"Негативный visual {bad_vis[:20]}: {pc.stderr}")
        pp = r.py(["dec", bad_vis, "--key-file", k_py])
        ok(pp.returncode == 1, f"Python тоже должен отклонять {bad_vis[:20]}")

    # Вставка произвольных пробелов и перестановка дефисов
    py_enc = r.py(["enc", "-", "--key-file", k_c], input_bytes="Пробелы и дефисы".encode("utf-8"))
    messy = " \n\t".join(py_enc.stdout.decode("ascii").strip().replace("-", ""))
    messy = messy[:30] + "-" + messy[30:] + " \r\n- "
    pc = r.c(["dec", "-", "--key-file", k_c], input_bytes=messy.encode("utf-8"))
    ok(pc.returncode == 0 and pc.stdout.decode("utf-8") == "Пробелы и дефисы\n",
       f"C dec с мусорными пробелами: {pc.stderr}")

    # Порча шифротекста (C и Python кросс-проверка)
    data = b"Tamper detection test payload"
    c_vis = r.c(["enc", "-", "--key-file", k_c], input_bytes=data).stdout
    blob = bytearray(r.py_mod.decode_visual(c_vis.decode("ascii")))

    def expect_both_fail(bad_blob_bytes, desc):
        bad_vis = r.py_mod.encode_visual(bytes(bad_blob_bytes)) + "\n"
        pc = r.c(["dec", "-", "--key-file", k_c], input_bytes=bad_vis.encode("ascii"))
        pp = r.py(["dec", "-", "--key-file", k_py], input_bytes=bad_vis.encode("ascii"))
        ok(pc.returncode == 1, f"C должен отклонять ({desc}): {pc.stderr}")
        ok(pp.returncode == 1, f"Py должен отклонять ({desc}): {pp.stderr}")

    b1 = bytearray(blob); b1[0] = 2
    expect_both_fail(b1, "версия 2")
    b2 = bytearray(blob); b2[-1] ^= 0x01
    expect_both_fail(b2, "битый тег")
    b3 = bytearray(blob); b3[10] ^= 0x40
    expect_both_fail(b3, "битый nonce")
    expect_both_fail(blob[:-1], "обрезка на 1 байт")
    expect_both_fail(blob + b"\x00", "лишний байт в конце")

    # Чужой ключ
    pc = r.c(["dec", "-", "--key-file", k_other], input_bytes=c_vis)
    ok(pc.returncode == 1, "Чужой ключ должен давать ошибку аутентификации в C")
    pp = r.py(["dec", "-", "--key-file", k_other], input_bytes=c_vis)
    ok(pp.returncode == 1, "Чужой ключ должен давать ошибку аутентификации в Python")


def test_files(r: Runner, tmp: Path):
    print("== encf / decf / fileinfo (binary и visual, PIFILE v1) ==")
    k1 = tmp / "fkey1.key"
    k2 = tmp / "fkey2.key"
    r.c(["keygen", "-o", k1])
    r.c(["keygen", "-o", k2])

    sizes = [0, 1, 65535, 65536, 65537, 131072, 200000]
    for size in sizes:
        src = tmp / f"data_{size}.bin"
        data = bytes(((i * 131) ^ (i >> 7) ^ (i >> 13)) & 0xFF for i in range(size)) if size < 70000 else os.urandom(size)
        src.write_bytes(data)
        sub = tmp / f"files_{size}"
        sub.mkdir(exist_ok=True)

        for visual in (False, True):
            tag = "vis" if visual else "bin"
            vflags = ["--visual"] if visual else []

            # 1) C encf -> Python decf
            c_enc_path = sub / f"c_enc_{tag}"
            pc = r.c(["encf", src, "-o", c_enc_path, "-f"] + vflags + ["--key-file", k1])
            ok(pc.returncode == 0, f"C encf size={size} {tag}: {pc.stderr}")
            content = c_enc_path.read_bytes()
            if visual:
                ok(content.endswith(b"\n") and re.fullmatch(rb"[0-9A-J-]+\n", content) is not None,
                   "encf --visual должен писать visual + \\n")
            else:
                ok(content[:7] == b"PIFILE\x01", "encf binary должен начинаться с PIFILE\\x01")
                nchunks = (size + 65535) // 65536
                expected_len = 31 + size + nchunks * 20 + 20
                ok(len(content) == expected_len,
                   f"Размер PIFILE: ожидался {expected_len}, получен {len(content)} для size={size}")

            py_dec_path = sub / f"py_dec_{tag}.out"
            pp = r.py(["decf", c_enc_path, "-o", py_dec_path] + ["--key-file", k1])
            ok(pp.returncode == 0 and py_dec_path.read_bytes() == data,
               f"Py decf (C encf) size={size} {tag}: {pp.stderr}")

            # 2) Python encf -> C decf (decf сам определяет формат по magic)
            py_enc_path = sub / f"py_enc_{tag}"
            pp = r.py(["encf", src, "-o", py_enc_path] + vflags + ["--key-file", k1])
            ok(pp.returncode == 0, f"Py encf size={size} {tag}: {pp.stderr}")
            c_dec_path = sub / f"c_dec_{tag}.out"
            pc = r.c(["decf", py_enc_path, "-o", c_dec_path, "--key-file", k1])
            ok(pc.returncode == 0 and c_dec_path.read_bytes() == data,
               f"C decf (Py encf) size={size} {tag}: {pc.stderr}")

            # fileinfo: вывод C и Python должен совпадать побайтово (после нормализации \r\n)
            fi_c = r.c(["fileinfo", py_enc_path])
            fi_py = r.py(["fileinfo", py_enc_path])
            ok(fi_c.returncode == 0 and norm_nl(fi_c.stdout) == norm_nl(fi_py.stdout),
               f"fileinfo различается для {tag} size={size}:\nC: {fi_c.stdout!r}\nPy: {fi_py.stdout!r}")

            # fileinfo на visual-файле
            fi_c2 = r.c(["fileinfo", c_enc_path])
            fi_py2 = r.py(["fileinfo", c_enc_path])
            ok(fi_c2.returncode == 0 and norm_nl(fi_c2.stdout) == norm_nl(fi_py2.stdout),
               f"fileinfo на выходе C encf различается: C={fi_c2.stdout!r} Py={fi_py2.stdout!r}")

    # Дефолтные имена выходных файлов (.pi, .pitxt, снятие суффикса, .dec)
    defdir = tmp / "default_names"
    defdir.mkdir(exist_ok=True)
    inp = defdir / "тест документа.txt"
    inp.write_bytes("Содержимое файла с юникодом в имени".encode("utf-8"))

    p = r.c(["encf", inp, "--key-file", k1])
    ok(p.returncode == 0 and (defdir / "тест документа.txt.pi").exists(),
       f"encf дефолтный .pi (юникод-имя): {p.stderr}")

    p = r.c(["encf", inp, "--visual", "--key-file", k1])
    ok(p.returncode == 0 and (defdir / "тест документа.txt.pitxt").exists(),
       f"encf --visual дефолтный .pitxt: {p.stderr}")

    # decf .pi снимает .pi -> файл уже существует -> ошибка без -f
    target_pi = defdir / "тест документа.txt.pi"
    p = r.c(["decf", target_pi, "--key-file", k1])
    ok(p.returncode == 1 and "Файл существует:".encode("utf-8") in p.stderr and "Используйте -f.".encode("utf-8") in p.stderr,
       f"decf без -f должен отказываться перезаписывать: {p.stderr}")

    # decf с -f восстанавливает исходное имя
    inp.unlink()
    p = r.c(["decf", target_pi, "-f", "--key-file", k1])
    ok(p.returncode == 0 and inp.read_bytes() == "Содержимое файла с юникодом в имени".encode("utf-8"),
       f"decf -f дефолтное восстановление имени .pi: {p.stderr}")

    # decf .pitxt снимает .pitxt
    inp.unlink()
    p = r.c(["decf", defdir / "тест документа.txt.pitxt", "--key-file", k1])
    ok(p.returncode == 0 and inp.exists(), f"decf дефолтное имя .pitxt: {p.stderr}")

    # decf без известного суффикса -> .dec
    noext = defdir / "blob_noext"
    shutil.copyfile(defdir / "тест документа.txt.pi", noext)
    p = r.c(["decf", noext, "--key-file", k1])
    ok(p.returncode == 0 and (defdir / "blob_noext.dec").exists(),
       f"decf дефолтное имя .dec: {p.stderr}")

    # Негативные тесты PIFILE и атомарность
    negdir = tmp / "negative_files"
    negdir.mkdir(exist_ok=True)
    src = negdir / "plain.bin"
    data = os.urandom(150000)  # 3 чанка: 65536 + 65536 + 18928 + терминатор
    src.write_bytes(data)
    enc_pi = negdir / "valid.pi"
    r.py(["encf", src, "-o", enc_pi, "--key-file", k1])
    valid_bytes = enc_pi.read_bytes()

    def offset_chunk(n):
        # смещение начала n-го чанка (с поля длины)
        off = 31
        for _ in range(n):
            ct_len = int.from_bytes(valid_bytes[off:off + 4], "big")
            off += 4 + ct_len
        return off

    off0 = 31
    len0 = int.from_bytes(valid_bytes[off0:off0 + 4], "big")
    off1 = off0 + 4 + len0
    off2 = offset_chunk(2)
    off_end = offset_chunk(3)

    c0 = valid_bytes[off0:off0 + 4 + len0]
    c1 = valid_bytes[off1:off2]

    corrupt_cases = [
        ("bad_version", b"PIFILE\x02" + valid_bytes[7:], "версия"),
        ("bad_chunk_len_small", valid_bytes[:31] + (15).to_bytes(4, "big") + valid_bytes[35:], "некорректная длина чанка"),
        ("bad_chunk_len_big", valid_bytes[:31] + (65553).to_bytes(4, "big") + valid_bytes[35:], "некорректная длина чанка"),
        ("trunc_hdr", valid_bytes[:20], ""),
        ("trunc_mid_chunk", valid_bytes[:off0 + 100], ""),
        ("trunc_no_len", valid_bytes[:off_end + 2], ""),
        ("trunc_term", valid_bytes[:-3], ""),
        ("tail_after_term", valid_bytes + b"\x00", "лишние данные после терминатора"),
        ("tail_after_term_more", valid_bytes + b"GARBAGE", "лишние данные после терминатора"),
        ("bitflip_chunk0", valid_bytes[:off0 + 10] + bytes([valid_bytes[off0 + 10] ^ 1]) + valid_bytes[off0 + 11:], ""),
        ("swap_chunks", valid_bytes[:off0] + c1 + c0 + valid_bytes[off2:], ""),
        ("drop_chunk1", valid_bytes[:off1] + valid_bytes[off2:], ""),
        ("replay_chunk0", valid_bytes[:off2] + c0 + valid_bytes[off2:], ""),
        ("corrupt_term_tag", valid_bytes[:-1] + bytes([valid_bytes[-1] ^ 0x80]), ""),
    ]
    # Сразу после терминатора Python и C проверяют fin.read(1) != b"" -> "лишние данные после терминатора".
    for name, blob, needle in corrupt_cases:
        f_in = negdir / f"bad_{name}.pi"
        f_in.write_bytes(blob)

        for who in ("c", "py"):
            out_f = negdir / f"out_{who}_{name}.bin"
            if out_f.exists():
                out_f.unlink()
            if who == "c":
                p = r.c(["decf", f_in, "-o", out_f, "--key-file", k1])
            else:
                p = r.py(["decf", f_in, "-o", out_f, "--key-file", k1])
            ok(p.returncode == 1, f"{who} должен отклонять {name}: rc={p.returncode}")
            if needle:
                ok(needle.encode("utf-8") in p.stderr,
                   f"{who} {name}: ожидалось '{needle}' в stderr, получено {p.stderr!r}")
            if who == "c":
                ok(not out_f.exists(), f"C decf при ошибке {name} НЕ должен оставлять выходной файл")
                assert_no_tmp_left(negdir)

    # Подмена magic PIFILE -> файл воспринимается как visual и тоже отклоняется
    f_bad_magic = negdir / "bad_magic.pi"
    f_bad_magic.write_bytes(b"XIFILE" + valid_bytes[6:])
    pc = r.c(["decf", f_bad_magic, "-o", negdir / "m_out", "--key-file", k1])
    ok(pc.returncode == 1 and not (negdir / "m_out").exists(), "Порча magic должна приводить к ошибке")

    # Порча заголовка visual-файла (.pitxt) и обрезка
    enc_vis = negdir / "valid.pitxt"
    r.c(["encf", src, "--visual", "-o", enc_vis, "--key-file", k1])
    vis_text = enc_vis.read_text("ascii").strip()
    bad_vis_file = negdir / "bad_vis.pitxt"
    bad_vis_file.write_text(vis_text[:-7] + "XXXXXXX\n", encoding="ascii")
    out_v = negdir / "bad_vis.out"
    pc = r.c(["decf", bad_vis_file, "-o", out_v, "--key-file", k1])
    ok(pc.returncode == 1 and not out_v.exists(), "Порча visual-файла должна отклоняться без создания выхода")

    # Сохранность прежнего содержимого существующего выходного файла при ошибке с -f
    sentinel_file = negdir / "existing_out.bin"
    sentinel = b"PREVIOUS_GOOD_CONTENT_DO_NOT_LOSE"
    sentinel_file.write_bytes(sentinel)
    bad_in = negdir / "bad_tail_after_term.pi"  # из corrupt_cases выше
    pc = r.c(["decf", bad_in, "-o", sentinel_file, "-f", "--key-file", k1])
    ok(pc.returncode == 1 and sentinel_file.read_bytes() == sentinel,
       "C decf -f при ошибке должен сохранять прежний выходной файл нетронутым")
    assert_no_tmp_left(negdir)

    # Проверка отказа перезаписи не трогает существующий файл и в C, и в Python
    pc = r.c(["decf", enc_pi, "-o", sentinel_file, "--key-file", k1])
    ok(pc.returncode == 1 and sentinel_file.read_bytes() == sentinel, "C encf/decf без -f сохраняет старый файл")
    pp = r.py(["decf", enc_pi, "-o", sentinel_file, "--key-file", k1])
    ok(pp.returncode == 1 and sentinel_file.read_bytes() == sentinel, "Py decf без -f сохраняет старый файл")
    ok(norm_nl(pc.stderr).split(b":")[0] == norm_nl(pp.stderr).split(b":")[0],
       f"Сообщение отказа перезаписи совпадает: C={pc.stderr!r} Py={pp.stderr!r}")

    # Чужой ключ на PIFILE
    pc = r.c(["decf", enc_pi, "-o", negdir / "wrongkey.out", "--key-file", k2])
    ok(pc.returncode == 1 and not (negdir / "wrongkey.out").exists(), "decf с чужим ключом должен падать")

    # PIFILE версия 2 при первых 6 байтах PIFILE — ошибка 'версия 2 не поддерживается'
    # (уже проверено в bad_version)

    # Входной файл не существует / это каталог
    pc = r.c(["encf", negdir / "does_not_exist", "--key-file", k1])
    ok(pc.returncode == 1 and "Файл не найден".encode("utf-8") in pc.stderr, "encf несуществующий файл")
    pc = r.c(["encf", negdir, "--key-file", k1])
    ok(pc.returncode == 1, "encf на каталоге должен падать")
    pc = r.c(["fileinfo", negdir / "does_not_exist"])
    ok(pc.returncode == 1 and norm_nl(pc.stderr) == norm_nl(r.py(["fileinfo", negdir / "does_not_exist"]).stderr),
       "fileinfo на несуществующем файле")


def test_cli_and_lazy(r: Runner, tmp: Path):
    print("== коды выхода CLI (0/1/2) и ленивая проверка pi.b64 ==")
    k_lazy = tmp / "lazy.key"
    missing_pi = tmp / "no_such_pi.b64"

    # pi.b64 НЕ должен требоваться для: --help, keygen -o, fileinfo, ошибок CLI, keyring-info
    p = r.c(["--help"], cwd=r.empty_cwd, env={"PI_B64_PATH": str(missing_pi)})
    ok(p.returncode == 0 and b"pi-cipher" in p.stdout, f"--help без pi.b64: {p.returncode}")

    p = r.c(["keygen", "-o", k_lazy, "--pi-file", missing_pi], cwd=r.empty_cwd,
            env={"PI_B64_PATH": str(missing_pi)})
    ok(p.returncode == 0 and k_lazy.exists(), f"keygen -o без pi.b64: {p.returncode} {p.stderr}")

    p = r.c(["fileinfo", k_lazy, "--pi-file", missing_pi], cwd=r.empty_cwd)
    ok(p.returncode == 0 and "visual".encode("utf-8") in p.stdout, f"fileinfo без pi.b64: {p.returncode} {p.stderr}")

    p = r.c(["keyring-info", "--service", f"{TEST_SERVICE_PREFIX}{os.getpid()}",
             "--user-base", "nonexistent-ub", "--pi-file", missing_pi], cwd=r.empty_cwd)
    ok(p.returncode == 1 and "pi.b64" not in p.stderr.decode("utf-8", "replace") or
       "SHA-256".encode("utf-8") not in p.stderr,
       f"keyring-info не должен проверять pi.b64: {p.stderr}")

    # Коды выхода: ошибки синтаксиса CLI -> 2
    cli_err_cases = [
        ["unknown-cmd"],
        ["enc"],
        ["enc", "a", "b"],
        ["enc", "a", "--unknown-option"],
        ["--key-file"],
        ["decf", "x", "--visual"],
        ["enc", "x", "-f"],
        ["keygen", "--key-file", str(k_lazy)],
        ["fileinfo", "x", "-o", "y"],
    ]
    for args in cli_err_cases:
        pc = r.c(args, env={"PI_B64_PATH": str(missing_pi)})
        ok(pc.returncode == 2, f"C CLI ошибка {args} должна давать код 2, получено {pc.returncode}: {pc.stderr}")
    # Сверка с Python для типичных ошибок argparse (аргументы без C-расширений)
    for args in [["unknown-cmd"], ["enc"], ["enc", "a", "b"], ["enc", "a", "--unknown-option"],
                 ["decf", "x", "--visual"], ["enc", "x", "-f"]]:
        pp = r.py(args)
        ok(pp.returncode == 2, f"Py argparse {args} даёт 2, получено {pp.returncode}")

    # Код 1 для операционных ошибок, без падения по сигналу (rc >= 0)
    pifile6 = tmp / "only_magic.bin"
    pifile6.write_bytes(b"PIFILE")
    pc = r.c(["fileinfo", pifile6])
    pp = r.py(["fileinfo", pifile6])
    ok(pc.returncode == 1 and pp.returncode == 1,
       f"fileinfo на 6-байтном PIFILE: C={pc.returncode}, Py={pp.returncode}")


def test_keyring(r: Runner, tmp: Path):
    print("== keyring: совместимость с Python keyring (только тестовый сервис!) ==")
    import keyring
    import keyring.errors

    service = f"{TEST_SERVICE_PREFIX}{os.getpid()}"
    assert service.startswith(TEST_SERVICE_PREFIX) and service != "pi-cipher-python"
    ub_main = "ub-" + secrets.token_hex(4)
    ub_alt = "ub2-" + secrets.token_hex(4)
    all_user_bases = [ub_main, ub_alt]

    def kr_get(u):
        assert service.startswith(TEST_SERVICE_PREFIX)
        return keyring.get_password(service, u)

    def kr_set(u, val):
        assert service.startswith(TEST_SERVICE_PREFIX)
        keyring.set_password(service, u, val)

    def kr_del(u):
        assert service.startswith(TEST_SERVICE_PREFIX)
        try:
            keyring.delete_password(service, u)
        except Exception:
            pass

    def cleanup_all():
        for ub in all_user_bases:
            # Удаляем через Python keyring (понимает и compound user@service на Windows)
            for suffix in ["_0", "_1", "_2", "_count"]:
                kr_del(ub + suffix)
            # Дополнительно чистим возможные "залипшие" записи в compound-именах через прямой обход известных имён
            for suffix in ["_0", "_1", "_2", "_count"]:
                uname = ub + suffix
                try:
                    # WinVaultKeyring при коллизии переносит в user@service; повторный delete_password чистит оба
                    kr_del(uname)
                    kr_del(uname)
                except Exception:
                    pass

    def py_kr_cli(ub, args):
        return r.py(args, kr=(service, ub))

    try:
        # 1. Пустой keyring-info: совпадение с Python
        info_c = r.c(["keyring-info", "--service", service, "--user-base", ub_main])
        info_py = py_kr_cli(ub_main, ["keyring-info"])
        ok(info_c.returncode == 0 and info_py.returncode == 0, "Пустой keyring-info rc=0")
        ok(norm_nl(info_c.stdout) == norm_nl(info_py.stdout),
           f"Пустой keyring-info stdout: C={info_c.stdout!r} Py={info_py.stdout!r}")

        # delete-key на пустом — ошибка в обоих
        d_c = r.c(["delete-key", "--service", service, "--user-base", ub_main])
        d_py = py_kr_cli(ub_main, ["delete-key"])
        ok(d_c.returncode != 0 and d_py.returncode != 0, "delete-key на пустом должен возвращать ошибку")
        ok("Ключа нет в keyring.".encode("utf-8") in d_c.stderr and b"pi-cipher-python" not in d_c.stderr,
           f"Сообщение delete-key: {d_c.stderr}")

        # 2. C keygen в keyring -> Python читает напрямую через keyring.get_password
        p = r.c(["keygen", "--service", service, "--user-base", ub_main])
        ok(p.returncode == 0, f"C keygen в keyring: {p.stderr} {p.stdout}")
        cnt = kr_get(ub_main + "_count")
        s0 = kr_get(ub_main + "_0")
        s1 = kr_get(ub_main + "_1")
        ok(cnt == "2", f"Манифест _count должен быть '2', получено {cnt!r}")
        ok(s0 is not None and s1 is not None and len(s0) == 684 and len(s1) == 684,
           "Чанки _0 и _1 должны быть base64 по 684 символа")
        ok(len(b64d(s0)) == 512 and len(b64d(s1)) == 512, "Декодированные чанки по 512 байт")
        master_from_c_kr = b64d(s0) + b64d(s1)
        ok(len(master_from_c_kr) == 1024, "Мастер-ключ из keyring = 1024 байта")

        # Python keyring_load через шифрование stdin читает этот ключ и C расшифровывает из keyring
        py_enc_in = b"Python reads C keyring key"
        py_enc = r.py(["enc", "-"], input_bytes=py_enc_in, kr=(service, ub_main))
        ok(py_enc.returncode == 0, f"Py enc из keyring C: {py_enc.stderr}")
        c_dec = r.c(["dec", "-", "--service", service, "--user-base", ub_main], input_bytes=py_enc.stdout)
        ok(c_dec.returncode == 0 and c_dec.stdout.decode("utf-8") == py_enc_in.decode("utf-8") + "\n",
           f"C dec из своего keyring: {c_dec.stderr}")

        # Python экспортирует мастер через keyring_store в другой ub, C import-key тоже сравним
        # Сравнение keyring-info при заполненном ключе
        info_c = r.c(["keyring-info", "--service", service, "--user-base", ub_main])
        info_py = py_kr_cli(ub_main, ["keyring-info"])
        ok(info_c.returncode == 0 and norm_nl(info_c.stdout) == norm_nl(info_py.stdout),
           f"keyring-info stdout:\nC:\n{info_c.stdout.decode('utf-8', 'replace')}\nPy:\n{info_py.stdout.decode('utf-8', 'replace')}")

        # 3. Отказ перезаписи без --force (C и Python) и перезапись с --force
        p_c_no = r.c(["keygen", "--service", service, "--user-base", ub_main])
        p_py_no = py_kr_cli(ub_main, ["keygen"])
        ok(p_c_no.returncode != 0 and p_py_no.returncode != 0, "Повторный keygen без --force должен падать")
        ok("Ключ уже есть в keyring. Используйте --force для перезаписи.".encode("utf-8") in p_c_no.stderr,
           f"Сообщение отказа C: {p_c_no.stderr}")

        p_imp_no = r.c(["import-key", tmp / "ключ_c.key", "--service", service, "--user-base", ub_main])
        ok(p_imp_no.returncode != 0, "import-key без --force должен падать, если ключ есть")

        # 4. Python keyring_store (через CLI import-key --force) -> C читает ключ и шифрует/расшифровывает
        key_file = tmp / "ключ_c.key"
        expected_kf = b64d(key_file.read_text("ascii"))
        p_py_imp = py_kr_cli(ub_main, ["import-key", str(key_file), "--force"])
        ok(p_py_imp.returncode == 0, f"Py import-key --force: {p_py_imp.stderr}")
        ok(kr_get(ub_main + "_count") == "2", "Python записал манифест '2'")
        ok(b64d(kr_get(ub_main + "_0")) + b64d(kr_get(ub_main + "_1")) == expected_kf,
           "Python keyring_store записал ожидаемые байты")

        c_enc_kr = r.c(["enc", "-", "--service", service, "--user-base", ub_main], input_bytes=b"from_kr_c")
        ok(c_enc_kr.returncode == 0, f"C enc из Python keyring: {c_enc_kr.stderr}")
        py_dec_kf = r.py(["dec", "-", "--key-file", key_file], input_bytes=c_enc_kr.stdout)
        ok(py_dec_kf.returncode == 0 and norm_nl(py_dec_kf.stdout) == b"from_kr_c\n",
           "C прочитал ключ, записанный Python keyring (Python расшифровал тем же ключом из файла)")

        # C import-key --force -> Python keyring_load видит тот же ключ
        key_file2 = tmp / "ключ_py.key"
        expected_kf2 = b64d(key_file2.read_text("ascii"))
        p_c_imp = r.c(["import-key", str(key_file2), "--force", "--service", service, "--user-base", ub_main])
        ok(p_c_imp.returncode == 0, f"C import-key --force: {p_c_imp.stderr}")
        py_enc2 = py_kr_cli(ub_main, ["enc", "-"])
        py_enc2 = r.py(["enc", "-"], input_bytes=b"check_py_load", kr=(service, ub_main))
        c_dec2 = r.c(["dec", "-", "--key-file", key_file2], input_bytes=py_enc2.stdout)
        ok(c_dec2.returncode == 0 and c_dec2.stdout == b"check_py_load\n",
           "Python keyring_load читает ключ, записанный C import-key")

        # 5. C export-key == ключ в keyring
        exp_file = tmp / "exported.key"
        p_exp = r.c(["export-key", str(exp_file), "--service", service, "--user-base", ub_main])
        ok(p_exp.returncode == 0 and exp_file.exists(), f"C export-key: {p_exp.stderr}")
        ok(b64d(exp_file.read_text("ascii")) == expected_kf2, "export-key выгрузил правильный ключ")
        if os.name != "nt":
            ok((exp_file.stat().st_mode & 0o777) == 0o600, "export-key ставит права 0600")

        # 6. C delete-key -> совпадает с Python delete-key и полностью очищает записи
        d_c = r.c(["delete-key", "--service", service, "--user-base", ub_main])
        ok(d_c.returncode == 0 and norm_nl(d_c.stdout) == "Удалено чанков: 2/2 (+ манифест)\n".encode("utf-8"),
           f"C delete-key вывод: {d_c.stdout} err={d_c.stderr}")
        ok(kr_get(ub_main + "_count") is None and kr_get(ub_main + "_0") is None and kr_get(ub_main + "_1") is None,
           "После C delete-key в keyring ничего не осталось")

        # Python keygen -> Python delete-key (контроль эталона на том же сервисе)
        py_kr_cli(ub_main, ["keygen"])
        d_py = py_kr_cli(ub_main, ["delete-key"])
        ok(d_py.returncode == 0 and norm_nl(d_py.stdout) == "Удалено чанков: 2/2 (+ манифест)\n".encode("utf-8"),
           f"Py delete-key контроль: {d_py.stdout}")
        ok(kr_get(ub_main + "_count") is None, "Python delete-key тоже всё удалил")

        # 7. Повреждённый манифест и отсутствующий чанк
        kr_set(ub_main + "_count", "мусор_не_число")
        pc = r.c(["enc", "abc", "--service", service, "--user-base", ub_main])
        ic = r.c(["keyring-info", "--service", service, "--user-base", ub_main])
        ip = py_kr_cli(ub_main, ["keyring-info"])
        ok(pc.returncode == 1 and "Повреждённый манифест".encode("utf-8") in pc.stderr,
           f"C повреждённый манифест: {pc.stderr}")
        ok(ic.returncode == 1 and ip.returncode == 1, "keyring-info на битом манифесте rc=1")

        # Восстановим ключ и удалим чанк _1
        r.c(["import-key", str(key_file), "--force", "--service", service, "--user-base", ub_main])
        kr_del(ub_main + "_1")
        pc = r.c(["enc", "abc", "--service", service, "--user-base", ub_main])
        ic = r.c(["keyring-info", "--service", service, "--user-base", ub_main])
        ip = py_kr_cli(ub_main, ["keyring-info"])
        ok(pc.returncode == 1 and "отсутствует в keyring".encode("utf-8") in pc.stderr,
           f"C пропавший чанк: {pc.stderr}")
        ok(ic.returncode == 1 and ip.returncode == 1 and norm_nl(ic.stdout) == norm_nl(ip.stdout),
           f"keyring-info с отсутствующим чанком:\nC: {ic.stdout!r}\nPy: {ip.stdout!r}")
        cleanup_all()

        # 8. Мультипользовательские коллизии в одном сервисе (важно для WinVault user@service)
        # C кладёт ub_main, Python напрямую keyring.set_password кладёт ub_alt — вызывает перенос в user@service
        r.c(["import-key", str(key_file), "--force", "--service", service, "--user-base", ub_main])
        ka_raw = b64d(key_file.read_text("ascii"))
        kb_raw = os.urandom(1024)

        # Записываем второй набор чанков напрямую через Python keyring (имитация другого пользователя)
        for i in range(2):
            chunk = kb_raw[i * 512:(i + 1) * 512]
            kr_set(f"{ub_alt}_{i}", b64e(chunk))
        kr_set(f"{ub_alt}_count", "2")

        # C читает и ub_main, и ub_alt (каждый должен получить СВОЙ ключ!)
        enc_a = r.c(["enc", "-", "--service", service, "--user-base", ub_main], input_bytes=b"userA")
        enc_b = r.c(["enc", "-", "--service", service, "--user-base", ub_alt], input_bytes=b"userB")
        ok(enc_a.returncode == 0 and enc_b.returncode == 0,
           f"Чтение двух user_base в одном сервисе C: {enc_a.stderr} {enc_b.stderr}")
        dec_a = r.py(["dec", "-", "--key", b64e(ka_raw)], input_bytes=enc_a.stdout)
        dec_b = r.py(["dec", "-", "--key", b64e(kb_raw)], input_bytes=enc_b.stdout)
        ok(dec_a.returncode == 0 and norm_nl(dec_a.stdout) == b"userA\n",
           f"ub_main получил именно ключ A (не перепутан с B): {dec_a.stderr}")
        ok(dec_b.returncode == 0 and norm_nl(dec_b.stdout) == b"userB\n",
           f"ub_alt получил именно ключ B (не перепутан с A): {dec_b.stderr}")

        # C перезаписывает ub_alt через import-key --force — Python должен прочитать новый ключ B2
        kf_b2 = tmp / "key_b2.key"
        kb2_raw = os.urandom(1024)
        kf_b2.write_text(b64e(kb2_raw), encoding="ascii")
        p = r.c(["import-key", str(kf_b2), "--force", "--service", service, "--user-base", ub_alt])
        ok(p.returncode == 0, f"C import-key ub_alt: {p.stderr}")
        enc_b2 = r.c(["enc", "-", "--service", service, "--user-base", ub_alt], input_bytes=b"userB2")
        dec_b2 = r.py(["dec", "-", "--key", b64e(kb2_raw)], input_bytes=enc_b2.stdout)
        dec_a_after = r.c(["enc", "-", "--service", service, "--user-base", ub_main], input_bytes=b"userA2")
        dec_a_after_py = r.py(["dec", "-", "--key", b64e(ka_raw)], input_bytes=dec_a_after.stdout)
        ok(dec_b2.returncode == 0 and norm_nl(dec_b2.stdout) == b"userB2\n", "Python читает обновлённый C ключ ub_alt")
        ok(dec_a_after_py.returncode == 0 and norm_nl(dec_a_after_py.stdout) == b"userA2\n",
           "Ключ ub_main не пострадал при перезаписи ub_alt (compound names)")

        # C delete-key для ub_alt не должен удалить ub_main
        r.c(["delete-key", "--service", service, "--user-base", ub_alt])
        ok(kr_get(f"{ub_alt}_count") is None, "ub_alt удалён")
        still_a = r.c(["enc", "-", "--service", service, "--user-base", ub_main], input_bytes=b"stillA")
        ok(still_a.returncode == 0, f"ub_main остался после удаления ub_alt: {still_a.stderr}")

        # Также проверим режим secret-tool принудительно (если передан PI_CIPHER_KEYRING) — только Unix
        if os.name != "nt" and shutil.which("secret-tool"):
            print("  -- дополнительно: принудительный режим PI_CIPHER_KEYRING=secret-tool --")
            env_st = {"PI_CIPHER_KEYRING": "secret-tool"}
            ub_st = "ubst-" + secrets.token_hex(4)
            all_user_bases.append(ub_st)
            pc = r.c(["import-key", str(key_file), "--force", "--service", service, "--user-base", ub_st],
                     env=env_st)
            ok(pc.returncode == 0, f"C import-key через secret-tool: {pc.stderr} {pc.stdout}")
            if pc.returncode == 0:
                # Python SecretService читает записи, сделанные через secret-tool
                ok(kr_get(ub_st + "_count") == "2", "Python keyring видит _count от secret-tool")
                enc_st = r.c(["enc", "-", "--service", service, "--user-base", ub_st], input_bytes=b"via_stool", env=env_st)
                ok(enc_st.returncode == 0, f"C enc через secret-tool: {enc_st.stderr}")
                dec_st = r.py(["dec", "-", "--key-file", key_file], input_bytes=enc_st.stdout)
                ok(dec_st.returncode == 0 and norm_nl(dec_st.stdout) == b"via_stool\n",
                   "Секреты, записанные secret-tool, совместимы с Python keyring")
                # Python пишет, C читает через secret-tool
                kr_set(ub_st + "_count", "2")
                kr_set(ub_st + "_0", b64e(kb_raw[:512]))
                kr_set(ub_st + "_1", b64e(kb_raw[512:]))
                enc_st2 = r.c(["enc", "-", "--service", service, "--user-base", ub_st], input_bytes=b"py_to_stool", env=env_st)
                dec_st2 = r.py(["dec", "-", "--key", b64e(kb_raw)], input_bytes=enc_st2.stdout)
                ok(enc_st2.returncode == 0 and dec_st2.returncode == 0 and norm_nl(dec_st2.stdout) == b"py_to_stool\n",
                   f"C через secret-tool читает записи Python keyring: {enc_st2.stderr}")
                # keyring-info через secret-tool
                ic_st = r.c(["keyring-info", "--service", service, "--user-base", ub_st], env=env_st)
                ip_st = py_kr_cli(ub_st, ["keyring-info"])
                ok(ic_st.returncode == 0 and norm_nl(ic_st.stdout) == norm_nl(ip_st.stdout),
                   f"keyring-info через secret-tool:\nC: {ic_st.stdout!r}\nPy: {ip_st.stdout!r}")
                # delete-key через secret-tool
                dc_st = r.c(["delete-key", "--service", service, "--user-base", ub_st], env=env_st)
                ok(dc_st.returncode == 0 and kr_get(ub_st + "_count") is None,
                   f"delete-key через secret-tool: {dc_st.stderr} {dc_st.stdout}")

        print("  keyring тесты завершены, выполняется очистка тестового сервиса...")
    finally:
        try:
            cleanup_all()
            # Контроль очистки: все наши ключи в этом сервисе должны отсутствовать
            leftovers = []
            for ub in all_user_bases:
                for suffix in ["_0", "_1", "_count"]:
                    if kr_get(ub + suffix) is not None:
                        leftovers.append(ub + suffix)
            ok(not leftovers, f"После очистки остались тестовые ключи: {leftovers}")
        except Exception as e:
            ok(False, f"Ошибка при финальной очистке тестового keyring: {e}")


def main():
    ap = argparse.ArgumentParser(description="Кросс-тесты совместимости pi-cipher C и Python")
    ap.add_argument("--py-script", required=True, help="Путь к эталонному pi_cipher.py")
    ap.add_argument("--pi-b64", required=True, help="Путь к эталонному pi.b64")
    ap.add_argument("--c-bin", required=True, help="Путь к собранному бинарю pi-cipher")
    ap.add_argument("--skip-keyring", action="store_true", help="Пропустить тесты keyring")
    args = ap.parse_args()

    py_script = Path(args.py_script).resolve()
    pi_b64 = Path(args.pi_b64).resolve()
    c_bin = Path(args.c_bin).resolve()
    for p in (py_script, pi_b64, c_bin):
        if not p.exists():
            print(f"ОШИБКА: файл не найден: {p}", file=sys.stderr)
            return 2
    if hashlib.sha256(pi_b64.read_bytes()).hexdigest() != EXPECTED_PI_SHA256:
        print("ОШИБКА: переданный pi.b64 имеет неверный SHA-256!", file=sys.stderr)
        return 2

    tmp = Path(tempfile.mkdtemp(prefix="pi_cipher_cross_"))
    print(f"Временный каталог тестов: {tmp}", flush=True)
    try:
        r = Runner(py_script, pi_b64, c_bin, tmp)
        test_verify_pi(r, tmp)
        test_keys_and_raw(r, tmp)
        test_files(r, tmp)
        test_cli_and_lazy(r, tmp)
        if not args.skip_keyring:
            try:
                import keyring  # noqa: F401
                has_kr = True
            except ImportError:
                has_kr = False
            if has_kr:
                test_keyring(r, tmp)
            else:
                print("== keyring не установлен — тесты keyring пропущены ==")
        else:
            print("== тесты keyring пропущены по --skip-keyring ==")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nИТОГ: пройдено проверок: {g_passed}, провалено: {g_failed}")
    if _fail_msgs:
        print("Проваленные проверки:")
        for m in _fail_msgs:
            print("  - " + m)
    return 0 if g_failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
