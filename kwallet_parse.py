#!/usr/bin/env python3
"""
KWallet Tool — универсальный инструмент для работы с файлами KWallet.

Режимы работы:
  --john       Сгенерировать хэш для John the Ripper (пароль не нужен)
  --decrypt    Расшифровать кошелёк (требует --password)

Использование:
  python3 kwallet_tool.py --john   <.kwl> [.salt]
  python3 kwallet_tool.py --decrypt <.kwl> [.salt] --password <пароль>
"""

import sys
import os
import struct
import json
import hashlib
import argparse
from binascii import hexlify
from io import BytesIO
from Crypto.Cipher import Blowfish

# ─────────────────────────── Константы ────────────────────────────────────────
KWMAGIC               = b"KWALLET\n\r\0\r\n"
KWMAGIC_LEN           = 12
KWALLET_VERSION_MAJOR = 0

KWALLET_CIPHER_BLOWFISH_ECB  = 0
KWALLET_CIPHER_3DES_CBC      = 1
KWALLET_CIPHER_GPG           = 2
KWALLET_CIPHER_BLOWFISH_CBC  = 3

KWALLET_HASH_SHA1          = 0
KWALLET_HASH_MD5           = 1   # не поддерживается
KWALLET_HASH_PBKDF2_SHA512 = 2

PBKDF2_SHA512_KEYSIZE     = 56
PBKDF2_SHA512_SALTSIZE    = 56
PBKDF2_SHA512_ITERATIONS  = 50000


# ─────────────────────────── Вспомогательные функции ──────────────────────────
def log(msg):
    print(f"[DBG] {msg}", file=sys.stderr)


def read_int(f):
    data = f.read(4)
    if len(data) < 4:
        raise EOFError("Неожиданный конец потока при чтении uint32")
    return struct.unpack(">I", data)[0]


def read_str(f, binary=False):
    nbytes = read_int(f)
    if nbytes == 0xFFFFFFFF:
        return ""
    if nbytes > 65535:
        raise ValueError(f"Подозрительная длина строки: {nbytes}")
    data = f.read(nbytes)
    if len(data) < nbytes:
        raise EOFError("Неожиданный конец потока при чтении строки")
    if binary:
        return data.hex()
    return data.decode("utf-16-be", errors="replace")


def alter_endianity(data: bytes) -> bytes:
    """
    Меняет порядок байт в каждом 4-байтном слове.
    KWallet старого формата (minor=0) использует Blowfish с нестандартным
    порядком байт — это известная особенность реализации KDE.
    Применяется к зашифрованному блоку ДО и к расшифрованному ПОСЛЕ ECB.
    """
    result = bytearray(data)
    for i in range(0, len(result) - 3, 4):
        result[i], result[i+1], result[i+2], result[i+3] = \
            result[i+3], result[i+2], result[i+1], result[i]
    return bytes(result)


def parse_kwl_header(kwl: bytes):
    """
    Читает заголовок .kwl и хэш-таблицу.
    Возвращает (offset_to_encrypted, is_new_version, cipher_byte, hash_byte).
    """
    if kwl[:KWMAGIC_LEN] != KWMAGIC:
        raise ValueError("Не является файлом KWallet (неверная magic bytes)")

    off = KWMAGIC_LEN
    header = bytearray(kwl[off:off + 4])
    off += 4

    major = header[0]
    minor = header[1]
    cipher = header[2]
    hash_t = header[3]

    if major != KWALLET_VERSION_MAJOR:
        raise ValueError(f"Неизвестная major-версия: {major}")

    if minor not in (0, 1):
        raise ValueError(f"Неизвестная minor-версия: {minor}")

    is_new_version = (minor == 1)

    if cipher not in (KWALLET_CIPHER_BLOWFISH_ECB, KWALLET_CIPHER_BLOWFISH_CBC):
        raise ValueError(f"Неподдерживаемый шифр: {cipher}")

    if hash_t not in (KWALLET_HASH_SHA1, KWALLET_HASH_PBKDF2_SHA512):
        raise ValueError(f"Неподдерживаемая хэш-функция: {hash_t}")

    # Пропустить хэш-таблицу
    n = struct.unpack_from(">I", kwl, off)[0]
    off += 4
    if n > 0xFFFF:
        raise ValueError(f"Sanity check: слишком много блоков ({n})")

    for _ in range(n):
        off += 16
        fsz = struct.unpack_from(">I", kwl, off)[0]
        off += 4
        off += fsz * 16

    return off, is_new_version, cipher, hash_t


# ─────────────────────────── Старый KDF (SHA1) ────────────────────────────────
def _sha1_kdf(password: str) -> bytes:
    """
    Старый KDF KWallet (minor version 0): SHA1 без соли.
    Пароль кодируется в Latin-1 (как в Qt3 QByteArray::toLatin1()),
    нарезается блоками по 16 байт,
    к каждому блоку SHA1 применяется 2000 раз.
    Результаты конкатенируются и обрезаются до 56 байт (макс. ключ Blowfish).
    """
    try:
        pwd = password.encode("latin-1")
    except UnicodeEncodeError:
        pwd = password.encode("utf-8")

    if len(pwd) == 0:
        blocks = [b""]
    else:
        blocks = [pwd[i:i + 16] for i in range(0, len(pwd), 16)]

    key = b""
    for block in blocks:
        h = block
        for _ in range(2000):
            h = hashlib.sha1(h).digest()
        key += h
    return key[:56]


# ─────────────────────────── Режим: john ──────────────────────────────────────
def mode_john(kwl_path: str, salt_path: str):
    """Генерирует строку хэша для John the Ripper."""

    with open(kwl_path, "rb") as f:
        kwl = f.read()

    try:
        offset, is_new_version, cipher, hash_t = parse_kwl_header(kwl)
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)

    encrypted = kwl[offset:]
    encrypted_size = len(encrypted)

    if encrypted_size % 8 != 0 or encrypted_size < 88:
        print("Ошибка: некорректная структура зашифрованного блока", file=sys.stderr)
        sys.exit(1)

    # John ожидает ровно 65 байт зашифрованных данных
    encrypted_trunc = encrypted[:65]
    basename = os.path.basename(kwl_path)

    if is_new_version:
        # Новый формат: PBKDF2-SHA512 + salt
        if not salt_path:
            print("Ошибка: для нового формата (PBKDF2) требуется файл .salt", file=sys.stderr)
            sys.exit(1)
        with open(salt_path, "rb") as f:
            salt = f.read()
        salt_len = len(salt)
        iterations = PBKDF2_SHA512_ITERATIONS
        line = (
            f"{basename}:$kwallet${encrypted_size}"
            f"${hexlify(encrypted_trunc).decode()}"
            f"$1"
            f"${salt_len}"
            f"${hexlify(salt).decode()}"
            f"${iterations}"
            f":::::{kwl_path}"
        )
    else:
        # Старый формат: SHA1, без salt
        line = (
            f"{basename}:$kwallet${encrypted_size}"
            f"${hexlify(encrypted_trunc).decode()}"
            f":::::{kwl_path}"
        )

    print(line)


# ─────────────────────────── Режим: decrypt ───────────────────────────────────
def mode_decrypt(kwl_path: str, salt_path: str, password: str):
    """Расшифровывает кошелёк и выводит содержимое в JSON."""

    with open(kwl_path, "rb") as f:
        kwl = f.read()

    try:
        offset, is_new_version, cipher, hash_t = parse_kwl_header(kwl)
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)

    ct = kwl[offset:]
    if len(ct) % 8 != 0:
        ct = ct[:-(len(ct) % 8)]

    results = []

    if is_new_version:
        # ── Новый формат (minor=1): PBKDF2 + Blowfish CBC ──────────────────
        if not salt_path:
            print("Ошибка: для нового формата (PBKDF2) требуется файл .salt", file=sys.stderr)
            sys.exit(1)
        with open(salt_path, "rb") as f:
            salt = f.read()
        key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt,
                                   PBKDF2_SHA512_ITERATIONS, dklen=PBKDF2_SHA512_KEYSIZE)
        log("KDF: PBKDF2-HMAC-SHA512, Cipher: Blowfish-CBC")

        dec = Blowfish.new(key, Blowfish.MODE_CBC, b"\x00" * 8).decrypt(ct)
        log(f"Расшифровано: {len(dec)} байт")

        # Структура нового формата:
        # [0:8]   = SHA1/HMAC checksum
        # [8:12]  = размер потока
        # [12:]   = имя кошелька (QString) + 4 байта разделитель + папки
        size = struct.unpack_from(">I", dec, 8)[0]
        log(f"Размер потока: {size}")

        stream = BytesIO(dec[12:12 + size])
        wallet_name = read_str(stream)
        log(f"Имя кошелька: '{wallet_name}'")
        stream.read(4)  # разделитель

        results = _parse_stream(stream, size)

    else:
        # ── Старый формат (minor=0): SHA1 KDF + Blowfish ECB + endian swap ─
        key = _sha1_kdf(password)
        log("KDF: SHA1 (старый формат), Cipher: Blowfish-ECB")

        # KWallet старого формата использует нестандартный порядок байт:
        # нужно swap байт ДО расшифровки и ПОСЛЕ
        dec = alter_endianity(
            Blowfish.new(key, Blowfish.MODE_ECB).decrypt(alter_endianity(ct))
        )
        log(f"Расшифровано: {len(dec)} байт")

        # Структура старого формата:
        # [0:8]   = случайный блок (padding)
        # [8:12]  = размер потока
        # [12:]   = папки напрямую (без имени кошелька!)
        # [конец-20:] = SHA1 хэш верификации
        size = struct.unpack_from(">I", dec, 8)[0]
        log(f"Размер потока: {size}")

        # Верификация SHA1
        sha1_ok = hashlib.sha1(dec[:-20]).digest() == dec[-20:]
        if not sha1_ok:
            log("Предупреждение: SHA1 верификация не прошла — возможно неверный пароль")

        stream = BytesIO(dec[12:12 + size])
        results = _parse_stream(stream, size)

    print(json.dumps(results, indent=2, ensure_ascii=False))


def _parse_stream(stream: BytesIO, size: int) -> list:
    """Парсит QDataStream с папками и записями. Общий для обоих форматов."""
    results = []

    while stream.tell() < size:
        try:
            folder = read_str(stream)
            if not folder:
                break
            log(f"Папка: '{folder}'")

            entry_count = read_int(stream)
            log(f"  Записей: {entry_count}")

            for _ in range(entry_count):
                key_name = read_str(stream)
                log(f"  Ключ: '{key_name}'")

                entry_type = read_int(stream)

                # Для типов 1 (Password) и 3 (Map) пропустить 4 байта
                if entry_type in (1, 3):
                    stream.read(4)

                if entry_type == 3:
                    value_count = read_int(stream)
                    pairs = {}
                    for _ in range(value_count):
                        mk = read_str(stream)
                        mv = read_str(stream)
                        pairs[mk] = mv
                    results.append({
                        "folder": folder, "key": key_name,
                        "type": "Map", "data": pairs,
                    })
                elif entry_type in (1, 2):
                    value = read_str(stream, binary=(entry_type == 2))
                    results.append({
                        "folder": folder, "key": key_name,
                        "type": {1: "Password", 2: "Binary"}[entry_type],
                        "data": value,
                    })
                else:
                    log(f"  Неизвестный тип записи: {entry_type}, пропускаю")

        except (EOFError, ValueError) as e:
            log(f"Ошибка парсинга: {e}")
            break

    return results


# ─────────────────────────── CLI ──────────────────────────────────────────────
def build_parser():
    parser = argparse.ArgumentParser(
        description="KWallet Tool: генерация хэша для взлома или расшифровка кошелька",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Примеры:
  # Сгенерировать хэш для John the Ripper (старый формат, без .salt):
  python3 kwallet_tool.py --john kdewallet.kwl

  # Сгенерировать хэш для John the Ripper (новый формат, с .salt):
  python3 kwallet_tool.py --john kdewallet.kwl kdewallet.salt

  # Расшифровать кошелёк нового формата:
  python3 kwallet_tool.py --decrypt kdewallet.kwl kdewallet.salt --password MySecret

  # Расшифровать кошелёк старого формата:
  python3 kwallet_tool.py --decrypt kdewallet.kwl --password MySecret
        """
    )

    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--john",    action="store_true",
                            help="Сгенерировать строку хэша для John the Ripper")
    mode_group.add_argument("--decrypt", action="store_true",
                            help="Расшифровать кошелёк (требует --password)")

    parser.add_argument("kwl",  help="Путь к файлу .kwl")
    parser.add_argument("salt", nargs="?", default=None,
                        help="Путь к файлу .salt (нужен для PBKDF2-кошельков, minor=1)")
    parser.add_argument("--password", "-p", metavar="ПАРОЛЬ",
                        help="Мастер-пароль кошелька (только для --decrypt)")

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.john:
        mode_john(args.kwl, args.salt)
    elif args.decrypt:
        if not args.password:
            parser.error("--decrypt требует --password")
        mode_decrypt(args.kwl, args.salt, args.password)


if __name__ == "__main__":
    main()