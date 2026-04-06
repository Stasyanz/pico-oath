#!/usr/bin/env python3
"""
pico-oath: OATH TOTP/HOTP manager for PicoKeys Pico FIDO devices.
Drop-in replacement for 'ykman oath' when ykman refuses to connect.

Usage:
  pico-oath add <name> <secret>        Add TOTP credential (base32 secret)
  pico-oath add --issuer <iss> <name> <secret>
  pico-oath list                       List stored credentials
  pico-oath accounts code [<name>]     Generate TOTP code(s)
  pico-oath delete <name>              Delete credential
  pico-oath info                       Show OATH applet info
"""

import sys
import struct
import time
import base64
import argparse
from smartcard.System import readers
from smartcard.Exceptions import NoCardException

AID_OATH = [0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01]

# OATH applet instructions
INS_PUT = 0x01
INS_DELETE = 0x02
INS_LIST = 0xA1
INS_CALCULATE = 0xA2
INS_CALCULATE_ALL = 0xA4

# Algorithm tags
OATH_TYPE_TOTP = 0x20
OATH_TYPE_HOTP = 0x10
ALGO_SHA1 = 0x01
ALGO_SHA256 = 0x02
ALGO_SHA512 = 0x03

# Tags
TAG_NAME = 0x71
TAG_NAME_LIST = 0x72
TAG_KEY = 0x73
TAG_CHALLENGE = 0x74
TAG_RESPONSE = 0x75
TAG_TRUNCATED = 0x76


def connect():
    rs = readers()
    if not rs:
        print("ERROR: No smart card reader detected.", file=sys.stderr)
        sys.exit(1)

    pico_readers = [r for r in rs if "Pico" in str(r) or "Henarejos" in str(r)]
    reader = pico_readers[0] if pico_readers else rs[0]

    conn = reader.createConnection()
    try:
        conn.connect()
    except NoCardException:
        print(f"ERROR: Cannot connect to {reader}", file=sys.stderr)
        sys.exit(1)

    # Select OATH applet
    apdu = [0x00, 0xA4, 0x04, 0x00, len(AID_OATH)] + AID_OATH
    data, sw1, sw2 = conn.transmit(apdu)
    if (sw1, sw2) != (0x90, 0x00):
        print(f"ERROR: OATH applet not found (SW={sw1:02X}{sw2:02X})", file=sys.stderr)
        sys.exit(1)

    return conn, bytes(data)


def tlv_encode(tag, value):
    if isinstance(value, str):
        value = value.encode()
    length = len(value)
    if length < 0x80:
        return bytes([tag, length]) + value
    elif length < 0x100:
        return bytes([tag, 0x81, length]) + value
    else:
        return bytes([tag, 0x82, length >> 8, length & 0xFF]) + value


def tlv_parse(data):
    """Parse TLV data, yielding (tag, value) tuples."""
    i = 0
    while i < len(data):
        tag = data[i]
        i += 1
        if i >= len(data):
            break
        length = data[i]
        i += 1
        if length == 0x81:
            length = data[i]
            i += 1
        elif length == 0x82:
            length = (data[i] << 8) | data[i + 1]
            i += 2
        value = data[i:i + length]
        i += length
        yield tag, value


def send_apdu(conn, ins, p1=0, p2=0, data=b""):
    apdu = [0x00, ins, p1, p2]
    if data:
        apdu.append(len(data))
        apdu.extend(data)
    resp, sw1, sw2 = conn.transmit(apdu)
    if (sw1, sw2) != (0x90, 0x00):
        return None, sw1, sw2
    return bytes(resp), sw1, sw2


def cmd_info(args):
    conn, select_resp = connect()
    print("OATH applet on PicoKeys device")
    for tag, value in tlv_parse(select_resp):
        if tag == 0x79:  # version
            if len(value) >= 3:
                print(f"  Version: {value[0]}.{value[1]}.{value[2]}")
        elif tag == 0x71:  # device ID
            print(f"  Device ID: {value.hex().upper()}")


def cmd_list(args):
    conn, _ = connect()
    data, sw1, sw2 = send_apdu(conn, INS_LIST)
    if data is None:
        print(f"ERROR: LIST failed (SW={sw1:02X}{sw2:02X})", file=sys.stderr)
        sys.exit(1)

    if not data:
        print("No credentials stored.")
        return

    for tag, value in tlv_parse(data):
        if tag == TAG_NAME_LIST:
            algo_type = value[0]
            name = value[1:].decode("utf-8", errors="replace")
            oath_type = "TOTP" if (algo_type & 0xF0) == OATH_TYPE_TOTP else "HOTP"
            print(f"  {name} ({oath_type})")


def cmd_add(args):
    conn, _ = connect()

    # Build credential name
    if args.issuer:
        cred_name = f"{args.issuer}:{args.name}"
    else:
        cred_name = args.name

    # Decode base32 secret
    secret_str = args.secret.replace(" ", "").upper()
    # Add padding if needed
    padding = (8 - len(secret_str) % 8) % 8
    secret_str += "=" * padding
    try:
        secret = base64.b32decode(secret_str)
    except Exception as e:
        print(f"ERROR: Invalid base32 secret: {e}", file=sys.stderr)
        sys.exit(1)

    # Determine algorithm
    algo_map = {"SHA1": ALGO_SHA1, "SHA256": ALGO_SHA256, "SHA512": ALGO_SHA512}
    algo = algo_map.get(args.algorithm.upper(), ALGO_SHA1)
    oath_type = OATH_TYPE_TOTP if args.type.upper() == "TOTP" else OATH_TYPE_HOTP

    # Build payload
    name_tlv = tlv_encode(TAG_NAME, cred_name)
    key_data = bytes([oath_type | algo, args.digits]) + secret
    key_tlv = tlv_encode(TAG_KEY, key_data)
    payload = name_tlv + key_tlv

    data, sw1, sw2 = send_apdu(conn, INS_PUT, data=payload)
    if sw1 != 0x90:
        print(f"ERROR: Failed to add credential (SW={sw1:02X}{sw2:02X})", file=sys.stderr)
        sys.exit(1)

    print(f"Added: {cred_name}")


def cmd_code(args):
    conn, _ = connect()

    # CALCULATE ALL with current time challenge
    challenge = struct.pack(">Q", int(time.time()) // 30)
    challenge_tlv = tlv_encode(TAG_CHALLENGE, challenge)

    data, sw1, sw2 = send_apdu(conn, INS_CALCULATE_ALL, p2=0x01, data=challenge_tlv)
    if data is None:
        print(f"ERROR: CALCULATE failed (SW={sw1:02X}{sw2:02X})", file=sys.stderr)
        sys.exit(1)

    if not data:
        print("No credentials stored.")
        return

    results = []
    current_name = None
    for tag, value in tlv_parse(data):
        if tag == TAG_NAME:
            current_name = value.decode("utf-8", errors="replace")
        elif tag == TAG_TRUNCATED and current_name is not None:
            digits = value[0]
            code_int = struct.unpack(">I", value[1:5])[0]
            code = str(code_int).zfill(digits)[-digits:]
            results.append((current_name, code))
            current_name = None

    filter_name = args.name if hasattr(args, "name") and args.name else None
    for name, code in results:
        if filter_name and filter_name.lower() not in name.lower():
            continue
        print(f"  {name}: {code}")


def cmd_delete(args):
    conn, _ = connect()
    name_tlv = tlv_encode(TAG_NAME, args.name)
    data, sw1, sw2 = send_apdu(conn, INS_DELETE, data=name_tlv)
    if sw1 != 0x90:
        print(f"ERROR: Failed to delete (SW={sw1:02X}{sw2:02X})", file=sys.stderr)
        sys.exit(1)
    print(f"Deleted: {args.name}")


def main():
    parser = argparse.ArgumentParser(
        description="OATH manager for PicoKeys FIDO devices"
    )
    sub = parser.add_subparsers(dest="command")

    # info
    sub.add_parser("info", help="Show OATH applet info")

    # list
    sub.add_parser("list", help="List stored credentials")

    # add
    p_add = sub.add_parser("add", help="Add TOTP/HOTP credential")
    p_add.add_argument("name", help="Account name")
    p_add.add_argument("secret", help="Base32-encoded secret")
    p_add.add_argument("--issuer", "-i", help="Issuer name (e.g. GitHub)")
    p_add.add_argument("--algorithm", "-a", default="SHA1",
                       choices=["SHA1", "SHA256", "SHA512"])
    p_add.add_argument("--digits", "-d", type=int, default=6, choices=[6, 8])
    p_add.add_argument("--type", "-t", default="TOTP", choices=["TOTP", "HOTP"])

    # code
    p_code = sub.add_parser("code", help="Generate TOTP codes")
    p_code.add_argument("name", nargs="?", help="Filter by name")

    # delete
    p_del = sub.add_parser("delete", help="Delete credential")
    p_del.add_argument("name", help="Credential name to delete")

    # accounts (ykman-compatible alias)
    p_acc = sub.add_parser("accounts", help="ykman-compatible alias")
    acc_sub = p_acc.add_subparsers(dest="accounts_cmd")
    p_acc_add = acc_sub.add_parser("add", help="Add credential")
    p_acc_add.add_argument("name", help="Account name")
    p_acc_add.add_argument("secret", help="Base32 secret")
    p_acc_add.add_argument("--issuer", "-i", help="Issuer")
    p_acc_add.add_argument("--algorithm", "-a", default="SHA1")
    p_acc_add.add_argument("--digits", "-d", type=int, default=6)
    p_acc_add.add_argument("--type", "-t", default="TOTP")
    p_acc_code = acc_sub.add_parser("code", help="Generate codes")
    p_acc_code.add_argument("name", nargs="?", help="Filter")
    acc_sub.add_parser("list", help="List credentials")
    p_acc_del = acc_sub.add_parser("delete", help="Delete credential")
    p_acc_del.add_argument("name", help="Name to delete")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == "accounts":
        if args.accounts_cmd == "add":
            cmd_add(args)
        elif args.accounts_cmd == "code":
            cmd_code(args)
        elif args.accounts_cmd == "list":
            cmd_list(args)
        elif args.accounts_cmd == "delete":
            cmd_delete(args)
        else:
            parser.print_help()
    elif args.command == "info":
        cmd_info(args)
    elif args.command == "list":
        cmd_list(args)
    elif args.command == "add":
        cmd_add(args)
    elif args.command == "code":
        cmd_code(args)
    elif args.command == "delete":
        cmd_delete(args)


if __name__ == "__main__":
    main()
