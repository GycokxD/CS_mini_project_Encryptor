import argparse
import getpass
import os
import sys

try:
    from cryptography.exceptions import InvalidTag

    from crypto_file import decrypt_file, encrypt_file
except ModuleNotFoundError as exc:
    missing = exc.name or "a required package"
    print(
        f"Cannot import {missing}. These packages are installed in .venv.",
        file=sys.stderr,
    )
    print("Activate it first: source .venv/bin/activate", file=sys.stderr)
    raise SystemExit(1)


def ask_password(confirm: bool) -> str:
    password = getpass.getpass("Password: ")
    if password == "":
        raise ValueError("Password cannot be empty")
    if confirm:
        again = getpass.getpass("Password again: ")
        if password != again:
            raise ValueError("Passwords do not match")
    return password


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Encryption and decryption of file by password (AES-256-GCM)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="encrypt file")
    enc.add_argument("--in", dest="in_path", required=True)
    enc.add_argument("--out", dest="out_path", required=True)

    dec = sub.add_parser("decrypt", help="decrypt file")
    dec.add_argument("--in", dest="in_path", required=True)
    dec.add_argument("--out", dest="out_path", required=True)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if os.path.abspath(args.in_path) == os.path.abspath(args.out_path):
        print("The input file and the output file are the same path", file=sys.stderr)
        return 1
    if not os.path.isfile(args.in_path):
        print("Input file not found", file=sys.stderr)
        return 1
    if os.path.exists(args.out_path):
        print("Output file already exists", file=sys.stderr)
        return 1
    try:
        password = ask_password(confirm=(args.command == "encrypt"))
        if args.command == "encrypt":
            encrypt_file(args.in_path, args.out_path, password)
            print(f"Encrypted file written to {args.out_path}")
        else:
            decrypt_file(args.in_path, args.out_path, password)
            print(f"Decrypted file written to {args.out_path}")
    except EOFError:
        print(
            "Cannot read a password without a terminal. "
            "Run this in Terminal, or in PyCharm turn on "
            "Emulate terminal in output console.",
            file=sys.stderr,
        )
        return 1
    except InvalidTag:
        print("Invalid password or file has been modified", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())