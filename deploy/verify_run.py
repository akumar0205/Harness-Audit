"""Install in an administrator-owned directory alongside the approved zipapp."""
import argparse
import hashlib
import hmac
import os
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha256")
    parser.add_argument("package",type=Path)
    parser.add_argument("arguments",nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.package.is_absolute() or args.package.is_symlink():
        parser.error("Use an absolute package path in a protected installation")
    with args.package.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if not hmac.compare_digest(actual,args.sha256.lower()):
        parser.error("Collector checksum mismatch. Stop rollout and investigate.")
    os.execv(sys.executable,[sys.executable, "-I", str(args.package), *args.arguments])


if __name__ == "__main__":
    main()
