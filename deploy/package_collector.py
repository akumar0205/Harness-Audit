"""Build a standard-library-only, portable collector zipapp."""
import argparse
from pathlib import Path
import shutil
import tempfile
import zipapp

ROOT = Path(__file__).resolve().parents[1]
FILES = ("LICENSE", "audit.py", "collector.py", "rules.py", "fleet/__init__.py", "fleet/protocol.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist/harness-audit.pyz")
    destination = parser.parse_args().output
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as staging:
        for filename in FILES:
            target = Path(staging) / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / filename, target)
        zipapp.create_archive(staging, destination, main="collector:main", compressed=True)
    print(destination)


if __name__ == "__main__":
    main()
