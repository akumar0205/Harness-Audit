"""Build a standard-library-only, portable collector zipapp."""
import argparse
import hashlib
import json
import zipfile
import sys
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
    sys.path.insert(0, str(ROOT))
    from fleet.protocol import COLLECTOR_VERSION
    def checksum(data):
        return [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]
    with zipfile.ZipFile(destination) as archive:
        files = [{"type": "file", "name": name, "hashes": checksum(archive.read(name))}
                 for name in sorted(archive.namelist()) if not name.endswith("/")]
    sbom = {"bomFormat":"CycloneDX", "specVersion":"1.5", "version":1,
            "metadata":{"component":{"type":"application", "name":"Harness Audit collector",
                         "version":COLLECTOR_VERSION, "hashes":checksum(destination.read_bytes())}},
            "components":files}
    destination.with_suffix(".cdx.json").write_text(json.dumps(sbom, indent=2)+"\n")
    print(destination)


if __name__ == "__main__":
    main()
