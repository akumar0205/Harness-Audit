"""Stage collector-only packages. Schedule and identity are managed per user."""
import argparse
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from fleet.protocol import COLLECTOR_VERSION as VERSION


def run(*args):
    subprocess.run(args, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["pkg","deb","rpm","msi"])
    parser.add_argument("--sign",help="Developer ID Installer identity or Windows signing certificate thumbprint")
    parser.add_argument("--notary-profile")
    args = parser.parse_args()
    package = ROOT / "dist/harness-audit.pyz"
    run(sys.executable, ROOT / "deploy/package_collector.py")
    out = package.with_name("harness-audit-" + VERSION + "." + args.kind)
    with tempfile.TemporaryDirectory() as staging:
        tree = Path(staging)
        if args.kind == "pkg":
            shutil.copyfile(package,tree / package.name)
            run("pkgbuild","--root",tree,"--identifier","org.harnessaudit.collector",
                "--version",VERSION,"--install-location","/Library/HarnessAudit",
                *(["--sign",args.sign] if args.sign else []),out)
            if args.notary_profile:
                run("xcrun","notarytool","submit",out,"--keychain-profile",args.notary_profile,"--wait")
                run("xcrun","stapler","staple",out)
        elif args.kind == "msi":
            run("wix","build",ROOT / "deploy/collector.wxs","-d","Version="+VERSION,
                "-d","Collector="+str(package),"-arch","x64","-o",out)
            if args.sign:
                run("signtool","sign","/sha1",args.sign,"/fd","SHA256",out)
        else:
            run("fpm","-s","dir","-t",args.kind,"-n","harness-audit","-v",VERSION,
                "-a","all","-d","python3 >= 3.11","-p",out,str(package)+"=/opt/harness-audit/harness-audit.pyz")
    print(out)


if __name__ == "__main__":
    main()
