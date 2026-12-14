"""Generate per-user scheduler definitions without embedding any credentials."""
import argparse
from pathlib import Path
import plistlib
import subprocess
import sys
import xml.etree.ElementTree as ET


def render(platform, command):
    if platform == "macos":
        return plistlib.dumps(dict(Label="org.harnessaudit.collector", ProgramArguments=command,
                                   StartInterval=3600, RunAtLoad=True)).decode()
    if platform == "windows":
        task = ET.Element("Task", version="1.3", xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task")
        trigger = ET.SubElement(ET.SubElement(task,"Triggers"),"LogonTrigger")
        ET.SubElement(ET.SubElement(trigger,"Repetition"),"Interval").text = "PT1H"
        settings = ET.SubElement(task,"Settings")
        ET.SubElement(settings,"MultipleInstancesPolicy").text = "IgnoreNew"
        ET.SubElement(settings,"DisallowStartIfOnBatteries").text = "false"
        ET.SubElement(settings,"StopIfGoingOnBatteries").text = "false"
        action = ET.SubElement(ET.SubElement(task,"Actions"),"Exec")
        ET.SubElement(action,"Command").text = command[0]
        ET.SubElement(action,"Arguments").text = subprocess.list2cmdline(command[1:])
        return ET.tostring(task,encoding="unicode")
    def quote(value):
        return '"' + value.replace("\\","\\\\").replace('"','\\"').replace("%","%%").replace("$","$$") + '"'
    return ("[Unit]\nDescription=Managed Harness Audit scan\n[Service]\nType=oneshot\nUMask=0077\n"
            "NoNewPrivileges=true\nExecStart=" + " ".join(map(quote, command)) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform",choices=["macos","linux","windows"])
    parser.add_argument("--python",type=Path,default=Path(sys.executable))
    parser.add_argument("--package",type=Path,required=True)
    parser.add_argument("--workspace",type=Path,required=True,action="append")
    parser.add_argument("--certificate",type=Path,required=True)
    parser.add_argument("--device-server",required=True)
    parser.add_argument("--depth",type=int,choices=range(9),default=2)
    parser.add_argument("--verifier",type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--keyring",action="store_true")
    args = parser.parse_args()
    paths = [args.python,args.package,args.certificate,*args.workspace]
    if not all(p.is_absolute() and str(p).isprintable() for p in paths) or not args.device_server.startswith("https://") or not args.device_server.isprintable():
        parser.error("Supply absolute paths and an HTTPS device origin")
    command = [str(args.python),str(args.package),"run","--device-server",args.device_server,
               "--certificate",str(args.certificate),"--discover-depth",str(args.depth)]
    if args.verifier or args.sha256:
        import re
        if not (args.verifier and args.verifier.is_absolute() and str(args.verifier).isprintable()
                and re.fullmatch("[0-9a-f]{64}", args.sha256 or "")):
            parser.error("Supply an absolute --verifier path and approved --sha256")
        command[1:1] = ["-I", str(args.verifier), args.sha256]
    for root in args.workspace:
        command.extend(["--workspace",str(root)])
    if args.keyring:
        command.append("--keyring")
    print(render(args.platform,command))
