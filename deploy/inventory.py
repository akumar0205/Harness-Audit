"""Normalize MDM and EDR CSV exports using an explicit, operator-reviewed mapping."""
import argparse
import csv
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source")
    parser.add_argument("--asset",required=True)
    parser.add_argument("--scope",required=True)
    parser.add_argument("--collector")
    parser.add_argument("--software")
    parser.add_argument("--version")
    parser.add_argument("--map",action="append",default=[],metavar="PRODUCT=HARNESS")
    args = parser.parse_args()
    if bool(args.software) != bool(args.version) or (args.software and args.collector):
        parser.error("Supply software and version together, separately from collector inventory")
    lookup = dict(pair.split("=",1) for pair in args.map)
    with open(args.source,encoding="utf-8-sig",newline="") as stream:
        reader = csv.DictReader(stream,strict=True)
        cols = [args.asset,args.scope,args.software,args.version,args.collector]
        if any(col and col not in (reader.fieldnames or []) for col in cols):
            parser.error("Missing inventory column")
        output = csv.writer(sys.stdout,lineterminator="\n")
        output.writerow(["asset_id","scope"] + (["harness","version"] if args.software else ["collector_id"]))
        for row in reader:
            asset, scope = row[args.asset].strip(), row[args.scope].strip()
            if not asset or not scope:
                parser.error(f"Missing asset or scope at row {reader.line_num}")
            if args.software:
                name = row[args.software].strip()
                output.writerow([asset,scope,lookup.get(name,name),row[args.version]])
            else:
                output.writerow([asset,scope,row.get(args.collector,"")])


if __name__ == "__main__":
    main()
