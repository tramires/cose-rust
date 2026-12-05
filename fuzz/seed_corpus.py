#!/usr/bin/env python3
import hashlib;
import json;
import pathlib;
import sys;

src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]);

dst.mkdir(parents=True, exist_ok=True);
seeds = set();

for path in sorted(src.rglob("*.json")):
    try:
        data = bytes([3]) + bytes.fromhex(json.loads(path.read_text())["output"]["cbor"]);
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        continue;

    name = hashlib.sha1(data).hexdigest();
    (dst / name).write_bytes(data);
    seeds.add(name);

print(f"{len(seeds)} seeds written to {dst}");

