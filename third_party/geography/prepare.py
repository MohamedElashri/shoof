"""Rebuild Shoof's offline country lookup and map from pinned public data."""
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import sys
import zlib

HERE = Path(__file__).parent


def read(path, digest, compressed=False):
    data = Path(path).read_bytes()
    if compressed:
        data = gzip.decompress(data)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Unexpected data in {path}")
    return data


def write(name, data):
    # qCompress format, with big-endian size followed by a zlib stream.
    (HERE / name).write_bytes(struct.pack(">I", len(data)) + zlib.compress(data, 9))


def build_ranges(csv):
    # One record per consecutive range, with a network-order start and ISO code.
    tables = {4: bytearray(), 6: bytearray()}
    expected = {4: 0, 6: 0}
    for line in csv.splitlines():
        first, last, code = line.split(b",")
        start = ipaddress.ip_address(first.decode("ascii"))
        end = ipaddress.ip_address(last.decode("ascii"))
        version = start.version
        if not (int(start) == expected[version] and start <= end and len(code) == 2 and code.isalpha()):
            raise ValueError(f"Invalid or discontinuous country range at {start}")
        tables[version].extend(start.packed + code)
        expected[version] = int(end) + 1
    if expected != {4: 1 << 32, 6: 1 << 128}:
        raise ValueError("Incomplete country ranges")
    for version, data in tables.items():
        write(f"ipv{version}.dat", data)


def build_outlines(geojson):
    countries = []
    for feature in json.loads(geojson)["features"]:
        props, shape = feature["properties"], feature["geometry"]
        polygons = shape["coordinates"]
        if shape["type"] == "Polygon":
            polygons = [polygons]
        rings = [[[round(x, 2), round(y, 2)] for x, y in p[0]] for p in polygons]
        countries.append([props["ISO_A2_EH"], props["NAME"], rings])
    write("world.dat", json.dumps(countries, separators=(",", ":")).encode("ascii"))


if __name__ == "__main__":
    build_ranges(read(sys.argv[1], "e6737dffa9fa0b5586ae25ccfebfd8fcc3d81bcc85e842735d414495a1c50fa0", True))
    build_outlines(read(sys.argv[2], "6866c877d39cba9c357620878839b336d569f8c662d3cfab4cb1dbe2d39c977f"))
