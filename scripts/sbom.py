#!/usr/bin/env python3
"""Write the parts of a release as a CycloneDX list: Go modules and container images.

Usage: sbom.py --out FILE PROGRAM...

The modules come from the finished programs, so the list is what they really contain. The images
are the defaults that a deploy uses. The same programs give the same bytes.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "internal/defaults/images.go"


def modules(build_info):
    """Find modules and the Go version in the output of `go version -m`."""
    found, last = set(), None
    for line in build_info.splitlines():
        if match := re.search(r": go(\d+\.\d+(?:\.\d+)?)", line) if not line.startswith("\t") else None:
            found.add(("stdlib", match.group(1)))
        fields = line.strip().split("\t")
        if fields[0] == "dep":
            last = (fields[1], fields[2])
            found.add(last)
        elif fields[0] == "=>":  # the module that is there instead
            found.discard(last)
            found.add((fields[1], fields[2]))
    return found


def images(source):
    """Find the default images in images.go as (repository, tag, digest)."""
    found = set(re.findall(r'"([a-z0-9./-]+):([a-z0-9.-]+)@(sha256:[0-9a-f]{64})"', source))
    constants = dict(re.findall(r'(\w+)\s+= "([^"]+)"', source))
    found.add((constants["DefaultXrayImageRepo"], constants["DefaultXrayVersion"], constants["defaultXrayDigest"]))
    return found


def module_part(name, version):
    purl = f"pkg:golang/{name}@{version}"
    return {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl}


def image_part(repository, tag, digest):
    full = repository if "." in repository.split("/")[0] else "docker.io/" + ("" if "/" in repository else "library/") + repository
    purl = (f"pkg:oci/{full.rsplit('/', 1)[1]}@{urllib.parse.quote(digest, safe='')}"
            f"?repository_url={urllib.parse.quote(full, safe='')}&tag={tag}")
    return {"type": "container", "bom-ref": purl, "name": full, "version": tag, "purl": purl,
            "hashes": [{"alg": "SHA-256", "content": digest.removeprefix("sha256:")}]}


def document(version, found_modules, found_images):
    parts = [module_part(*m) for m in sorted(found_modules)] + [image_part(*i) for i in sorted(found_images)]
    main = {"type": "application", "bom-ref": "xraykeeper", "name": "xraykeeper", "version": version,
            "licenses": [{"license": {"id": "Apache-2.0"}}], "purl": f"pkg:github/agentram/xraykeeper@{version}"}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": main}, "components": parts,
           "dependencies": [{"ref": "xraykeeper", "dependsOn": [part["bom-ref"] for part in parts]}]}
    bom["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(bom, sort_keys=True)))
    return bom


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("programs", nargs="+", type=Path)
    args = parser.parse_args()
    found = set()
    for program in args.programs:
        listed = modules(subprocess.run(["go", "version", "-m", str(program)], check=True, capture_output=True, text=True).stdout)
        if len(listed) < 2:
            sys.exit(f"{program} does not tell which modules it contains")
        found |= listed
    version = (ROOT / "VERSION").read_text().strip()
    args.out.write_text(json.dumps(document(version, found, images(IMAGES.read_text())), indent=1) + "\n")


if __name__ == "__main__":
    main()
