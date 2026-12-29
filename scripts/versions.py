#!/usr/bin/env python3
"""Compare the pinned versions and image digests with upstream and update them.

Usage:
  versions.py check [--scan] [--markdown FILE]   compare; --scan needs Docker or Trivy
  versions.py update [NAME...]                   rewrite the pins, all or the named ones

Go modules and GitHub Actions are not listed here: Dependabot covers them. `check` always exits with 0 when upstream could be read.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGES = "internal/defaults/images.go"
EARLIER = "internal/defaults/earlier_images.go"
PLATFORMS = {"linux/amd64", "linux/arm64"}
ENV_FILES = (".env.example", "examples/.env.example")
CLIENT_TEST = "internal/cli/client_compatibility_integration_test.go"
RELEASES = "internal/integrations/releases.json"
SECURITY = ".github/workflows/security.yml"
TRIVY = ".github/actions/trivy/action.yml"


@dataclass(frozen=True)
class Component:
    name: str
    group: str  # public: open to the Internet; service: private on the server; tool: tests and CI
    source: str  # registry:<image>, github:<repo>, goproxy:<module> or go
    pattern: str  # versions this pin may move to; the groups are compared as numbers
    # Each place is (file, text with {v} for the version and {d} for the digest of the image).
    places: tuple = field(default_factory=tuple)
    image: str = ""  # scanned for known vulnerabilities, with {v}
    note: str = ""


GRAFANA_HOME = "examples/grafana-home/compose.yml"


def image_places(image, extra=()):
    reference = image + "@{d}"
    return ((IMAGES, f'"{reference}"'), *((f, f"={reference}\n") for f in ENV_FILES), *extra)


SEMVER = r"(\d+)\.(\d+)\.(\d+)"
COMPONENTS = (
    Component("xray", "public", "github:XTLS/Xray-core", rf"v?{SEMVER}",
              ((IMAGES, 'DefaultXrayVersion       = "{v}"'), (IMAGES, 'defaultXrayDigest        = "{d}"'),
               *((f, "xray-core:{v}@{d}\n") for f in ENV_FILES)),
              "ghcr.io/xtls/xray-core:{v}", "read the upstream changes; the Go module moves too"),
    Component("haproxy", "public", "registry:docker.io/library/haproxy", r"(3)\.(2)\.(\d+)-alpine3\.(\d+)",
              ((IMAGES, '"haproxy:{v}@{d}"'),), "haproxy:{v}", "3.2 LTS line"),
    Component("nginx", "public", "registry:docker.io/library/nginx", r"(1)\.(30)\.(\d+)-alpine",
              image_places("nginx:{v}"), "nginx:{v}", "1.30 stable line"),
    Component("alpine", "service", "registry:docker.io/library/alpine", r"(3)\.(\d+)\.(\d+)",
              image_places("alpine:{v}"), "alpine:{v}", "agent and Telegram bot"),
    Component("prometheus", "service", "registry:docker.io/prom/prometheus", rf"v{SEMVER}",
              image_places("prom/prometheus:{v}", ((GRAFANA_HOME, "image: prom/prometheus:{v}@{d}\n"),)),
              "prom/prometheus:{v}"),
    Component("alertmanager", "service", "registry:docker.io/prom/alertmanager", rf"v{SEMVER}",
              image_places("prom/alertmanager:{v}"), "prom/alertmanager:{v}"),
    Component("grafana", "service", "registry:docker.io/grafana/grafana", r"(12)\.(4)\.(\d+)",
              image_places("grafana/grafana:{v}", ((GRAFANA_HOME, "image: grafana/grafana:{v}@{d}\n"),)),
              "grafana/grafana:{v}", "12.4 line"),
    Component("node-exporter", "service", "registry:docker.io/prom/node-exporter", rf"v{SEMVER}",
              image_places("prom/node-exporter:{v}"), "prom/node-exporter:{v}"),
    Component("cadvisor", "service", "registry:ghcr.io/google/cadvisor", SEMVER,
              image_places("ghcr.io/google/cadvisor:{v}"), "ghcr.io/google/cadvisor:{v}"),
    Component("go", "public", "go", r"(1)\.(27)\.(\d+)", (("go.mod", "\ngo {v}\n"),), note="1.27 line"),
    Component("xray-checker", "tool", "github:kutovoys/xray-checker", rf"v?{SEMVER}",
              (("internal/integrations/runner.go", 'checkerVersion = "{v}"'),), note="archive hashes move too"),
    Component("xray-knife", "tool", "github:lilendian0x00/xray-knife", rf"v?{SEMVER}",
              (("internal/integrations/runner.go", 'knifeVersion   = "{v}"'),), note="archive hashes move too"),
    Component("sing-box", "tool", "registry:ghcr.io/sagernet/sing-box", rf"v{SEMVER}",
              ((CLIENT_TEST, "sagernet/sing-box:{v}"),)),
    Component("mihomo", "tool", "registry:docker.io/metacubex/mihomo", rf"v{SEMVER}",
              ((CLIENT_TEST, "metacubex/mihomo:{v}"),)),
    Component("golangci-lint", "tool", "github:golangci/golangci-lint", rf"v{SEMVER}",
              ((".github/workflows/ci.yml", "version: {v}\n"),)),
    Component("trivy", "tool", "github:aquasecurity/trivy", rf"v{SEMVER}",
              ((TRIVY, "TRIVY_VERSION: {v}\n"), (TRIVY, "TRIVY_DIGEST: {d}\n"))),
    Component("govulncheck", "tool", "goproxy:golang.org/x/vuln", rf"v{SEMVER}",
              ((SECURITY, "cmd/govulncheck@{v}\n"),)),
    Component("gitleaks", "tool", "goproxy:github.com/zricethezav/gitleaks/v8", rf"v{SEMVER}",
              ((SECURITY, "gitleaks/v8@{v}\n"),)),
    Component("actionlint", "tool", "goproxy:github.com/rhysd/actionlint", rf"v{SEMVER}",
              (("Makefile", "cmd/actionlint@{v} "),)),
)


def version_key(component, version):
    match = re.fullmatch(component.pattern, version)
    return tuple(int(part) for part in match.groups()) if match else None


def place_regex(text):
    pattern = re.escape(text)
    return re.compile(pattern.replace(re.escape("{v}"), r"(?P<v>[0-9A-Za-z.\-]+)")
                      .replace(re.escape("{d}"), r"(?P<d>sha256:[0-9a-f]{64})"))


def current(component, root=ROOT):
    """Return the pinned version and digest; every place must hold the same ones."""
    found = {"v": {}, "d": {}}
    for name, text in component.places:
        matches = list(place_regex(text).finditer((root / name).read_text()))
        for key, values in found.items():
            if "{" + key + "}" not in text:
                continue
            seen = {match[key] for match in matches}
            if len(seen) != 1:
                raise SystemExit(f"{component.name}: expected one pin in {name}, found {sorted(seen)}")
            values[name + " " + text] = seen.pop()
    for values in found.values():
        if len(set(values.values())) > 1:
            raise SystemExit(f"{component.name}: the pins differ: {values}")
    version = next(iter(found["v"].values()))
    if version_key(component, version) is None:
        raise SystemExit(f"{component.name}: {version} does not match its release line")
    return version, next(iter(found["d"].values()), "")


def current_version(component, root=ROOT):
    return current(component, root)[0]


def fetch_raw(url, headers=None):
    request = urllib.request.Request(url, headers={"User-Agent": "version-check", **(headers or {})})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read(), response.headers


def fetch(url, headers=None):
    body, response_headers = fetch_raw(url, headers)
    return json.loads(body), response_headers


def github(path):
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return fetch(f"https://api.github.com/{path}", headers)[0]


def registry(image):
    """Return the host, the repository and the headers of an anonymous reader."""
    first, _, rest = image.partition("/")
    if "." not in first:  # the short names of Docker Hub
        first, rest = "docker.io", image if rest else "library/" + image
    if first == "docker.io":
        host = "registry-1.docker.io"
        auth = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{rest}:pull"
    else:
        host = first
        auth = f"https://{host}/token?scope=repository:{rest}:pull"
    return host, rest, {"Authorization": "Bearer " + fetch(auth)[0]["token"]}


def image_digest(image):
    """Return the digest that a tag has now. It names the list of platforms, so one digest fits every server."""
    name, _, tag = image.rpartition(":")
    host, repository, headers = registry(name)
    headers["Accept"] = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
    body, _ = fetch_raw(f"https://{host}/v2/{repository}/manifests/{tag}", headers)
    platforms = {"{os}/{architecture}".format(**m["platform"]) for m in json.loads(body).get("manifests") or [] if "platform" in m}
    if not PLATFORMS <= platforms:
        raise RuntimeError(f"{image} is not there for {', '.join(sorted(PLATFORMS - platforms))}")
    return "sha256:" + hashlib.sha256(body).hexdigest()


def digest_of(component, version):
    """Return the digest of the image, or of the archive that the checks on GitHub install."""
    if component.image:
        return image_digest(component.image.format(v=version))
    file = f"{component.name}_{version.removeprefix('v')}_Linux-64bit.tar.gz"
    release = github(f"repos/{component.source.partition(':')[2]}/releases/tags/{version}")
    digests = [asset.get("digest") or "" for asset in release["assets"] if asset["name"] == file]
    if len(digests) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", digests[0]):
        raise RuntimeError(f"{component.name}: no published SHA-256 for {file}")
    return digests[0]


def registry_tags(image):
    host, repository, headers = registry(image)
    url, tags = f"https://{host}/v2/{repository}/tags/list?n=1000", []
    while url:
        page, response_headers = fetch(url, headers)
        tags += page.get("tags") or []
        link = re.match(r'<([^>]+)>;\s*rel="next"', response_headers.get("Link", ""))
        url = urllib.parse.urljoin(url, link.group(1)) if link else ""
        if url and urllib.parse.urlsplit(url).hostname != host:
            raise RuntimeError("the registry pointed to another host")
    return tags


def upstream_versions(component):
    kind, _, target = component.source.partition(":")
    if kind == "registry":
        return registry_tags(target)
    if kind == "github":
        releases = github(f"repos/{target}/releases?per_page=100")
        return [r["tag_name"].removeprefix("v") if "v?" in component.pattern else r["tag_name"]
                for r in releases if not r["draft"] and not r["prerelease"]]
    if kind == "goproxy":
        path = re.sub("[A-Z]", lambda m: "!" + m.group().lower(), target)
        return [fetch(f"https://proxy.golang.org/{path}/@latest")[0]["Version"]]
    if kind == "go":
        return [r["version"].removeprefix("go") for r in fetch("https://go.dev/dl/?mode=json")[0] if r["stable"]]
    raise ValueError(component.source)


def newest(component, current, versions):
    allowed = [v for v in versions if version_key(component, v) is not None]
    return max([current, *allowed], key=lambda v: version_key(component, v))


def scan(image):
    """Return the fixable HIGH and CRITICAL vulnerability IDs of an image."""
    command = ["trivy"] if shutil.which("trivy") else [
        "docker", "run", "--rm", "-v", "xraykeeper-trivy-cache:/root/.cache/trivy", "aquasec/trivy:" + trivy_version()]
    result = subprocess.run([*command, "image", "--quiet", "--scanners", "vuln", "--severity", "HIGH,CRITICAL",
                             "--ignore-unfixed", "--timeout", "10m", "--image-src", "remote", "--format", "json", image],
                            check=True, capture_output=True, text=True)
    ids = set()
    for item in json.loads(result.stdout).get("Results") or []:
        for vulnerability in item.get("Vulnerabilities") or []:
            if re.fullmatch(r"[A-Z]+-[0-9A-Za-z-]{4,40}", vulnerability["VulnerabilityID"]):
                ids.add(vulnerability["VulnerabilityID"])
    return ids


def trivy_version():
    component = next(c for c in COMPONENTS if c.name == "trivy")
    return current_version(component).removeprefix("v")


def check(with_scan):
    rows = []
    for component in COMPONENTS:
        version, digest = current(component)
        row = {"component": component, "current": version, "error": "", "fixed": [], "left": None, "rebuilt": False}
        try:
            row["newest"] = newest(component, version, upstream_versions(component))
            row["rebuilt"] = bool(digest) and row["newest"] == version and digest_of(component, version) != digest
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            row["newest"], row["error"] = version, f"upstream not read ({type(error).__name__})"
        if with_scan and component.image:
            try:
                before = scan(component.image.format(v=version) + (f"@{digest}" if digest else ""))
                after = before if not outdated(row) else scan(component.image.format(v=row["newest"]))
                row["fixed"], row["left"] = sorted(before - after), len(after)
            except (OSError, subprocess.CalledProcessError, ValueError, KeyError) as error:
                row["error"] = f"image not scanned ({type(error).__name__})"
        rows.append(row)
    return rows


def outdated(row):
    return row["newest"] != row["current"] or row.get("rebuilt", False)


GROUPS = {"public": "Open to the Internet", "service": "Private services on the server", "tool": "Tests and CI"}


def markdown(rows, scanned):
    behind = [r for r in rows if outdated(r)]
    lines = [f"{len(behind)} of {len(rows)} pinned versions have an update.", ""]
    for group, title in GROUPS.items():
        lines += [f"### {title}", "", "| Component | Pinned | Available | Known problems fixed | Note |", "|---|---|---|---|---|"]
        for row in rows:
            component = row["component"]
            if component.group != group:
                continue
            available = f"**{row['newest']}**" + (" (new build)" if row.get("rebuilt") else "") if outdated(row) else "current"
            fixed = ", ".join(row["fixed"][:5]) + (f" and {len(row['fixed']) - 5} more" if len(row["fixed"]) > 5 else "")
            if not fixed and row["left"]:
                fixed = f"none; {row['left']} wait for upstream"
            note = "; ".join(filter(None, (component.note, row["error"])))
            lines.append(f"| {component.name} | {row['current']} | {available} | {fixed or '-'} | {note or '-'} |")
        lines.append("")
    if scanned:
        lines += ["Known problems are fixable HIGH and CRITICAL findings of Trivy in the image. A finding does not mean that "
                  "XrayKeeper is affected.", ""]
    lines += ["Update the pins with `python3 scripts/versions.py update`; "
              "see [Maintainer updates](https://github.com/agentram/xraykeeper/blob/main/docs/upgrades.md#for-maintainers)."]
    # The Issue script comments on new entries here, so only the exposed components count.
    security = sorted(f"{r['component'].name}:{i}" for r in rows if r["component"].group == "public" for i in r["fixed"])
    lines += ["", f"<!-- outdated: {len(behind)} -->", f"<!-- security: {' '.join(security)} -->",
              f"<!-- unread: {' '.join(r['component'].name for r in rows if r['error'])} -->"]
    return "\n".join(lines) + "\n"


def replace(component, old, new, root=ROOT):
    """Rewrite the pins; old and new are a version and a digest."""
    for name, text in component.places:
        path = root / name
        path.write_text(path.read_text().replace(text.format(v=old[0], d=old[1]), text.format(v=new[0], d=new[1])))


def note_earlier(image, root=ROOT):
    """Remember an image that was a default, so nobody takes it for the choice of an operator."""
    path = root / EARLIER
    text = path.read_text()
    if f'"{image}"' not in text:
        path.write_text(text.replace("\n}\n", f'\n\t"{image}",\n}}\n', 1))


def update_archives(engine, repository, old, new, root=ROOT):
    path = root / RELEASES
    releases = json.loads(path.read_text())
    assets = {a["name"]: a.get("digest") or "" for a in github(f"repos/{repository}/releases/tags/v{new}")["assets"]}
    for key, entry in releases.items():
        if not key.startswith(engine + "/"):
            continue
        entry["file"] = entry["file"].replace(f"v{old}", f"v{new}")
        digest = re.fullmatch(r"sha256:([0-9a-f]{64})", assets.get(entry["file"], ""))
        if not digest:
            raise SystemExit(f"{engine}: no published SHA-256 for {entry['file']}")
        entry["sha256"] = digest.group(1)
    path.write_text(json.dumps(releases, indent=2) + "\n")


def update_xray_module(version):
    tag = f"refs/tags/v{version}"
    output = subprocess.run(["git", "ls-remote", "https://github.com/XTLS/Xray-core", tag, tag + "^{}"],
                            check=True, capture_output=True, text=True).stdout.split("\n")
    commits = {ref: commit for commit, ref in (line.split("\t") for line in output if line)}
    commit = commits.get(tag + "^{}") or commits[tag]
    subprocess.run(["go", "get", f"github.com/xtls/xray-core@{commit}"], check=True, cwd=ROOT)
    subprocess.run(["go", "mod", "tidy"], check=True, cwd=ROOT)


def update(names):
    unknown = set(names) - {c.name for c in COMPONENTS}
    if unknown:
        raise SystemExit(f"unknown component: {', '.join(sorted(unknown))}")
    for component in COMPONENTS:
        if names and component.name not in names:
            continue
        old, old_digest = current(component)
        new = newest(component, old, upstream_versions(component))
        new_digest = digest_of(component, new) if old_digest else ""
        if (new, new_digest) == (old, old_digest):
            print(f"{component.name}: {old} is current")
            continue
        if component.name in ("xray-checker", "xray-knife"):
            engine = component.name.removeprefix("xray-")
            update_archives(engine, component.source.partition(":")[2], old, new)
        replace(component, (old, old_digest), (new, new_digest))
        if old_digest and component.image:
            note_earlier(component.image.format(v=old) + "@" + old_digest)
        if component.name == "xray" and new != old:
            update_xray_module(new)
        print(f"{component.name}: {old} -> {new if new != old else 'a new build'}  {component.note}".rstrip())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    check_parser = commands.add_parser("check")
    check_parser.add_argument("--scan", action="store_true")
    check_parser.add_argument("--markdown", type=Path)
    commands.add_parser("update").add_argument("names", nargs="*")
    args = parser.parse_args()
    if args.command == "update":
        update(args.names)
        return
    rows = check(args.scan)
    if args.markdown:
        args.markdown.write_text(markdown(rows, args.scan))
    for row in rows:
        state = "current" if not outdated(row) else "new build" if row["rebuilt"] else f"-> {row['newest']}"
        fixed = f"  fixes {len(row['fixed'])} known problems" if row["fixed"] else ""
        print(f"{row['component'].name:14} {row['current']:20} {state}{fixed}  {row['error']}".rstrip())
    if all(row["error"].startswith("upstream") for row in rows):
        sys.exit("upstream could not be read")


if __name__ == "__main__":
    main()
