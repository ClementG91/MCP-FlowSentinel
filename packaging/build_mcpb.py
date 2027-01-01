"""Build the MCPB bundle and the MCP Registry server.json of a release.

Usage: build_mcpb.py <tag> <binaries-dir> <out-dir>
"""

import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUNDLE = "mcp-flowsentinel-bundle.mcpb"
RELEASES = "https://github.com/ClementG91/MCP-FlowSentinel/releases/download"
BINARIES = (
    "mcp-flowsentinel-darwin-amd64",
    "mcp-flowsentinel-darwin-arm64",
    "mcp-flowsentinel-linux-amd64",
    "mcp-flowsentinel-linux-arm64",
    "mcp-flowsentinel-windows-amd64.exe",
)


def add(archive, name, data, mode=0o644):
    info = zipfile.ZipInfo(name)
    info.create_system = 3  # Unix, so that the permission bits are honoured
    info.external_attr = (0o100000 | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(info, data)


def read_json(path):
    return json.loads(path.read_text("utf-8"))


def to_json(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def build(tag, bin_dir, out_dir):
    match = re.fullmatch(r"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", tag)
    if not match:
        sys.exit(f"invalid release tag: {tag!r}")
    version = match[1]
    missing = [name for name in BINARIES if not (bin_dir / name).is_file()]
    if missing:
        sys.exit(f"missing binaries in {bin_dir}: {', '.join(missing)}")

    out_dir.mkdir(parents=True, exist_ok=True)
    bundle = out_dir / BUNDLE
    manifest = {**read_json(HERE / "mcpb" / "manifest.json"), "version": version}
    launcher = (HERE / "mcpb" / "launch.sh").read_bytes().replace(b"\r\n", b"\n")
    icon = HERE / "mcpb" / "icon.png"
    with zipfile.ZipFile(bundle, "w") as archive:
        add(archive, "manifest.json", to_json(manifest))
        add(archive, "icon.png", icon.read_bytes())
        add(archive, "LICENSE", (HERE.parent / "LICENSE").read_bytes())
        add(archive, "server/launch.sh", launcher, 0o755)
        for name in BINARIES:
            add(archive, f"server/{name}", (bin_dir / name).read_bytes(), 0o755)

    server = read_json(HERE / "server.json")
    package = {
        **server["packages"][0],
        "identifier": f"{RELEASES}/v{version}/{BUNDLE}",
        "fileSha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
    }
    server = {**server, "version": version, "packages": [package]}
    (out_dir / "server.json").write_bytes(to_json(server))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    build(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
