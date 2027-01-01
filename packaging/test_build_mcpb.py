"""Tests for build_mcpb.py. Run: python3 -m unittest discover -s packaging"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BINARIES = (
    "mcp-flowsentinel-darwin-amd64",
    "mcp-flowsentinel-darwin-arm64",
    "mcp-flowsentinel-linux-amd64",
    "mcp-flowsentinel-linux-arm64",
    "mcp-flowsentinel-windows-amd64.exe",
)


def build(tmp, version="v1.2.3", binaries=BINARIES):
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    for name in binaries:
        (bin_dir / name).write_bytes(f'#!/bin/sh\necho {name} "$@"\n'.encode())
    return subprocess.run(
        [sys.executable, str(HERE / "build_mcpb.py"), version, str(bin_dir), str(tmp / "out")],
        capture_output=True,
        text=True,
    )


class BuildMCPBTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def bundle(self):
        result = build(self.tmp)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.tmp / "out" / "mcp-flowsentinel-bundle.mcpb"

    def test_bundle_holds_every_binary_as_executable(self):
        with zipfile.ZipFile(self.bundle()) as archive:
            for name in (*BINARIES, "launch.sh"):
                mode = archive.getinfo(f"server/{name}").external_attr >> 16
                self.assertEqual(mode & 0o111, 0o111, name)
            manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual(manifest["version"], "1.2.3")
            self.assertIn(manifest["icon"], archive.namelist())
            self.assertIn(manifest["server"]["entry_point"], archive.namelist())

    def test_server_json_matches_bundle(self):
        digest = hashlib.sha256(self.bundle().read_bytes()).hexdigest()
        server = json.loads((self.tmp / "out" / "server.json").read_text("utf-8"))
        self.assertEqual(server["version"], "1.2.3")
        self.assertLessEqual(len(server["description"]), 100)
        package = server["packages"][0]
        self.assertEqual(package["fileSha256"], digest)
        self.assertEqual(
            package["identifier"],
            "https://github.com/ClementG91/MCP-FlowSentinel/releases/download/"
            "v1.2.3/mcp-flowsentinel-bundle.mcpb",
        )

    def test_missing_binary_fails(self):
        result = build(self.tmp, binaries=BINARIES[:-1])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("windows-amd64", result.stderr)

    def test_invalid_version_fails(self):
        self.assertNotEqual(build(self.tmp, version="latest").returncode, 0)

    @unittest.skipIf(os.name == "nt", "the launcher only runs on Linux and macOS")
    def test_launcher_picks_the_platform_binary(self):
        with zipfile.ZipFile(self.bundle()) as archive:
            archive.extractall(self.tmp / "installed")
        fake = self.tmp / "fake"
        fake.mkdir()
        cases = {
            ("Linux", "x86_64"): "linux-amd64",
            ("Linux", "aarch64"): "linux-arm64",
            ("Darwin", "x86_64"): "darwin-amd64",
            ("Darwin", "arm64"): "darwin-arm64",
        }
        for (system, machine), suffix in cases.items():
            uname = fake / "uname"
            uname.write_text(f'#!/bin/sh\n[ "$1" = -s ] && echo {system} || echo {machine}\n')
            uname.chmod(0o755)
            result = subprocess.run(
                ["/bin/sh", str(self.tmp / "installed" / "server" / "launch.sh"), "--version"],
                env={"PATH": f"{fake}:/usr/bin:/bin"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.stdout.strip(), f"mcp-flowsentinel-{suffix} --version", result.stderr)


if __name__ == "__main__":
    unittest.main()
