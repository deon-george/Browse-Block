# Module 1 — package the pinned QR decoder for offline Chrome scanning.
import argparse
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--archive", type=Path, help="Use a local html5-qrcode 2.3.8 npm archive")
args = parser.parse_args()
target = Path(__file__).resolve().parents[1] / "extension/vendor/html5-qrcode"
with tempfile.TemporaryDirectory() as tmp:
    archive = args.archive
    if archive is None:
        subprocess.run(["npm.cmd" if __import__("os").name == "nt" else "npm", "pack",
                        "html5-qrcode@2.3.8", "--ignore-scripts", "--pack-destination", tmp], check=True)
        archive = Path(tmp) / "html5-qrcode-2.3.8.tgz"
    with tarfile.open(archive) as package:
        metadata = json.load(package.extractfile("package/package.json"))
        if (metadata["name"], metadata["version"]) != ("html5-qrcode", "2.3.8"):
            raise ValueError("Expected html5-qrcode 2.3.8")
        bundle = package.extractfile("package/html5-qrcode.min.js").read()
        license_file = next(name for name in package.getnames() if name.lower() in
                            {"package/license", "package/license.md", "package/license.txt"})
        license_text = package.extractfile(license_file).read()
    target.mkdir(parents=True, exist_ok=True)
    (target / "LICENSE").write_bytes(license_text)
    (target / "html5-qrcode.min.js").write_bytes(bundle)
