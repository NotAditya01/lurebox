"""Build a new input directory from a trusted, pinned Sprint B manifest."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

LIMIT = 32 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def download(url):
    with build_opener(NoRedirect).open(url, timeout=30) as response:
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("artifact too large")
    return data


def wheel_url(filename):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]*\.whl", filename):
        raise ValueError("invalid wheel basename")
    dist, version, _ = filename.split("-", 2)
    if not re.fullmatch(r"[0-9][A-Za-z0-9.+]*", version):
        raise ValueError("invalid wheel version")
    metadata = json.loads(download(f"https://pypi.org/pypi/{dist}/{version}/json"))
    url, = [item["url"] for item in metadata["urls"] if item["filename"] == filename]
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc != "files.pythonhosted.org"
            or not parsed.path.endswith("/" + filename) or parsed.query or parsed.fragment):
        raise ValueError("unexpected wheel URL")
    return url


def unpack(data, folder):
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for index, member in enumerate(archive):
            parts = member.name.split("/")
            if (index >= 10000 or parts[0] != "package" or
                    any(p in ("", ".", "..") or "\\" in p or ":" in p for p in parts)):
                raise ValueError("invalid archive path")
            if member.isdir():
                continue
            total += member.size
            if not member.isfile() or len(parts) < 2 or total > LIMIT:
                raise ValueError("invalid archive member")
            path = folder.joinpath(*parts[1:])
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)


def prepare(manifest, output):
    if output.exists():
        raise FileExistsError(output)
    raw = manifest.read_bytes()
    cases = json.loads(raw)
    if not isinstance(cases, list) or not cases:
        raise ValueError("expected manifest array")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root = Path(tmp) / "inputs"
        root.mkdir()
        for case in cases:
            name, version = case["name"], case["version"]
            if not re.fullmatch(r"[a-z][a-z0-9-]*", name) or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", version):
                raise ValueError("invalid package")
            folder = root / name
            folder.mkdir()
            npm = case["kind"] == "npm"
            if npm:
                if set(case["files"]) != {"package.tgz"}:
                    raise ValueError("expected one npm archive")
                dest = root / "_archives" / name
                dest.mkdir(parents=True)
            elif case["kind"] == "python" and case["files"]:
                dest = folder
            else:
                raise ValueError("invalid package type or empty file set")
            for filename, digest in case["files"].items():
                url = (f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
                       if npm else wheel_url(filename))
                data = download(url)
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError("SHA256 mismatch")
                (dest / filename).write_bytes(data)
                if npm:
                    unpack(data, folder)
        (root / "manifest.json").write_bytes(raw)
        root.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).resolve().parents[1]
                        / "benchmarks/sprint-b/manifest.json")
    args = parser.parse_args()
    prepare(args.manifest, args.output)
