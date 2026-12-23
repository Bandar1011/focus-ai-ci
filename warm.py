"""Optional macOS cache. Only ciphertext crosses the hosted runner boundary."""
import re
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import ci


def identity(root, secret):
    source = root / "worker/source"
    control = Path(json.loads((root / "execution.json").read_text())["control"])
    config = (control / "scripts/ci-config.json").read_bytes()
    xcode = json.loads(config)["xcode"]
    if not re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", xcode):
        raise ValueError("Invalid toolchain")
    version = subprocess.check_output([f"/Applications/Xcode_{xcode}.app/Contents/Developer/usr/bin/xcodebuild", "-version"])
    tree = subprocess.check_output(["git", "-C", str(source), "ls-tree", "-rz", "HEAD"])
    pins = [item for item in tree.split(b"\0") if item.partition(b"\t")[2].split(b"/")[-1] == b"Package.resolved"]
    if not pins:
        raise ValueError("Missing package lock")
    inputs = [b"dependencies-v1", os.uname().machine.encode(), version, config, *pins]
    return hmac.digest(secret, b"\0".join(inputs), "sha256").hex()


def transform(secret, tag, operation, source, destination):
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        key = Path(tmp) / "key"
        key.write_bytes(hmac.digest(secret, b"archive:" + tag.encode(), "sha256"))
        result = Path(tmp) / "result"
        subprocess.run(["/usr/bin/aea", operation, "-profile", "1", "-key", key,
                        "-t", "2", "-i", source, "-o", result], check=True, timeout=180,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        result.replace(destination)


def main(operation):
    ci.require_main()
    secret = bytes.fromhex(os.environ.pop("NATIVE_CACHE_KEY"))
    root = ci.private_root()
    if len(secret) != 32 or not ci.owned_workspace(root, ci.owner()):
        return
    receipt = json.loads((root / "evidence/receipt.json").read_text())
    if receipt["kind"] != "full":
        return
    meta = root / "cache.json"
    blob = root.parent / "dependencies.aea"
    if operation == "prepare":
        tag = identity(root, secret)
        repo = ci.GitHub(os.environ["CI_SOURCE_REPOSITORY"], os.environ.pop("CI_SOURCE_TOKEN"))
        ref = os.environ["CI_SOURCE_DEFAULT_REF"]
        writer = receipt["source_sha"] == receipt["control_sha"] == repo.api("GET", "git/ref/heads/" + ref)["object"]["sha"]
        ci.write_json(meta, dict(tag=tag, writer=writer))
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print("key=" + tag, file=output)
        return
    info = json.loads(meta.read_text())
    if operation == "restore":
        if blob.is_file():
            try:
                transform(secret, info["tag"], "decrypt", blob, root / "worker/dependencies.tar")
            finally:
                # Release the encrypted download before extraction and the native build.
                blob.unlink(missing_ok=True)
        elif info["writer"]:
            (root / "worker/save-dependencies").touch()
    elif operation == "save" and info["writer"] and receipt["status"] == "passed":
        archive = root / "evidence/worker/dependencies.tar"
        if archive.is_file():
            transform(secret, info["tag"], "encrypt", archive, blob)
            with open(os.environ["GITHUB_OUTPUT"], "a") as output:
                print("ready=true", file=output)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception:
        print("Dependency cache unavailable. Verification remains independent.")
