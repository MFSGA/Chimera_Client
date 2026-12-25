"""Bump master on request and publish only the verified version commit."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tomllib

VERSION = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
SHA = r"[a-f0-9]{40}"
PACKAGES = Path("packages")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, data=None):
    return subprocess.check_output(args, input=data, text=True)


def git(*args):
    return run("git", *args).strip()


def api(endpoint, payload=None, method="POST"):
    args = ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{endpoint}"]
    if payload is None:
        return json.loads(run(*args))
    return json.loads(run(*args, "-X", method, "--input", "-", data=json.dumps(payload)))


def output(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        for key, value in values.items():
            require("\n" not in value and "\r" not in value, "invalid job output")
            print(f"{key}={value}", file=out)


def summary(message):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(message, file=out)


def semver(version):
    require(re.fullmatch(VERSION, version, re.ASCII), "expected X.Y.Z")
    return tuple(map(int, version.split(".")))


def bump(mode, current, tags):
    index = ["major", "minor", "patch"].index(mode)
    versions = [semver(t[1:]) for t in tags if re.fullmatch("v" + VERSION, t, re.ASCII)]
    result = list(max([semver(current), *versions]))
    result[index] += 1
    result[index + 1:] = [0] * (2 - index)
    return "v" + ".".join(map(str, result))


def source_file(sha, name):
    return run("git", "show", f"{sha}:{name}")


def workspace(sha):
    return tomllib.loads(source_file(sha, "Cargo.toml"))["workspace"]


def version_files(sha, tag):
    """Change only root workspace version and its path packages, not vendor/registry."""
    ws = workspace(sha)
    old, new = ws["package"]["version"], tag[1:]
    require(semver(new) > semver(old), "version must increase")
    inherited = set()
    for member in ws["members"]:
        package = tomllib.loads(source_file(sha, f"{member}/Cargo.toml"))["package"]
        if package["version"] == {"workspace": True}:
            inherited.add(package["name"])
    require("clash-rs" in inherited, "CLI must inherit workspace version")
    manifest, count = re.subn(
        r'(?m)(^\[workspace\.package\]\s*\nversion = ")' + re.escape(old) + '"',
        rf'\g<1>{new}"', source_file(sha, "Cargo.toml"),
    )
    require(count == 1, "unexpected workspace version layout")
    parts = source_file(sha, "Cargo.lock").split("[[package]]")
    remaining = inherited.copy()
    for i in range(1, len(parts)):
        item = tomllib.loads(parts[i])
        if "source" in item or item["name"] not in inherited:
            continue
        require(item["version"] == old, "workspace and lockfile disagree")
        remaining.remove(item["name"])
        parts[i] = parts[i].replace(f'version = "{old}"', f'version = "{new}"', 1)
        require(tomllib.loads(parts[i])["version"] == new, "lock update failed")
    require(not remaining, "missing workspace packages in Cargo.lock")
    return {"Cargo.toml": manifest, "Cargo.lock": "[[package]]".join(parts)}


def create_candidate(source, tag):
    """Append just the version bump, atomically rejecting a concurrent master change."""
    files = version_files(source, tag)
    request = {
        "query": """mutation($input: CreateCommitOnBranchInput!) {
            createCommitOnBranch(input: $input) { commit { oid } }
        }""",
        "variables": {"input": {
            "branch": {"repositoryNameWithOwner": os.environ["GITHUB_REPOSITORY"],
                       "branchName": "master"},
            "expectedHeadOid": source,
            "message": {"headline": f"chore(release): bump version to {tag}"},
            "fileChanges": {"additions": [
                {"path": name, "contents": base64.b64encode(data.encode()).decode()}
                for name, data in files.items()
            ]},
        }},
    }
    reply = json.loads(run("gh", "api", "graphql", "--input", "-", data=json.dumps(request)))
    require(not reply.get("errors"), "failed to commit the version bump on master")
    sha = reply["data"]["createCommitOnBranch"]["commit"]["oid"]
    require(re.fullmatch(SHA, sha) and sha != source, "unexpected version commit")
    return sha


def releases():
    page = 1
    while True:
        batch = api(f"releases?per_page=100&page={page}")
        yield from batch
        if len(batch) < 100:
            break
        page += 1


def baseline(tag):
    records = list(releases())
    previous = max((r["tag_name"] for r in records if not r["draft"] and not r["prerelease"]
                    and re.fullmatch("v" + VERSION, r["tag_name"])), key=lambda t: semver(t[1:]))
    require(semver(tag[1:]) > semver(previous[1:]), "already released or older version")
    matches = [r for r in records if r["tag_name"] == tag]
    require(len(matches) <= 1 and all(r["draft"] for r in matches), "release already exists")
    return previous, matches[0] if matches else None


def prepare():
    mode, source = os.environ["RELEASE_MODE"], os.environ["GITHUB_SHA"]
    require(mode in ("patch", "minor", "major"), "select patch, minor or major")
    require(re.fullmatch(SHA, source) and git("rev-parse", "HEAD") == source,
            "expected the dispatched master commit")
    current = workspace(source)["package"]["version"]
    tag = bump(mode, current, git("tag", "--list", "v*").splitlines())
    previous, draft = baseline(tag)
    require(not draft, "release draft already exists; retry the original failed jobs")
    targets = json.loads(Path("ci/compile-targets.json").read_text())
    require(len({t["target"] for t in targets}) == len(targets) == 12, "invalid target set")
    sha = create_candidate(source, tag)
    output(tag=tag, sha=sha, previous=previous, matrix=json.dumps(targets, separators=(",", ":")))
    summary(f"## {tag}\n\nVersion commit [`{sha}`](https://github.com/"
            f"{os.environ['GITHUB_REPOSITORY']}/commit/{sha}) on master.\n")


def digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def inventory():
    files = {}
    for path in PACKAGES.iterdir():
        require(path.is_file() and not path.is_symlink(), "invalid release file")
        files[path.name] = digest(path)
    require(len(files) == 15, "expected exactly 15 release assets")
    checksum = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    return files, checksum


def check_macos(path, tag, sha, target):
    root = path.name.removesuffix(".tar.gz")
    with tarfile.open(path, "r:gz") as archive:
        files = [item for item in archive if not item.isdir()]
        names = {f"{root}/{n}" for n in ("clash-rs", "README.md", "BUILD-INFO", "LICENSE")}
        require(len(files) == len(names) and {f.name for f in files} == names
                and all(f.isfile() and f.size > 0 for f in files), "unexpected macOS archive")
        info = archive.extractfile(f"{root}/BUILD-INFO").read().decode().splitlines()
        require(info[:4] == [f"Version: {tag[1:]}", f"Target: {target}",
                            f"Git ref: refs/tags/{tag}", f"Git SHA: {sha}"],
                "macOS provenance mismatch")
        require(archive.getmember(f"{root}/clash-rs").mode & 0o111, "missing executable bit")


def verify(tag, sha):
    targets = json.loads(Path("ci/compile-targets.json").read_text())
    paths = {f"binary-{sha}-{t['target']}": t for t in targets}
    require(len(paths) == 12 and {p.name for p in Path("binaries").iterdir()} == set(paths),
            "missing, unexpected or stale platform artifact")
    PACKAGES.mkdir()
    sums = []
    for folder, item in sorted(paths.items()):
        target = item["target"]
        macos = target.endswith("-apple-darwin")
        name = (f"chimera-client-{tag[1:]}-{target}.tar.gz" if macos
                else "clash_chimera-" + target + item.get("postfix", ""))
        directory = Path("binaries", folder)
        path = directory / name
        require(list(directory.iterdir()) == [path] and path.is_file()
                and not path.is_symlink() and path.stat().st_size > 0, f"invalid {name}")
        if macos:
            check_macos(path, tag, sha, target)
        sums.append(f"{digest(path)[7:]}  {name}\n")
        shutil.copyfile(path, PACKAGES / name)
    # The separate smoke job checks this exact version on the Linux artifact.
    (PACKAGES / "version.txt").write_text(f"clash-rs {tag[1:]}\n")
    (PACKAGES / "sha256sums.txt").write_text("".join(sorted(sums)))
    require(git("-C", "source", "rev-parse", "HEAD") == sha, "license source mismatch")
    shutil.copyfile("source/LICENSE", PACKAGES / "LICENSE")
    _, checksum = inventory()
    output(digest=checksum)
    summary(f"## {tag} · 12 platforms verified\n\nCommit `{sha}`, inventory `{checksum}`.")


def check_ref(record, name, sha):
    require(record["ref"] == "refs/" + name and record["object"]["type"] == "commit"
            and record["object"]["sha"] == sha, f"missing or changed {name}")


def ensure_tag(tag, sha):
    """Create a lightweight tag, or reuse the identical one on a failed-job retry."""
    name = "tags/" + tag
    refs = api("git/matching-refs/" + name)
    record = next((r for r in refs if r["ref"] == "refs/" + name), None)
    if not record:
        record = api("git/refs", dict(ref="refs/" + name, sha=sha))
    check_ref(record, name, sha)


def missing_assets(release, files):
    uploaded = set()
    for asset in release["assets"]:
        name = asset["name"]
        require(name in files and name not in uploaded and asset["state"] == "uploaded"
                and asset["digest"] == files[name], "conflicting or incomplete remote asset")
        uploaded.add(name)
    return sorted(files.keys() - uploaded)


def check_draft(record, tag, marker, files):
    require(record["draft"] and record["tag_name"] == tag and not record["prerelease"]
            and marker in (record.get("body") or ""), "unrelated or changed draft")
    return missing_assets(record, files)


def publish(tag, sha):
    previous, draft = baseline(tag)
    require(previous == os.environ["PREVIOUS_TAG"], "stable release changed during build")
    files, checksum = inventory()
    require(checksum == os.environ["PACKAGE_DIGEST"], "package inventory changed")
    check_ref(api("git/ref/heads/master"), "heads/master", sha)
    require(workspace(sha)["package"]["version"] == tag[1:], "Cargo version mismatch")
    marker = f"<!-- chimera-release {sha} {checksum} -->"
    if draft:
        check_draft(draft, tag, marker, files)
    ensure_tag(tag, sha)
    if not draft:
        changes = git("log", "--no-merges", "--format=- %s (%h)", f"{previous}..{sha}")
        draft = api("releases", dict(tag_name=tag, target_commitish=sha, draft=True,
                                    prerelease=False, name=f"Chimera Client {tag}",
                                    body=f"## Changes since {previous}\n\n{changes}\n\n{marker}"))
    endpoint = f"releases/{draft['id']}"
    pending = check_draft(draft, tag, marker, files)
    if pending:
        run("gh", "release", "upload", tag, *(str(PACKAGES / n) for n in pending),
            "--repo", os.environ["GITHUB_REPOSITORY"])
    latest, current = baseline(tag)
    require(latest == previous and current and current["id"] == draft["id"]
            and not check_draft(current, tag, marker, files), "draft changed or incomplete")
    check_ref(api("git/ref/heads/master"), "heads/master", sha)
    check_ref(api("git/ref/tags/" + tag), "tags/" + tag, sha)
    # Re-read the specific draft immediately before changing its visibility.
    require(not check_draft(api(endpoint), tag, marker, files), "draft incomplete")
    result = api(endpoint, {"draft": False}, method="PATCH")
    require(not result["draft"] and not result["prerelease"] and result["tag_name"] == tag
            and not missing_assets(result, files), "check published release")
    summary(f"Published [{tag}]({result['html_url']}) at `{sha}` with 15 checked assets.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "verify", "publish"])
    command = parser.parse_args().command
    if command == "prepare":
        prepare()
    else:
        tag, sha = os.environ["RELEASE_TAG"], os.environ["RELEASE_SHA"]
        require(re.fullmatch("v" + VERSION, tag, re.ASCII) and re.fullmatch(SHA, sha),
                "invalid release identity")
        {"verify": verify, "publish": publish}[command](tag, sha)
