"""Manual stable releases. Run the trusted master copy, never a candidate's scripts."""

import argparse
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

VERSION = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
SHA = r"[a-f0-9]{40}"
PACKAGES = Path("packages")

# Owner-accepted unsigned history on master. No other reason, candidate tip or
# later stable baseline can use this exception.
UNSIGNED_HISTORY = frozenset({
    "15e9d6515ce53d8da7f7a32b40821b1bb68ade8b",  # v0.30.0 version bump
    "19e301a3c551264389fb5330ed05c8c9989204e7",  # Actions updates, #161
})


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, data=None, env=None):
    return subprocess.check_output(args, input=data, text=True, env=env)


def git(*args, **kw):
    return run("git", *args, **kw).strip()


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


@contextlib.contextmanager
def signing():
    """Never write signing material to the checkout, command line or job outputs."""
    fingerprint = os.environ["RELEASE_GPG_FINGERPRINT"]
    email = os.environ["RELEASE_EMAIL"]
    require(re.fullmatch(r"[A-Fa-f0-9]{40}", fingerprint), "set RELEASE_GPG_FINGERPRINT")
    require(re.fullmatch(r"[^<>\s]+@[^<>\s]+", email), "set RELEASE_EMAIL")
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, GNUPGHOME=tmp, TZ="UTC", GIT_AUTHOR_NAME="Chimera Release",
                   GIT_COMMITTER_NAME="Chimera Release", GIT_AUTHOR_EMAIL=email,
                   GIT_COMMITTER_EMAIL=email, GIT_INDEX_FILE=f"{tmp}/index")
        key = env.pop("RELEASE_GPG_KEY")
        password = env.pop("RELEASE_GPG_PASSPHRASE")
        require(key, "missing release signing key")
        wrapper = Path(tmp, "gpg-loopback")
        wrapper.write_text('#!/bin/sh\nexec gpg --batch --pinentry-mode loopback '
                           '--passphrase-file "$GNUPGHOME/password" "$@"\n')
        wrapper.chmod(0o700)
        Path(tmp, "password").write_text(password + "\n")
        try:
            run("gpg", "--batch", "--import", data=key, env=env)
            yield ["-c", f"gpg.program={wrapper}", "-c", f"user.signingkey={fingerprint}",
                   "-c", "gpg.format=openpgp"], env
        finally:
            subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, check=False)


def create_candidate(source, tag):
    """Sign a detached commit. Upload objects without creating any branch or tag."""
    files = version_files(source, tag)
    message = f"chore(release): prepare for {tag}\n"
    with signing() as (config, env):
        git("read-tree", source, env=env)
        for name, contents in files.items():
            blob = git("hash-object", "-w", "--stdin", data=contents, env=env)
            git("update-index", "--cacheinfo", f"100644,{blob},{name}", env=env)
        tree = git("write-tree", env=env)
        sha = git(*config, "commit-tree", "-S", tree, "-p", source, data=message, env=env)
        git(*config, "verify-commit", sha, env=env)
        git(*config, "log", "-1", "--show-signature", sha, env=env)
        require(git(*config, "show", "-s", "--format=%G?", sha, env=env) in ("U", "G"),
                "invalid local signature")
    raw = run("git", "cat-file", "commit", sha)
    signature = raw.split("\ngpgsig ", 1)[1].split("\n\n", 1)[0].replace("\n ", "\n")
    date = datetime.datetime.fromtimestamp(int(git("show", "-s", "--format=%ct", sha)),
                                           datetime.timezone.utc)
    identity = dict(name="Chimera Release", email=os.environ["RELEASE_EMAIL"],
                    date=date.strftime("%Y-%m-%dT%H:%M:%SZ"))
    remote = api("git/trees", {
        "base_tree": git("rev-parse", source + "^{tree}"),
        "tree": [dict(path=n, mode="100644", type="blob", content=c) for n, c in files.items()],
    })
    require(remote["sha"] == tree, "GitHub tree mismatch")
    remote = api("git/commits", dict(tree=tree, parents=[source], message=message,
                                    signature=signature, author=identity, committer=identity))
    require(remote["sha"] == sha and remote["verification"]["verified"] is True,
            "GitHub did not verify the exact signed candidate")
    return sha


def verified_range(previous, sha):
    commits = git("rev-list", "--reverse", f"{previous}..{sha}").splitlines()
    require(commits and sha in commits, "no new commits since last stable release")
    accepted = []
    for commit in commits:
        record = api("git/commits/" + commit)
        require(record["sha"] == commit, f"GitHub returned a different commit for {commit}")
        verification = record["verification"]
        if (previous == "v0.29.2" and commit != sha and commit in UNSIGNED_HISTORY
                and verification.get("verified") is False
                and verification.get("reason") == "unsigned"):
            accepted.append(commit)
            print(f"::notice::Accepted historical unsigned commit {commit}")
            continue
        require(verification["verified"] is True,
                f"GitHub signature missing or unverified for {commit}")
    print(f"Verified {len(commits) - len(accepted)} commits since {previous}, "
          f"{len(accepted)} unsigned historical exceptions")


def signed_object(obj_id, tag, sha):
    """Validate a locally signed annotated tag before creating any public ref."""
    require(re.fullmatch(SHA, obj_id), "expected full tag object SHA")
    obj = api("git/tags/" + obj_id)
    require(obj["sha"] == obj_id and obj["tag"] == tag and obj["object"]["type"] == "commit"
            and obj["object"]["sha"] == sha and obj["verification"]["verified"] is True,
            f"unverified or conflicting tag {tag}")
    return obj_id


def tag_object(tag, sha):
    ref = api(f"git/ref/tags/{tag}")["object"]
    require(ref["type"] == "tag", "expected an annotated tag")
    return signed_object(ref["sha"], tag, sha)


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
    mode, source = os.environ["RELEASE_MODE"], os.environ["RELEASE_SOURCE"]
    tags = git("tag", "--list", "v*").splitlines()
    if mode == "local":
        obj_id, source = source, os.environ["GITHUB_SHA"]
    if not source and mode != "existing":
        source = os.environ["GITHUB_SHA"]
    require(re.fullmatch(SHA, source) or re.fullmatch("v" + VERSION, source, re.ASCII),
            "supply an exact signed tag or a full SHA")
    ref = "refs/tags/" + source if source.startswith("v") else source
    sha = git("rev-parse", "--verify", ref + "^{commit}")
    require(sha == source or source.startswith("v"), "unexpected source SHA")
    current = workspace(sha)["package"]["version"]
    semver(current)
    obj = ""
    if mode == "local":
        tag = "v" + current
        obj = signed_object(obj_id, tag, sha)
        if tag in tags:
            require(tag_object(tag, sha) == obj, "signed tag object changed")
    elif mode == "existing":
        tag = "v" + current
        require(tag in tags and source in (sha, tag), "signed tag and Cargo version must match")
        obj = tag_object(tag, sha)
    else:
        require(os.environ["GITHUB_RUN_ATTEMPT"] == "1",
                "do not recalculate a version on rerun; start a new dispatch")
        if source.startswith("v"):
            require(source == "v" + current, "base version mismatch")
            tag_object(source, sha)
        else:
            git("merge-base", "--is-ancestor", sha, os.environ["GITHUB_SHA"])
        tag = bump(mode, current, tags)
    previous, draft = baseline(tag)
    require(not draft or mode == "existing", "resume the existing signed tag instead")
    if mode in ("local", "existing") or sha != git("rev-parse", f"{previous}^{{commit}}"):
        verified_range(previous, sha)
    else:
        base = api("git/commits/" + sha)
        require(base["sha"] == sha and base["verification"]["verified"] is True, "unverified base")
    if mode not in ("existing", "local"):
        sha = create_candidate(sha, tag)
    targets = json.loads(Path("ci/compile-targets.json").read_text())
    require(len({t["target"] for t in targets}) == len(targets) == 12, "invalid target set")
    output(tag=tag, sha=sha, tag_object=obj, previous=previous,
           matrix=json.dumps(targets, separators=(",", ":")))
    summary(f"## {tag}\n\nCandidate [`{sha}`](https://github.com/"
            f"{os.environ['GITHUB_REPOSITORY']}/commit/{sha}) from {source}.\n")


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
    summary(f"## {tag} · 12 platforms verified\n\nReview the final commit and checks. "
            f"To approve, enter the following deployment comment for environment "
            f"`release` after independent review:\n\n`{tag} {sha} {checksum}`")


def approved(reviews, tag, sha, checksum):
    return any(r["state"].lower() == "approved" and r["user"]["type"] == "User"
               and any(e["name"] == "release" for e in r["environments"])
               and (r.get("comment") or "").strip() == f"{tag} {sha} {checksum}" for r in reviews)


def ensure_tag(tag, sha, expected):
    ref = f"refs/tags/{tag}"
    local = os.environ.get("RELEASE_MODE") == "local"
    if local:
        require(sha == os.environ["GITHUB_SHA"], "local tag must target the workflow revision")
        signed_object(expected, tag, sha)
    if git("ls-remote", "--refs", "origin", ref):
        actual = tag_object(tag, sha)
        require(not expected or expected == actual, "signed tag object changed")
        return actual
    if local:
        api("git/refs", dict(ref=ref, sha=expected))
        require(tag_object(tag, sha) == expected, "remote tag object mismatch")
        return expected
    require(not expected, "existing tag disappeared")
    with signing() as (config, env):
        git(*config, "tag", "-s", tag, "-m", f"Chimera Client {tag}", sha, env=env)
        git(*config, "verify-tag", tag, env=env)
    require(git("rev-parse", ref + "^{commit}") == sha, "wrong tag target")
    git("push", "--no-follow-tags", "--recurse-submodules=no", "origin", f"{ref}:{ref}")
    obj = git("rev-parse", ref)
    require(tag_object(tag, sha) == obj, "remote signature mismatch")
    return obj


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
    reviews = api(f"actions/runs/{os.environ['GITHUB_RUN_ID']}/approvals")
    require(approved(reviews, tag, sha, checksum),
            f"expected release environment approval: {tag} {sha} {checksum}")
    # The workflow ref is master. The signed release commit may not be on any branch.
    git("fetch", "--no-tags", "origin", sha)
    require(workspace(sha)["package"]["version"] == tag[1:], "Cargo version mismatch")
    verified_range(previous, sha)
    marker = f"<!-- chimera-release {sha} {checksum} -->"
    if draft:
        check_draft(draft, tag, marker, files)
    obj = ensure_tag(tag, sha, os.environ["TAG_OBJECT"])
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
    require(tag_object(tag, sha) == obj, "tag changed before publication")
    latest, current = baseline(tag)
    require(latest == previous and current and current["id"] == draft["id"]
            and not check_draft(current, tag, marker, files), "draft changed or incomplete")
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
