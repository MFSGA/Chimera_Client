"""Offline tests. No remote writes, dispatches, real signing keys or network."""
import base64
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import manual_release as r

TAG, SHA = "v1.2.3", "a" * 40
MATRIX = Path(__file__).with_name("compile-targets.json").read_bytes()


class ReleaseTests(unittest.TestCase):
    def test_distant_tag_and_vendor(self):
        tags = ["latest", "v0.30.1", "v0.9.9", "v1.0.0-beta.1"]
        self.assertEqual([r.bump(m, "0.30.0", tags) for m in ("patch", "minor", "major")],
                         ["v0.30.2", "v0.31.0", "v1.0.0"])
        updated = r.version_files("HEAD", "v99.0.1")
        old = r.tomllib.loads(r.source_file("HEAD", "Cargo.lock"))["package"]
        new = r.tomllib.loads(updated["Cargo.lock"])["package"]
        self.assertEqual(len(new), len(old))
        for before, after in zip(old, new):
            if "source" in before or before["name"] in {"boring-noise", "sock2proc"}:
                self.assertEqual(before, after)
            else:
                self.assertEqual(after, {**before, "version": "99.0.1"})

    def test_prepare_pins_master_and_emits_one_version(self):
        with patch.dict(os.environ, RELEASE_MODE="patch", GITHUB_SHA=SHA,
                        GITHUB_REPOSITORY="org/repo"), \
                patch.object(r, "git", side_effect=[SHA, "v1.2.2"]), \
                patch.object(r, "workspace", return_value={"package": {"version": "1.2.2"}}), \
                patch.object(r, "baseline", return_value=("v1.2.2", None)), \
                patch.object(r, "create_candidate", return_value="b" * 40) as create, \
                patch.object(r, "summary"), patch.object(r, "output") as emit:
            r.prepare()
            create.assert_called_once_with(SHA, TAG)
            self.assertEqual(emit.call_args.kwargs, dict(
                sha="b" * 40, tag=TAG, previous="v1.2.2",
                matrix=json.dumps(json.loads(MATRIX), separators=(",", ":"))))

    def test_unknown_inputs_do_not_write(self):
        for mode in ("existing", "local", "direct", "", "minor\n", "0.31.0"):
            with self.subTest(mode=mode), patch.dict(os.environ, RELEASE_MODE=mode,
                    GITHUB_SHA=SHA), patch.object(r, "create_candidate") as create:
                with self.assertRaises(ValueError):
                    r.prepare()
                create.assert_not_called()

    def test_wrong_checkout_never_bumps(self):
        with patch.dict(os.environ, RELEASE_MODE="minor", GITHUB_SHA=SHA), \
                patch.object(r, "git", return_value="e" * 40), \
                patch.object(r, "create_candidate") as create:
            with self.assertRaisesRegex(ValueError, "dispatched"):
                r.prepare()
            create.assert_not_called()

    def test_commit_is_bound_to_dispatch_head_and_both_manifests(self):
        files = {"Cargo.toml": "manifest", "Cargo.lock": "lock"}
        reply = {"data": {"createCommitOnBranch": {"commit": {"oid": SHA}}}}
        with patch.dict(os.environ, GITHUB_REPOSITORY="org/repo"), \
                patch.object(r, "version_files", return_value=files), \
                patch.object(r, "run", return_value=json.dumps(reply)) as run:
            parent = "b" * 40
            self.assertEqual(r.create_candidate(parent, TAG), SHA)
        self.assertEqual(run.call_args.args, ("gh", "api", "graphql", "--input", "-"))
        request = json.loads(run.call_args.kwargs["data"])["variables"]["input"]
        self.assertEqual(request["branch"], dict(repositoryNameWithOwner="org/repo", branchName="master"))
        self.assertEqual(request["expectedHeadOid"], parent)
        self.assertEqual({entry["path"]: base64.b64decode(entry["contents"]).decode()
                          for entry in request["fileChanges"]["additions"]}, files)

    def test_ambiguous_commit_response_stops(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY="org/repo"), \
                patch.object(r, "version_files", return_value={}), \
                patch.object(r, "run", return_value='{"errors":[{"message":"stale branch"}]}'):
            with self.assertRaises(ValueError):
                r.create_candidate(SHA, TAG)

    def test_tag_creation_does_not_overwrite_or_match_prefixes(self):
        ref = "refs/tags/" + TAG
        expected = dict(ref=ref, object=dict(type="commit", sha=SHA))
        with patch.object(r, "api", side_effect=[[dict(ref=ref+"0")], expected]) as api:
            r.ensure_tag(TAG, SHA)
            self.assertEqual(api.call_args.args, ("git/refs", dict(ref=ref, sha=SHA)))
        with patch.object(r, "api", return_value=[expected]) as api:
            r.ensure_tag(TAG, SHA)
            api.assert_called_once()
        for obj in (dict(type="tag", sha=SHA), dict(type="commit", sha="b" * 40)):
            with patch.object(r, "api", return_value=[dict(ref=ref, object=obj)]) as api:
                with self.assertRaises(ValueError):
                    r.ensure_tag(TAG, SHA)
                api.assert_called_once()

    def test_no_overwriting_published_version(self):
        with patch.object(r, "releases", return_value=[dict(tag_name=TAG, draft=False,
                                                           prerelease=False)]):
            with self.assertRaises(ValueError):
                r.baseline(TAG)

    def test_resume_draft_only_when_existing_digests_match(self):
        files = {"one": "sha256:a", "two": "sha256:b"}
        ok = dict(name="one", digest=files["one"], state="uploaded")
        self.assertEqual(r.missing_assets(dict(assets=[ok]), files), ["two"])
        for asset in (dict(ok, digest="bad"), dict(ok, state="starter"), dict(ok, name="other")):
            with self.assertRaises(ValueError):
                r.missing_assets(dict(assets=[asset]), files)


class PublishTests(unittest.TestCase):
    """Simulate the master branch, tag and draft without network access."""

    def setUp(self):
        self.files = {"one": "sha256:a", "two": "sha256:b"}
        self.draft = None
        self.events = []
        self.master = self.tag_target = SHA
        self.bad_digest = False
        self.env = patch.dict(os.environ, PACKAGE_DIGEST="digest", PREVIOUS_TAG="v1.2.2",
                              GITHUB_REPOSITORY="org/repo")
        self.env.start()
        self.addCleanup(self.env.stop)
        for name, fn in (
                ("api", self.api), ("run", self.upload), ("git", lambda *a: "changes"),
                ("inventory", lambda: (self.files, "digest")),
                ("workspace", lambda *_: {"package": {"version": "1.2.3"}}),
                ("summary", lambda *_: None), ("ensure_tag", lambda *a: None)):
            mock = patch.object(r, name, fn)
            mock.start()
            self.addCleanup(mock.stop)

    def api(self, path, payload=None, method="POST"):
        if path.startswith("releases?"):
            previous = dict(tag_name="v1.2.2", draft=False, prerelease=False)
            return [previous] + ([self.draft] if self.draft else [])
        if path in ("git/ref/heads/master", "git/ref/tags/" + TAG):
            sha = self.master if path.endswith("master") else self.tag_target
            return dict(ref=path.replace("git/ref/", "refs/"), object=dict(type="commit", sha=sha))
        if path == "releases":
            self.assertTrue(payload["draft"])
            self.events.append("draft")
            self.draft = dict(payload, assets=[], id=999, html_url="https://example.invalid")
        else:
            self.assertEqual(path, "releases/999")
            if method == "PATCH":
                self.assertEqual(payload, {"draft": False})
                self.events.append("public")
                self.draft.update(payload)
        return self.draft

    def upload(self, *args):
        self.assertEqual(args[:4], ("gh", "release", "upload", TAG))
        names = [Path(arg).name for arg in args[4:-2]]
        self.events.append(names)
        for name in names:
            digest = "bad" if self.bad_digest else self.files[name]
            self.draft["assets"].append(dict(name=name, digest=digest, state="uploaded"))

    def test_draft_before_public(self):
        r.publish(TAG, SHA)
        self.assertEqual(self.events, ["draft", ["one", "two"], "public"])

    def test_retry_only_missing_assets(self):
        self.draft = dict(tag_name=TAG, draft=True, prerelease=False, id=999,
                          html_url="https://example.invalid",
                          body=f"<!-- chimera-release {SHA} digest -->",
                          assets=[dict(name="one", state="uploaded", digest=self.files["one"])])
        r.publish(TAG, SHA)
        self.assertEqual(self.events, [["two"], "public"])

    def test_master_moved_before_tagging(self):
        self.master = "b" * 40
        with patch.object(r, "ensure_tag") as tag, self.assertRaisesRegex(ValueError, "master"):
            r.publish(TAG, SHA)
        tag.assert_not_called()
        self.assertEqual(self.events, [])

    def test_new_stable_release_blocks_publication(self):
        with patch.dict(os.environ, PREVIOUS_TAG="v1.2.1"), \
                patch.object(r, "ensure_tag") as tag, self.assertRaisesRegex(ValueError, "stable"):
            r.publish(TAG, SHA)
        tag.assert_not_called()

    def test_master_moved_during_upload(self):
        def upload(*args):
            self.upload(*args)
            self.master = "d" * 40
        with patch.object(r, "run", upload), self.assertRaisesRegex(ValueError, "master"):
            r.publish(TAG, SHA)
        self.assertTrue(self.draft["draft"])

    def test_tag_changed_during_upload(self):
        self.tag_target = "c" * 40
        with self.assertRaisesRegex(ValueError, "tag"):
            r.publish(TAG, SHA)
        self.assertTrue(self.draft["draft"])

    def test_changed_digest_blocks_tag(self):
        with patch.dict(os.environ, PACKAGE_DIGEST="tampered"), \
                patch.object(r, "ensure_tag") as tag, self.assertRaisesRegex(ValueError, "inventory"):
            r.publish(TAG, SHA)
        tag.assert_not_called()

    def test_last_read_sees_changed_assets_before_publish(self):
        def changed(path, *args, **kwargs):
            data = self.api(path, *args, **kwargs)
            if path.startswith("releases?") and self.draft:
                self.draft["assets"][0]["digest"] = "changed"
            return data
        with patch.object(r, "api", changed), self.assertRaises(ValueError):
            r.publish(TAG, SHA)
        self.assertNotIn("public", self.events)
        self.assertTrue(self.draft["draft"])

    def test_bad_uploaded_digest_stays_draft(self):
        self.bad_digest = True
        with self.assertRaisesRegex(ValueError, "remote asset"):
            r.publish(TAG, SHA)
        self.assertTrue(self.draft["draft"])
        self.assertNotIn("public", self.events)


class PackageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        Path("ci").mkdir()
        Path("ci/compile-targets.json").write_bytes(MATRIX)
        Path("source").mkdir()
        Path("source/LICENSE").write_text("fixture")
        for item in json.loads(MATRIX):
            target = item["target"]
            directory = Path(f"binaries/binary-{SHA}-{target}")
            directory.mkdir(parents=True)
            if target.endswith("-apple-darwin"):
                self.archive(directory, target, SHA)
            else:
                path = directory / ("clash_chimera-" + target + item.get("postfix", ""))
                path.write_text("#!/bin/sh\necho 'clash-rs 1.2.3'\n")

    def archive(self, folder, target, sha):
        root = f"chimera-client-1.2.3-{target}"
        with tarfile.open(folder / (root + ".tar.gz"), "w:gz") as tar:
            for name in ("clash-rs", "BUILD-INFO", "README.md", "LICENSE"):
                entry = tarfile.TarInfo(f"{root}/{name}")
                data = (f"Version: 1.2.3\nTarget: {target}\nGit ref: refs/tags/{TAG}\n"
                        f"Git SHA: {sha}\n").encode()
                entry.mode, entry.size = 0o755, len(data)
                tar.addfile(entry, io.BytesIO(data))

    def test_twelve_targets_and_binding(self):
        with patch.object(r, "git", return_value=SHA), patch.object(r, "summary"), \
                patch.object(r, "output") as emit:
            r.verify(TAG, SHA)
        files, checksum = r.inventory()
        emit.assert_called_once_with(digest=checksum)
        self.assertEqual(len(files), 15)
        self.assertEqual(len(Path("packages/sha256sums.txt").read_text().splitlines()), 12)
        Path("packages/LICENSE").write_text("tampered")
        self.assertNotEqual(checksum, r.inventory()[1])

    def test_old_apple_build(self):
        target = "aarch64-apple-darwin"
        self.archive(Path(f"binaries/binary-{SHA}-{target}"), target, "stale")
        with self.assertRaisesRegex(ValueError, "provenance"):
            r.verify(TAG, SHA)

    def test_mixed_targets(self):
        next(Path("binaries").iterdir()).rename("binaries/binary-other")
        with self.assertRaisesRegex(ValueError, "stale"):
            r.verify(TAG, SHA)

    def test_unexpected_file(self):
        (next(Path("binaries").iterdir()) / "extra").write_text("unrelated")
        with self.assertRaisesRegex(ValueError, "invalid"):
            r.verify(TAG, SHA)


if __name__ == "__main__":
    unittest.main()
