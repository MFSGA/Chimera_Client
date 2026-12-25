"""Offline tests. No remote writes, dispatches, real signing keys or network."""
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

    def test_unsafe_input(self):
        for value in ["", "HEAD", "v1.01.3", "v1.2.3\n", "--all", "a" * 7, "v1.2.3^{}"]:
            with self.subTest(value=value), patch.dict(os.environ, RELEASE_MODE="existing",
                                                      RELEASE_SOURCE=value):
                with self.assertRaises(ValueError):
                    r.prepare()

    def test_signature_required_for_every_commit(self):
        def response(endpoint):
            sha = endpoint.split("/")[-1]
            return {"sha": sha, "verification": {"verified": sha == SHA}}
        with patch.object(r, "git", return_value=f"bad\n{SHA}"), patch.object(r, "api", response):
            with self.assertRaisesRegex(ValueError, "bad"):
                r.verified_range("v1.2.2", SHA)

    def test_history_exceptions_are_exact_and_exclude_tip(self):
        old = sorted(r.UNSIGNED_HISTORY)
        def records(endpoint):
            commit = endpoint.split("/")[-1]
            return dict(sha=commit, verification=dict(verified=commit == SHA,
                                                      reason="valid" if commit == SHA else "unsigned"))
        def check(chain, previous="v0.29.2", response=records):
            with patch.object(r, "git", return_value="\n".join(chain)), \
                    patch.object(r, "api", response):
                r.verified_range(previous, chain[-1])
        check(old + [SHA])
        for bad in (old, old + ["b" * 40, SHA], [SHA, old[0]]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check(bad)
        with self.assertRaises(ValueError):
            check(old + [SHA], previous="v0.31.0")
        for alternate in (dict(sha=SHA), dict(verification=dict(verified=False, reason="invalid")),
                          dict(verification=dict(verified=None, reason="unsigned"))):
            with self.subTest(alternate=alternate), self.assertRaises(ValueError):
                check(old + [SHA], response=lambda path: records(path) | alternate)

    def test_local_signed_candidate_uses_exact_master_and_no_signing_key(self):
        obj_id = "c" * 40
        def git(*args):
            return "" if args[0] == "tag" else SHA
        with patch.dict(os.environ, RELEASE_MODE="local", RELEASE_SOURCE=obj_id,
                        GITHUB_SHA=SHA, GITHUB_REPOSITORY="org/repo"), \
                patch.object(r, "git", git), patch.object(r, "workspace", return_value={
                    "package": {"version": TAG[1:]}}), \
                patch.object(r, "baseline", return_value=("v1.2.2", None)), \
                patch.object(r, "verified_range") as verify, \
                patch.object(r, "signed_object", return_value=obj_id) as signed, \
                patch.object(r, "create_candidate") as create, patch.object(r, "summary"), \
                patch.object(r, "output") as emit:
            r.prepare()
            signed.assert_called_once_with(obj_id, TAG, SHA)
            verify.assert_called_once_with("v1.2.2", SHA)
            create.assert_not_called()
            self.assertEqual(emit.call_args.kwargs["tag_object"], obj_id)
            self.assertEqual(emit.call_args.kwargs["sha"], SHA)

    def test_publish_locally_signed_tag_only_after_validation(self):
        obj_id = "c" * 40
        record = dict(sha=obj_id, tag=TAG, object=dict(type="commit", sha=SHA),
                      verification=dict(verified=True))
        ref = dict(object=dict(type="tag", sha=obj_id))
        with patch.dict(os.environ, RELEASE_MODE="local", GITHUB_SHA=SHA), \
                patch.object(r, "git", return_value=""), \
                patch.object(r, "api", side_effect=[record, {}, ref, record]) as api, \
                patch.object(r, "signing") as signing:
            self.assertEqual(r.ensure_tag(TAG, SHA, obj_id), obj_id)
            self.assertEqual(api.call_args_list[1].args,
                             ("git/refs", {"ref": "refs/tags/" + TAG, "sha": obj_id}))
            signing.assert_not_called()
        for wrong in (dict(sha="d" * 40), dict(tag="v0.0.1"), dict(verification=dict(verified=False)),
                      dict(object=dict(type="tree", sha=SHA)), dict(object=dict(type="commit", sha="d" * 40))):
            with self.subTest(wrong=wrong), patch.dict(os.environ, RELEASE_MODE="local", GITHUB_SHA=SHA), \
                    patch.object(r, "git", return_value=""), \
                    patch.object(r, "api", return_value=record | wrong) as api:
                with self.assertRaises(ValueError):
                    r.ensure_tag(TAG, SHA, obj_id)
                api.assert_called_once_with("git/tags/" + obj_id)

    def test_local_never_creates_ref_for_other_revision_or_bad_object_id(self):
        for sha, obj_id in ((SHA, ""), (SHA, "../a"), ("b" * 40, "c" * 40)):
            with patch.dict(os.environ, RELEASE_MODE="local", GITHUB_SHA=SHA), \
                    patch.object(r, "git", return_value=""), patch.object(r, "api") as api:
                with self.assertRaises(ValueError):
                    r.ensure_tag(TAG, sha, obj_id)
                api.assert_not_called()

    def test_immutable_tag(self):
        for expected, found in [("original", "different"), ("original", "")]:
            with patch.object(r, "git", return_value=found) as git, \
                    patch.object(r, "tag_object", return_value=found):
                with self.assertRaises(ValueError):
                    r.ensure_tag(TAG, SHA, expected)
                git.assert_called_once()

    def test_existing_signed_tag_no_push(self):
        with patch.object(r, "git", return_value="found") as git, \
                patch.object(r, "tag_object", return_value="original"):
            self.assertEqual(r.ensure_tag(TAG, SHA, "original"), "original")
            git.assert_called_once()

    def test_conflicting_tag(self):
        ref = dict(object=dict(type="tag", sha="c" * 40))
        for valid, target in [(False, SHA), (True, "wrong")]:
            obj = dict(sha="c" * 40, tag=TAG, object=dict(type="commit", sha=target),
                       verification=dict(verified=valid))
            with patch.object(r, "api", side_effect=[ref, obj]), self.assertRaises(ValueError):
                r.tag_object(TAG, SHA)

    def test_approval_bound_to_environment_tag_sha_and_user(self):
        review = dict(state="approved", comment=f"{TAG} {SHA} digest", user=dict(type="User"),
                      environments=[dict(name="release")])
        self.assertTrue(r.approved([review], TAG, SHA, "digest"))
        for change in (dict(user=dict(type="Bot")), dict(state="rejected"), dict(comment=TAG),
                       dict(comment=f"{TAG} {SHA[:8]}"), dict(environments=[dict(name="test")])):
            self.assertFalse(r.approved([{**review, **change}], TAG, SHA, "digest"))
        self.assertFalse(r.approved([], TAG, SHA, "digest"))
        self.assertFalse(r.approved([review], TAG, SHA, "changed"))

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
    """Simulate exactly the review and draft associated with this run."""

    def setUp(self):
        self.files = {"one": "sha256:a", "two": "sha256:b"}
        self.draft = None
        self.events = []
        self.review = dict(state="approved", comment=f"{TAG} {SHA} digest",
                           user=dict(type="User"), environments=[dict(name="release")])
        self.bad_digest = False
        self.env = patch.dict(os.environ, PACKAGE_DIGEST="digest", PREVIOUS_TAG="v1.2.2",
                              TAG_OBJECT="object", GITHUB_RUN_ID="42", GITHUB_REPOSITORY="org/repo")
        self.env.start()
        self.addCleanup(self.env.stop)
        for name, fn in (
                ("api", self.api), ("run", self.upload), ("git", lambda *a: "changes"),
                ("verified_range", lambda *a: None), ("inventory", lambda: (self.files, "digest")),
                ("workspace", lambda *_: {"package": {"version": "1.2.3"}}),
                ("summary", lambda *_: None), ("ensure_tag", lambda *a: "object"),
                ("tag_object", lambda *a: "object")):
            mock = patch.object(r, name, fn)
            mock.start()
            self.addCleanup(mock.stop)

    def api(self, path, payload=None, method="POST"):
        if path.startswith("releases?"):
            previous = dict(tag_name="v1.2.2", draft=False, prerelease=False)
            return [previous] + ([self.draft] if self.draft else [])
        if path == "actions/runs/42/approvals":
            return [self.review]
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

    def test_missing_approval_never_publishes(self):
        self.review["comment"] = "ok"
        with self.assertRaisesRegex(ValueError, "approval"):
            r.publish(TAG, SHA)
        self.assertEqual(self.events, [])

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
