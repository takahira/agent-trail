#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the agent audit-log (hook.py + alog.py).

Function-level tests for hook.py and alog.py, complementing the integration-style
demo.sh. Standard library only (unittest), matching the project's zero-dependency
constraint. Run from the repo root with:

    python3 -m unittest discover -s tests -p "test_*.py" -t .

The tests pin a frozen clock and use throwaway temp stores/worktrees, so they are
deterministic and never touch a real .alog. Each test targets one behaviour or one
fixed bug (the docstring of each test names the finding id where relevant).
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import tempfile
import time
import unittest

# alog.py and hook.py live at the repo root, one level up from tests/.
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hook = _load("hook")
alog = _load("alog")


def sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


# ===========================================================================
# Pure classifiers / redaction (no filesystem)
# ===========================================================================

class TestSensitiveClassification(unittest.TestCase):
    def test_exact_and_glob_names(self):
        for name in ("id_rsa", ".env", "server.key", "kubeconfig", "creds.pem",
                     ".npmrc", "terraform.tfstate", ".git-credentials"):
            self.assertTrue(hook.is_sensitive(name), name)

    def test_recall_dev_vars_and_tfvars(self):
        # FN1/FN2: the user's primary stack (CF Workers / Terraform).
        for name in (".dev.vars", "prod.tfvars", "main.auto.tfvars",
                     "vars.tfvars.json", "vpn.ovpn"):
            self.assertTrue(hook.is_sensitive(name), name)

    def test_case_insensitive_recall(self):
        # S1: a glob must match regardless of case.
        self.assertTrue(hook.is_sensitive("ServiceAccountKey.JSON"))
        self.assertTrue(hook.is_sensitive("Server.KEY"))

    def test_path_segments(self):
        self.assertTrue(hook.is_sensitive("home/.ssh/config"))
        self.assertTrue(hook.is_sensitive("a/.aws/credentials"))
        self.assertTrue(hook.is_sensitive("x/secrets/db.txt"))
        # substring of a segment must NOT trip it
        self.assertFalse(hook.is_sensitive("backup.sshconfig"))
        self.assertFalse(hook.is_sensitive("src/token_bucket.py"))

    def test_allowlist_false_positives(self):
        # FP1/FP2/FP3: public/template artifacts are never secret.
        for name in (".env.example", ".env.sample", "config/.env.template",
                     "id_rsa.pub", "id_ed25519.pub", "fullchain.pem",
                     "chain.pem", "ca.pem", ".dev.vars.example"):
            self.assertFalse(hook.is_sensitive(name), name)
            self.assertTrue(hook.is_allowlisted(name), name)

    def test_dev_vars_template_allowlisted_but_real_one_sensitive(self):
        # sc-3: the template is exempt; the real .dev.vars is not.
        self.assertFalse(hook.is_sensitive(".dev.vars.example"))
        self.assertTrue(hook.is_sensitive(".dev.vars"))

    def test_sc2_secret_doc_stays_sensitive(self):
        # sc-2 fail-safe: a doc carve-out was REVERTED because it leaked content
        # at rest. secrets.md / secret.rst / a doc inside .ssh stay sensitive.
        self.assertTrue(hook.is_sensitive("secrets.md"))
        self.assertTrue(hook.is_sensitive("app/secret.rst"))
        self.assertTrue(hook.is_sensitive(".ssh/secret.md"))

    def test_value_bearing_secret_files(self):
        self.assertTrue(hook.is_sensitive("secret.json"))
        self.assertTrue(hook.is_sensitive("secrets.yaml"))


class TestRedaction(unittest.TestCase):
    def test_compound_env_names(self):
        # R1: the old leading \b left compound env names unmasked.
        for cmd, secret in (("DB_PASSWORD=supersecret123", "supersecret123"),
                            ("AWS_SECRET_ACCESS_KEY=abc/DEF+ghi123", "abc/DEF+ghi123"),
                            ("PGPASSWORD=hunter2 psql", "hunter2"),
                            ("export API_TOKEN=tok_live_99", "tok_live_99")):
            out = hook.redact_command(cmd)
            self.assertNotIn(secret, out, cmd)
            self.assertIn("<redacted>", out)

    def test_quoted_value_swallowed_whole(self):
        # redaction-scan-2: a quoted value with spaces must not leak its tail.
        out = hook.redact_command('export API_KEY="a b c secret"')
        self.assertNotIn("secret", out)

    def test_url_credentials_incl_empty_user(self):
        # redaction-scan-3: user:pass@host, including an empty user (redis://:p@h).
        self.assertNotIn("p4ss", hook.redact_command("curl https://u:p4ss@example.com"))
        self.assertNotIn("p4ss", hook.redact_command("redis-cli -u redis://:p4ss@h:6379"))

    def test_long_flag_value(self):
        self.assertNotIn("sekret", hook.redact_command("tool --password sekret --port 1"))

    def test_token_shapes(self):
        self.assertNotIn("ABCDEF123456", hook.redact_command("h Bearer ABCDEF123456"))

    def test_short_db_flag_keeps_the_command_prefix(self):
        # The DB/redis short-flag rules used to rebuild from the flag group only, so the
        # span the regex had already consumed (tool name, user, host) was dropped:
        # `mysql -uroot -pHunter2 db` -> ` -p<redacted> db`. For an AUDIT log that loses
        # *what ran and where it connected* on exactly the credential-bearing commands.
        for cmd, secret, keep in (
            ("mysql -uroot -pHunter2 db", "Hunter2", ("mysql", "-uroot", "db")),
            ("mysqldump --single-transaction -uadmin -pP4ss mydb", "P4ss",
             ("mysqldump", "--single-transaction", "-uadmin", "mydb")),
            ("mariadb -h db.internal -pS3cr3t app", "S3cr3t", ("mariadb", "db.internal")),
            ("mongosh -u admin -pTopSecret cluster0", "TopSecret", ("mongosh", "cluster0")),
            ("redis-cli -h 10.0.0.1 -a Sup3rSecret ping", "Sup3rSecret",
             ("redis-cli", "10.0.0.1", "ping")),
        ):
            out = hook.redact_command(cmd)
            self.assertNotIn(secret, out, cmd)
            self.assertIn("<redacted>", out, cmd)
            for token in keep:
                self.assertIn(token, out, f"{cmd!r} lost {token!r} -> {out!r}")

    def test_short_db_flag_masks_quoted_values(self):
        # Quoted values passed straight through before the '...'/"..." alternatives
        # were added to DB_P_PASS_RE / REDIS_A_PASS_RE: the bare-value form requires
        # a leading alnum, and a quote is not one, so `-p'Hunter2'` leaked verbatim.
        for cmd, secret in (
            ("mysql -uroot -p'Hunter2' db", "Hunter2"),
            ('mysql -uroot -p"Hunter2" db', "Hunter2"),
            ("mysqldump -uadmin -p 'sp aced' mydb", "sp aced"),
            ('redis-cli -h 10.0.0.1 -a "S3cr3t pass" ping', "S3cr3t"),
            ("redis-cli -a 'MyRedisPw' ping", "MyRedisPw"),
        ):
            out = hook.redact_command(cmd)
            self.assertNotIn(secret, out, cmd)
            self.assertIn("<redacted>", out, cmd)

    def test_redos_is_bounded(self):
        # redaction-scan-1: the {0,40} bound + length cap kill the ReDoS that
        # made a long token take ~20s. Must finish well under a second's worth.
        payload = "x" + "a" * 20000 + "token" + "b" * 20000
        t = time.perf_counter()
        hook.redact_command(payload)
        self.assertLess(time.perf_counter() - t, 2.0)

    def test_command_length_cap(self):
        out = hook.redact_command("echo " + "Z" * (hook.MAX_COMMAND_CHARS + 5000))
        self.assertIn("truncated", out)
        self.assertLessEqual(len(out), hook.MAX_COMMAND_CHARS + 64)


class TestScanForSecrets(unittest.TestCase):
    CWD = "/work"  # absolute/~ tokens below don't resolve into it, so they stay verbatim

    def test_flag_equals_path(self):
        # R3: classify the RHS of --kubeconfig=/path.
        self.assertEqual(hook.scan_cmd_for_secrets(
            "kubectl --kubeconfig=/home/u/kubeconfig get po", self.CWD),
            ["/home/u/kubeconfig"])

    def test_no_double_count(self):
        # redaction-scan-4: NAME=/path must be classified once, not twice.
        found = hook.scan_cmd_for_secrets(
            "KUBECONFIG=/home/u/.kube/config kubectl", self.CWD)
        self.assertEqual(len(found), 1)

    def test_tilde_ssh_key(self):
        self.assertEqual(hook.scan_cmd_for_secrets("cat ~/.ssh/id_rsa | head", self.CWD),
                         ["~/.ssh/id_rsa"])

    def test_no_false_positive(self):
        self.assertEqual(hook.scan_cmd_for_secrets("echo hello && ls -la", self.CWD), [])


class TestSafeSession(unittest.TestCase):
    def test_injective(self):
        # MC-3: 'a/b' and 'a_b' must not collide.
        self.assertNotEqual(hook._safe_session("a/b"), hook._safe_session("a_b"))

    def test_uuid_untouched(self):
        self.assertEqual(hook._safe_session("5421aabb-21de-4214"), "5421aabb-21de-4214")

    def test_no_traversal(self):
        # All '/' are replaced, so the result is a single filename component:
        # any '..' left is literal text, not a path separator. Joining it under a
        # store dir must NOT escape that dir.
        s = hook._safe_session("../../etc/passwd")
        self.assertNotIn("/", s)
        self.assertNotIn(s, ("", ".", ".."))
        joined = os.path.normpath(os.path.join("/base/sessions", s + ".ndjson"))
        self.assertTrue(joined.startswith("/base/sessions/"))


# ===========================================================================
# Filesystem-backed: digests, snapshots, manifest
# ===========================================================================

class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agent-trail-test.")
        self.base = os.path.join(self.tmp, ".alog")
        self.work = os.path.join(self.tmp, "work")
        os.makedirs(self.work)
        hook.ensure_dirs(self.base)
        self.salt = hook.get_salt(self.base)
        self._prev_clock = os.environ.get("ALOG_FROZEN_CLOCK")
        os.environ["ALOG_FROZEN_CLOCK"] = "1700000000"

    def tearDown(self):
        if self._prev_clock is None:
            os.environ.pop("ALOG_FROZEN_CLOCK", None)
        else:
            os.environ["ALOG_FROZEN_CLOCK"] = self._prev_clock
        shutil.rmtree(self.tmp, ignore_errors=True)

    def wf(self, rel, content):
        p = os.path.join(self.work, rel)
        d = os.path.dirname(p)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(content if isinstance(content, bytes) else content.encode())
        return p

    def dg(self, content, sensitive=False):
        """Expected salted digest for content under this store's salt."""
        return hook.salted_digest(self.salt, content, sensitive)

    def store_contains(self, needle):
        """True if any file under the store contains the byte needle -- the
        no-content-at-rest invariant check (must always be False for file bytes)."""
        for dp, _, files in os.walk(self.base):
            for f in files:
                with open(os.path.join(dp, f), "rb") as fh:
                    if needle in fh.read():
                        return True
        return False


class TestDigests(StoreTestCase):
    def test_salt_is_stable_and_16_bytes(self):
        # cas-2: idempotent, always >=16 bytes.
        self.assertEqual(len(self.salt), 16)
        self.assertEqual(hook.get_salt(self.base), self.salt)

    def test_sensitive_digest_is_salted(self):
        d = hook.sensitive_digest(self.salt, b"topsecret")
        self.assertTrue(d.startswith("S:"))
        self.assertNotEqual(d, "S:" + sha(b"topsecret")[:16])  # salted, not plain

    def test_all_digests_salted_no_plain_sha_oracle(self):
        # Issue #2: EVERY digest is salted, so no recorded value equals a plain
        # sha256(content) an attacker could precompute offline.
        d = hook.salted_digest(self.salt, b"known public content")
        self.assertTrue(d.startswith("D:"))
        self.assertNotIn(sha(b"known public content")[:16], d)

    def test_no_objects_dir_created(self):
        # Issue #2: the CAS is gone -- ensure_dirs must not create objects/.
        self.assertFalse(os.path.exists(os.path.join(self.base, "objects")))

    def test_digest_is_hmac_not_concatenation(self):
        # #3 T1-1: the digest is HMAC(salt, content), NOT sha256(salt+content).
        # A plain concatenation is boundary-ambiguous (sha256(A+B) with unknown
        # split), which enabled the salt-extension change-hiding attack.
        import hmac as _hmac
        import hashlib as _hl
        expect = "D:" + _hmac.new(self.salt, b"payload", _hl.sha256).hexdigest()[:16]
        self.assertEqual(hook.salted_digest(self.salt, b"payload"), expect)
        self.assertNotEqual(
            hook.salted_digest(self.salt, b"payload"),
            "D:" + _hl.sha256(self.salt + b"payload").hexdigest()[:16])

    def test_oversized_salt_is_healed_to_16(self):
        # #3 T1-1: a hostile append to .alog/salt (excluded from Bash snapshots)
        # must NOT be honoured -- get_salt heals any non-16-byte salt back to 16.
        with open(os.path.join(self.base, "salt"), "ab") as fh:
            fh.write(b"EXTRA")                       # now 21 bytes
        healed = hook.get_salt(self.base)
        self.assertEqual(len(healed), 16)
        self.assertEqual(os.path.getsize(os.path.join(self.base, "salt")), 16)

    def test_concurrent_salt_healers_converge(self):
        # #3 re-review salt-1: with a TRUNCATED salt (dead creator), many processes
        # heal at once. Without the store-wide heal lock each os.replace'd its own
        # salt and returned a DIFFERENT key -> a session's Pre and Post would get
        # incomparable digests and a false 'modified'. The lock + re-read must make
        # every healer return the SAME persisted salt.
        import multiprocessing
        try:
            ctx = multiprocessing.get_context("fork")
        except ValueError:
            self.skipTest("no fork start method on this platform")
        base = os.path.join(self.tmp, "healstore", ".alog")
        hook.ensure_dirs(base)
        with open(os.path.join(base, "salt"), "wb") as fh:
            fh.write(b"SHORT")                          # 5-byte truncated salt

        def _worker(b, q):
            spec = importlib.util.spec_from_file_location("hook", os.path.join(HERE, "hook.py"))
            m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
            q.put(m.get_salt(b).hex())

        q = ctx.Queue()
        procs = [ctx.Process(target=_worker, args=(base, q)) for _ in range(12)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(15)
        vals = {q.get() for _ in procs}
        self.assertEqual(len(vals), 1, "concurrent healers diverged: {0}".format(vals))
        self.assertEqual(len(bytes.fromhex(next(iter(vals)))), 16)
        self.assertEqual(os.path.getsize(os.path.join(base, "salt")), 16)

    def test_salt_extension_change_is_not_hidden(self):
        # #3 T1-1 end-to-end: the salt-extension attack (append a file's prefix to
        # the salt, strip it from the file so digests collide) must surface as a
        # modification, not a silent 'read'. Two guards catch it: get_salt heals
        # the oversized salt, AND build_changes flags digest-equal-but-size-diff.
        work = os.path.join(self.tmp, "sew"); os.makedirs(work)
        fp = os.path.join(work, "f.txt")
        with open(fp, "wb") as fh:
            fh.write(b"XSECRET")
        before = hook.snapshot_file(fp, self.salt, False)
        with open(os.path.join(self.base, "salt"), "ab") as fh:
            fh.write(b"X")
        salt2 = hook.get_salt(self.base)
        with open(fp, "wb") as fh:
            fh.write(b"SECRET")
        after = hook.snapshot_file(fp, salt2, False)
        ch = hook.build_changes({"f.txt": before}, {"f.txt": after}, True, None)[0]
        self.assertEqual(ch["status"], "modified")

    def test_size_mismatch_tripwire(self):
        # #3 T1-1 belt+braces: equal digest but different size on a regular file is
        # impossible for an honest keyed hash -> forced 'modified', never 'read'.
        b = {"sha": "D:aaaa", "size": 8, "mode": 0o644}
        a = {"sha": "D:aaaa", "size": 7, "mode": 0o644}
        self.assertEqual(hook.build_changes({"x": b}, {"x": a}, True, None)[0]["status"],
                         "modified")


class TestSnapshotFile(StoreTestCase):
    def test_regular_file_digest_only(self):
        p = self.wf("a.txt", b"content\n")
        rec = hook.snapshot_file(p, self.salt, False)
        self.assertEqual(rec["sha"], self.dg(b"content\n"))
        self.assertNotIn("redacted", rec)
        # No bytes at rest -- for ANY file, sensitive or not (issue #2).
        self.assertFalse(self.store_contains(b"content\n"))

    def test_sensitive_name_flagged(self):
        p = self.wf(".env", b"API_TOKEN=zzz\n")
        rec = hook.snapshot_file(p, self.salt, True)
        self.assertTrue(rec["redacted"])
        self.assertTrue(rec["sha"].startswith("S:"))
        self.assertFalse(self.store_contains(b"API_TOKEN=zzz"))

    def test_equal_content_equal_digest(self):
        # Digest equality across snapshots of one store is what change
        # detection rests on: same bytes -> same digest, changed -> different.
        p = self.wf("a.txt", b"v1\n")
        r1 = hook.snapshot_file(p, self.salt, False)
        r2 = hook.snapshot_file(p, self.salt, False)
        self.assertEqual(r1["sha"], r2["sha"])
        self.wf("a.txt", b"v2\n")
        r3 = hook.snapshot_file(p, self.salt, False)
        self.assertNotEqual(r1["sha"], r3["sha"])

    def test_toolarge_not_read(self):
        # cas-6/C1: >10MB carries size+mtime+ctime, never read/hashed.
        p = os.path.join(self.work, "big.bin")
        with open(p, "wb") as fh:
            fh.truncate(hook.MAX_HASH_BYTES + 1024)
        rec = hook.snapshot_file(p, self.salt, False)
        self.assertTrue(rec["toolarge"])
        self.assertIsNone(rec["sha"])
        self.assertIn("ctime", rec)

    def test_missing_returns_none(self):
        self.assertIsNone(hook.snapshot_file(
            os.path.join(self.work, "nope"), self.salt, False))


class TestSnapshotTree(StoreTestCase):
    def test_warm_reuse_avoids_reread(self):
        # cas-4: a warm (unchanged) snapshot must re-read NOTHING.
        for i in range(5):
            self.wf("d/f%d.txt" % i, b"x" * 50)
        calls = {"n": 0}
        orig = hook.snapshot_file

        def counting(*a, **k):
            calls["n"] += 1
            return orig(*a, **k)
        hook.snapshot_file = counting
        try:
            hook.snapshot_tree(self.base, self.work, self.salt, "s")
            cold = calls["n"]
            calls["n"] = 0
            hook.snapshot_tree(self.base, self.work, self.salt, "s")
            warm = calls["n"]
        finally:
            hook.snapshot_file = orig
        self.assertGreaterEqual(cold, 5)
        self.assertEqual(warm, 0)

    def test_ctime_forge_still_detected(self):
        # cas-4/F1: a same-size content change with mtime forged back is still
        # caught because ctime is in the reuse key.
        p = self.wf("ct.txt", b"AAAA")
        s1 = hook.snapshot_tree(self.base, self.work, self.salt, "s")
        orig_m = os.stat(p).st_mtime_ns
        with open(p, "wb") as fh:
            fh.write(b"BBBB")
        os.utime(p, ns=(os.stat(p).st_atime_ns, orig_m))  # forge mtime; ctime bumps
        s2 = hook.snapshot_tree(self.base, self.work, self.salt, "s")
        self.assertNotEqual(s1["ct.txt"]["sha"], s2["ct.txt"]["sha"])

    def test_cross_cwd_no_substitution(self):
        # cas4-1: same session over two cwds keys by abspath, so same-named files
        # in different dirs keep their OWN content.
        a = os.path.join(self.work, "cwa")
        b = os.path.join(self.work, "cwb")
        os.makedirs(a)
        os.makedirs(b)
        with open(os.path.join(a, "VERSION"), "wb") as fh:
            fh.write(b"1.0.0\n")
        with open(os.path.join(b, "VERSION"), "wb") as fh:
            fh.write(b"2.0.0\n")
        sa = hook.snapshot_tree(self.base, a, self.salt, "x")
        sb = hook.snapshot_tree(self.base, b, self.salt, "x")
        self.assertEqual(sa["VERSION"]["sha"], self.dg(b"1.0.0\n"))
        self.assertEqual(sb["VERSION"]["sha"], self.dg(b"2.0.0\n"))

    def test_corrupt_manifest_rec_falls_through(self):
        # cas4-2: a rec without "sha" must NOT be reused.
        self.wf("v.txt", b"real")
        hook.snapshot_tree(self.base, self.work, self.salt, "s")
        # corrupt the manifest: blank out the rec
        mp = hook.manifest_path(self.base, "s")
        with open(mp) as fh:
            man = json.load(fh)
        key = next(iter(man))
        man[key]["rec"] = {}  # no "sha"
        with open(mp, "w") as fh:
            json.dump(man, fh)
        snap = hook.snapshot_tree(self.base, self.work, self.salt, "s")
        self.assertEqual(snap["v.txt"]["sha"], self.dg(b"real"))  # re-read, not the {}

    def test_v01_plain_hex_manifest_rec_not_reused(self):
        # #3 T1-2: a v0.1 store's plain (unsalted) 64-hex sha shares the SAME
        # {key, rec} manifest schema. Reusing it would copy the unsalted hash into
        # new v0.2 events, re-introducing the offline oracle salting removed. The
        # gate must reject any non-D:/S: digest and re-read.
        p = self.wf("f.txt", b"hello\n")
        st = os.lstat(p)
        key = [st.st_mtime_ns, st.st_ctime_ns, st.st_size]
        plain = sha(b"hello\n")                       # v0.1 unsalted format
        mp = hook.manifest_path(self.base, "s1")
        os.makedirs(os.path.dirname(mp), exist_ok=True)
        with open(mp, "w") as fh:
            json.dump({os.path.abspath(p): {"key": key,
                                            "rec": {"sha": plain, "size": 6}}}, fh)
        snap = hook.snapshot_tree(self.base, self.work, self.salt, "s1")
        self.assertNotEqual(snap["f.txt"]["sha"], plain)
        self.assertTrue(snap["f.txt"]["sha"].startswith("D:"))

    def test_reusable_rec_gate(self):
        # #3 T1-2 unit: the reuse gate accepts content-less recs (sha=None) and a
        # matching-context D:/S: digest, rejects wrong-format and wrong-context.
        self.assertTrue(hook._reusable_rec({"sha": None, "size": 0}, False))
        self.assertTrue(hook._reusable_rec({"sha": "D:x"}, False))
        self.assertTrue(hook._reusable_rec({"sha": "S:x"}, True))
        self.assertFalse(hook._reusable_rec({"sha": "deadbeef" * 8}, False))  # v0.1 hex
        self.assertFalse(hook._reusable_rec({"sha": "D:x"}, True))   # ctx now sensitive
        self.assertFalse(hook._reusable_rec({"sha": "S:x"}, False))  # ctx now non-sens
        self.assertFalse(hook._reusable_rec({"size": 0}, False))     # no "sha" key


# ===========================================================================
# Pending stack / correlation
# ===========================================================================

class TestPending(StoreTestCase):
    def test_pop_by_tool_use_id(self):
        hook.push_pending(self.base, "s", {"id": "A", "tool": "Edit",
                                           "file_path": "x", "ts": 1, "before": {"x": {"sha": "1"}}})
        hook.push_pending(self.base, "s", {"id": "B", "tool": "Edit",
                                           "file_path": "x", "ts": 1, "before": {"x": {"sha": "2"}}})
        # Post for A must pop A's record (not LIFO-most B): no before-swap.
        rec = hook.pop_pending(self.base, "s", "Edit", "x", "A")
        self.assertEqual(rec["before"]["x"]["sha"], "1")

    def test_orphan_id_returns_none(self):
        hook.push_pending(self.base, "s", {"id": "A", "tool": "Bash", "ts": 1, "before": {}})
        # A Post whose id has no pending Pre must NOT steal an unrelated record.
        self.assertIsNone(hook.pop_pending(self.base, "s", "Edit", "y", "ZZZ"))

    def test_legacy_lifo_without_id(self):
        hook.push_pending(self.base, "s", {"id": None, "tool": "Edit",
                                           "file_path": "x", "ts": 1, "before": {}})
        rec = hook.pop_pending(self.base, "s", "Edit", "x", None)
        self.assertIsNotNone(rec)

    def test_length_cap(self):
        for i in range(hook.MAX_PENDING + 20):
            hook.push_pending(self.base, "s", {"id": str(i), "tool": "Bash", "ts": 1, "before": {}})
        self.assertLessEqual(len(hook.list_pending(self.base, "s")), hook.MAX_PENDING)


# ===========================================================================
# build_changes status logic
# ===========================================================================

class TestBuildChanges(unittest.TestCase):
    @staticmethod
    def rec(sha=None, **kw):
        d = {"sha": sha, "size": kw.pop("size", 1)}
        d.update(kw)
        return d

    def test_added_modified_deleted_read(self):
        before = {"a": None, "b": self.rec("1"), "c": self.rec("9"), "d": self.rec("7")}
        after = {"a": self.rec("2"), "b": self.rec("3"), "c": None, "d": self.rec("7")}
        st = {c["path"]: c["status"] for c in
              hook.build_changes(before, after, True, None)}
        self.assertEqual(st["a"], "added")
        self.assertEqual(st["b"], "modified")
        self.assertEqual(st["c"], "deleted")
        self.assertEqual(st["d"], "read")

    def test_present_when_no_before(self):
        st = hook.build_changes({}, {"x": self.rec("1")}, False, None)
        self.assertEqual(st[0]["status"], "present")

    def test_missing_named(self):
        st = hook.build_changes({}, {}, True, "secret.env")
        self.assertEqual(st[0]["status"], "missing")

    def test_typechange(self):
        before = {"x": self.rec("1")}
        after = {"x": {"sha": None, "size": 0, "kind": "non-regular"}}
        st = hook.build_changes(before, after, True, None)
        self.assertEqual(st[0]["status"], "typechange")

    def test_toolarge_size_change_is_modified(self):
        # C1: two too-large snapshots with different size -> modified, not read.
        before = {"x": {"sha": None, "size": 11_000_000, "toolarge": True, "mtime": 1, "ctime": 1}}
        after = {"x": {"sha": None, "size": 12_000_000, "toolarge": True, "mtime": 2, "ctime": 2}}
        c = hook.build_changes(before, after, True, None)[0]
        self.assertEqual(c["status"], "modified")
        self.assertEqual(c["content_unavailable"], "large")

    def test_unreadable_after_not_fake_deleted(self):
        # alog-1/F2: an unreadable 'after' must be content_unavailable, not a
        # phantom deletion (before sha set, after sha None but record exists).
        before = {"x": self.rec("1")}
        after = {"x": {"sha": None, "size": 5, "unreadable": True, "mtime": 9, "ctime": 9}}
        c = hook.build_changes(before, after, True, None)[0]
        self.assertEqual(c["status"], "modified")
        self.assertEqual(c["content_unavailable"], "unreadable")

    def test_ordinary_change_records_sizes(self):
        # #3 T1-3: a non-sensitive change carries before_size/after_size (the size
        # delta the diff renders).
        c = hook.build_changes({"x": self.rec("1", size=10)},
                               {"x": self.rec("2", size=25)}, True, None)[0]
        self.assertEqual(c["before_size"], 10)
        self.assertEqual(c["after_size"], 25)

    def test_sensitive_change_omits_sizes(self):
        # #3 T1-3: a sensitive/redacted change must NOT persist byte sizes -- the
        # renderer hides them, so a stored size is a secret-length side channel.
        b = {"sha": "S:aa", "size": 27, "mode": 0o600, "redacted": True}
        a = {"sha": "S:bb", "size": 34, "mode": 0o600, "redacted": True}
        c = hook.build_changes({".env": b}, {".env": a}, True, ".env")[0]
        self.assertTrue(c["redacted"])
        self.assertNotIn("before_size", c)
        self.assertNotIn("after_size", c)

    def test_unavailable_sensitive_change_omits_sizes(self):
        # #3 re-review sensitivity-1: an unreadable/too-large SENSITIVE file has no
        # `redacted` flag on its content-less record, but is sensitive by name --
        # its size must still be withheld (gate on the final `sensitive`, not
        # `redacted`), else a secret's byte length leaks for exactly these cases.
        for rec in ({"sha": None, "size": 27, "unreadable": True, "mtime": 1, "ctime": 1},
                    {"sha": None, "size": 11_000_000, "toolarge": True, "mtime": 1,
                     "ctime": 1}):
            c = hook.build_changes({".env": None}, {".env": rec}, True, ".env")[0]
            self.assertTrue(c["sensitive"])
            self.assertNotIn("before_size", c)
            self.assertNotIn("after_size", c)

    def test_mode_change_kept_when_content_also_changes(self):
        # #3 T1-5: a single tool call that edits a file AND chmods it must keep the
        # mode transition (it was dropped when gated on b_sha == a_sha).
        b = {"sha": "D:aa", "size": 5, "mode": 0o644}
        a = {"sha": "D:bb", "size": 6, "mode": 0o755}
        c = hook.build_changes({"z": b}, {"z": a}, True, None)[0]
        self.assertEqual(c["status"], "modified")
        self.assertEqual(c["mode_change"], [0o644, 0o755])

    def test_bash_attribution(self):
        # M2/M3: concurrent tool overlap is marked, exclusive otherwise.
        before = {"o": None, "p": None}
        after = {"o": self.rec("1"), "p": self.rec("2")}
        changes = hook.build_changes(before, after, True, None, is_bash=True,
                                     concurrent=[{"file_path": "p"}])
        st = {c["path"]: c.get("attribution") for c in changes}
        self.assertEqual(st["p"], "claimed_by_concurrent")
        self.assertEqual(st["o"], "ambiguous")  # has_concurrent but not this path
        # no concurrent -> exclusive
        clean = hook.build_changes(before, after, True, None, is_bash=True, concurrent=[])
        self.assertEqual(clean[0]["attribution"], "exclusive")


# ===========================================================================
# Full Pre/Post flow through the hook
# ===========================================================================

class TestHookFlow(StoreTestCase):
    def emit(self, event, tool, sess="s", tid=None, fp=None, cmd=None):
        payload = {"session_id": sess, "tool_input": {}}
        if fp is not None:
            payload["tool_input"]["file_path"] = fp
        if cmd is not None:
            payload["tool_input"]["command"] = cmd
        fn = hook.handle_pre if event == "pre" else hook.handle_post
        fn(self.base, payload, tool, self.work, self.salt, tid)

    def events(self, sess="s"):
        return alog.load_events(self.base, sess)

    def test_write_added(self):
        self.emit("pre", "Write", tid="t1", fp="app.py")
        self.wf("app.py", b"print(1)\n")
        self.emit("post", "Write", tid="t1", fp="app.py")
        ev = self.events()[0]
        self.assertEqual(ev["changes"][0]["status"], "added")
        self.assertEqual(ev["changes"][0]["after"], self.dg(b"print(1)\n"))

    def test_bash_opaque_add_and_delete(self):
        # The headline: a command that names no file, reconstructed by tree diff.
        self.wf("old.tmp", b"scratch\n")
        self.emit("pre", "Bash", tid="b1", cmd="sh gen.sh")
        os.remove(os.path.join(self.work, "old.tmp"))
        self.wf("gen/report.txt", b"ok\n")
        self.emit("post", "Bash", tid="b1", cmd="sh gen.sh")
        st = {c["path"]: c["status"] for c in self.events()[0]["changes"]
              if c["status"] in alog.CHANGE_STATUSES}
        self.assertEqual(st.get("gen/report.txt"), "added")
        self.assertEqual(st.get("old.tmp"), "deleted")

    def test_secret_read_recorded(self):
        self.wf(".env", b"API_TOKEN=sekret\n")
        self.emit("pre", "Read", tid="r1", fp=".env")
        self.emit("post", "Read", tid="r1", fp=".env")
        c = self.events()[0]["changes"][0]
        self.assertEqual(c["status"], "read")
        self.assertTrue(c["sensitive"])

    def test_interleaved_edits_no_before_swap(self):
        # M1: Pre(A) Pre(B) Post(A) Post(B) on the same file. id correlation must
        # keep A's before=v0 and B's before=v1 (no swap).
        self.wf("f.py", b"v0\n")
        self.emit("pre", "Edit", tid="A", fp="f.py")
        self.wf("f.py", b"v1\n")
        self.emit("pre", "Edit", tid="B", fp="f.py")
        self.wf("f.py", b"v2\n")
        self.emit("post", "Edit", tid="A", fp="f.py")
        self.emit("post", "Edit", tid="B", fp="f.py")
        # Key by the POST's own tool_use_id (fixed), then assert it popped ITS OWN
        # Pre. Keying by matched_pre_id would be tautological: a LIFO mis-pop also
        # mislabels matched_pre_id, so the before would still "agree" with it.
        by_tuid = {e["tool_use_id"]: e for e in self.events()}
        self.assertEqual(by_tuid["A"]["matched_pre_id"], "A")
        self.assertEqual(by_tuid["B"]["matched_pre_id"], "B")
        self.assertEqual(by_tuid["A"]["changes"][0]["before"], self.dg(b"v0\n"))
        self.assertEqual(by_tuid["B"]["changes"][0]["before"], self.dg(b"v1\n"))

    def test_concurrent_edit_not_blamed_on_bash_reverse_order(self):
        # MC-1: a fast Edit that posts BEFORE the slow Bash post. The Bash must
        # not be credited with the secret change (posted-overlap by seq).
        self.wf("config.env", b"TOKEN=old\n")
        self.emit("pre", "Bash", tid="bash1", cmd="echo go")
        self.emit("pre", "Edit", tid="edit1", fp="config.env")
        self.wf("config.env", b"TOKEN=rotated\n")
        self.emit("post", "Edit", tid="edit1", fp="config.env")   # Edit posts first
        self.emit("post", "Bash", tid="bash1", cmd="echo go")     # Bash posts after
        bash_ev = next(e for e in self.events() if e["tool"] == "Bash")
        envc = next(c for c in bash_ev["changes"] if c["path"] == "config.env")
        self.assertEqual(envc.get("attribution"), "claimed_by_concurrent")
        self.assertFalse(alog.is_agent_sensitive(bash_ev, envc))

    def test_next_seq_monotonic(self):
        for i in range(4):
            self.emit("pre", "Write", tid="w%d" % i, fp="f%d" % i)
            self.wf("f%d" % i, b"x")
            self.emit("post", "Write", tid="w%d" % i, fp="f%d" % i)
        seqs = [e["seq"] for e in self.events()]
        self.assertEqual(seqs, sorted(set(seqs)))
        self.assertEqual(seqs, [1, 2, 3, 4])


# ===========================================================================
# alog reader / renderer
# ===========================================================================

class TestAgentSensitive(unittest.TestCase):
    def test_bash_unchanged_secret_not_counted(self):
        ev = {"tool": "Bash"}
        self.assertFalse(alog.is_agent_sensitive(ev, {"sensitive": True, "status": "read"}))

    def test_bash_ambiguous_change_is_reported(self):
        # A real sensitive MODIFICATION with uncertain attribution must still be
        # reported (with a caveat) -- suppressing it returns a false all-clear from
        # --fail-on-hit (Codex#4 / Workflow orphan-Pre). Only a CONFIRMED concurrent
        # author (claimed_by_concurrent, which reports it on its own event) suppresses.
        ev = {"tool": "Bash"}
        self.assertTrue(alog.is_agent_sensitive(
            ev, {"sensitive": True, "status": "modified", "attribution": "ambiguous"}))
        self.assertFalse(alog.is_agent_sensitive(
            ev, {"sensitive": True, "status": "modified",
                 "attribution": "claimed_by_concurrent"}))
        # an ambiguous whole-tree READ under Bash is still an incidental observation
        self.assertFalse(alog.is_agent_sensitive(
            ev, {"sensitive": True, "status": "read", "attribution": "ambiguous"}))

    def test_single_file_secret_counted(self):
        ev = {"tool": "Read"}
        self.assertTrue(alog.is_agent_sensitive(ev, {"sensitive": True, "status": "read"}))


class TestRenderDiff(StoreTestCase):
    def test_added_shows_size_no_content(self):
        out = "\n".join(alog.render_one_diff(
            {"seq": 1, "tool": "Write"},
            {"path": "a", "status": "added", "before": None, "after": "D:abc",
             "after_size": 6}))
        self.assertIn("created: a", out)
        self.assertIn("(6 bytes)", out)
        self.assertNotIn("+hello", out)   # never any content hunks

    def test_modified_shows_size_delta(self):
        out = "\n".join(alog.render_one_diff(
            {"seq": 2, "tool": "Bash"},
            {"path": "x", "status": "modified", "before": "D:a", "after": "D:b",
             "before_size": 10, "after_size": 4}))
        self.assertIn("modified: x", out)
        self.assertIn("(10 -> 4 bytes, -6)", out)

    def test_deleted_shows_prior_size(self):
        out = "\n".join(alog.render_one_diff(
            {"seq": 3, "tool": "Bash"},
            {"path": "y", "status": "deleted", "before": "D:a", "after": None,
             "before_size": 12}))
        self.assertIn("deleted: y", out)
        self.assertIn("(was 12 bytes)", out)

    def test_mode_change_rendered(self):
        out = "\n".join(alog.render_one_diff(
            {"seq": 4, "tool": "Bash"},
            {"path": "z", "status": "modified", "before": "D:a", "after": "D:a",
             "before_size": 5, "after_size": 5, "mode_change": [0o644, 0o755]}))
        self.assertIn("mode: 644 -> 755", out)

    def test_redacted_not_shown(self):
        out = "\n".join(alog.render_one_diff(
            {"seq": 1, "tool": "Write"},
            {"path": ".env", "status": "added", "redacted": True, "after": "S:abc"}))
        self.assertIn("content not stored", out)

    def test_sensitive_without_redacted_flag_not_size_disclosed(self):
        # #3 T1-4: a sensitive-by-path record with NO redacted flag and NO S:
        # digest (e.g. an added .env symlink: sha=None) must still render as an
        # access notice, never `created: .env (0 bytes)`.
        out = "\n".join(alog.render_one_diff(
            {"seq": 1, "tool": "Bash"},
            {"path": ".env", "status": "added", "before": None, "after": None,
             "sensitive": True, "after_size": 0}))
        self.assertIn("content not stored", out)
        self.assertNotIn("0 bytes", out)
        self.assertNotIn("created:", out)

    def test_tampered_sizes_do_not_crash(self):
        # A tampered log with string sizes must degrade, not raise.
        out = "\n".join(alog.render_one_diff(
            {"seq": 1, "tool": "Bash"},
            {"path": "x", "status": "modified", "before": "D:a", "after": "D:b",
             "before_size": "huge", "after_size": None}))
        self.assertIn("modified: x", out)

    def test_unreadable_notice(self):
        out = "\n".join(alog.render_one_diff(
            {"seq": 1, "tool": "Edit"},
            {"path": "x", "status": "modified", "before": None, "after": None,
             "content_unavailable": "unreadable"}))
        self.assertIn("unreadable at snapshot", out)

    def test_show_large_sensitive_no_none_bytes(self):
        # #3 re-review renderer-1: a sensitive large-file change records no sizes,
        # so `alog show`'s _change_line must print a size-free notice, never the
        # literal 'None->None bytes'.
        line = alog._change_line(
            {"tool": "Edit"},
            {"path": ".env", "status": "modified", "sensitive": True,
             "redacted": True, "large": True, "content_unavailable": "large",
             "before": "S:a", "after": "S:b"}, "edit")
        self.assertIn("large; content not hashed", line)
        self.assertNotIn("None", line)

    def test_show_large_nonsensitive_keeps_sizes(self):
        # A non-sensitive large file still shows its size delta.
        line = alog._change_line(
            {"tool": "Edit"},
            {"path": "big.bin", "status": "modified", "large": True,
             "content_unavailable": "large", "before_size": 11_000_000,
             "after_size": 12_000_000, "before": "D:a", "after": "D:b"}, "edit")
        # Thousands-separated, matching every other size the renderer prints.
        self.assertIn("11,000,000", line)
        self.assertIn("12,000,000", line)
        self.assertIn("bytes", line)

    def test_show_large_with_tampered_size_does_not_print_raw_junk(self):
        """T2-4: the large-file notice stringified before_size/after_size directly,
        bypassing the `_size_int` guard the rest of the renderer applies, so a
        tampered log's arbitrary JSON landed in the output."""
        line = alog._change_line(
            {"tool": "Edit"},
            {"path": "big.bin", "status": "modified", "large": True,
             "content_unavailable": "large", "before_size": {"evil": 1},
             "after_size": 12_000_000, "before": "D:a", "after": "D:b"}, "edit")
        self.assertNotIn("evil", line)
        self.assertIn("?", line)
        self.assertIn("12,000,000", line)


class TestArgparseSessionFilter(StoreTestCase):
    """The --session/--data/--time flags must work BEFORE or AFTER the subcommand
    (the SUPPRESS fix for the parent/subparser default clobber)."""

    def setUp(self):
        super().setUp()
        for sess, name in (("s1", "alpha.txt"), ("s2", "beta.txt")):
            payload = {"session_id": sess, "tool_input": {"file_path": name}}
            hook.handle_pre(self.base, payload, "Write", self.work, self.salt, sess + "t")
            self.wf(name, b"x")
            hook.handle_post(self.base, payload, "Write", self.work, self.salt, sess + "t")

    def run_main(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.main(argv)
        return rc, buf.getvalue()

    def test_session_before_subcommand(self):
        _, out = self.run_main(["--data", self.base, "--session", "s1", "show"])
        self.assertIn("alpha.txt", out)
        self.assertNotIn("beta.txt", out)

    def test_session_after_subcommand(self):
        _, out = self.run_main(["--data", self.base, "show", "--session", "s1"])
        self.assertIn("alpha.txt", out)
        self.assertNotIn("beta.txt", out)

    def test_no_session_shows_all(self):
        _, out = self.run_main(["--data", self.base, "show"])
        self.assertIn("alpha.txt", out)
        self.assertIn("beta.txt", out)


# ===========================================================================
# Round-3 fix regressions (atrest-1/2/3, next_seq, multi-session, notebook, ...)
# ===========================================================================

class TestRedactionR3(unittest.TestCase):
    def test_authorization_header_credential(self):
        # atrest-3: mask the credential, not just the scheme word.
        for cmd, sec in (("curl -H 'Authorization: token ghp_realABC123' u", "ghp_realABC123"),
                         ("curl -H 'Authorization: Basic dXNlcjpwdw==' u", "dXNlcjpwdw==")):
            self.assertNotIn(sec, hook.redact_command(cmd), cmd)

    def test_aws_space_delimited_arg(self):
        # atrest-2: `aws configure set aws_secret_access_key VALUE` (no =/:).
        self.assertNotIn("wJaLrSecretVal123", hook.redact_command(
            "aws configure set aws_secret_access_key wJaLrSecretVal123"))

    def test_auth_header_unbalanced_quote_credential(self):
        # redaction-new-1: an unterminated leading quote must not leak the cred.
        self.assertNotIn("hunter2plainpass", hook.redact_command(
            'h Authorization: Bearer "hunter2plainpass'))


class TestNoBytesAtRest(StoreTestCase):
    """Issue #2 invariant: NO file's bytes ever land anywhere under the store --
    not for secrets, and not for public/allowlisted material either."""
    PK = b"-----BEGIN OPENSSH PRIVATE KEY-----\nLEAKBODY_xyz\n-----END OPENSSH PRIVATE KEY-----\n"

    def test_private_key_never_at_rest(self):
        for name in ("backup.pub", "cert.pem", "id_rsa", "notes.txt"):
            p = self.wf(name, self.PK)
            hook.snapshot_file(p, self.salt, hook.is_sensitive(name))
        self.assertFalse(self.store_contains(b"LEAKBODY_xyz"))

    def test_public_key_not_at_rest_either(self):
        # Even public material is digest-only now: there is no storage tier.
        p = self.wf("id_ed25519.pub", b"ssh-ed25519 AAAApublic comment\n")
        rec = hook.snapshot_file(p, self.salt, hook.is_sensitive("id_ed25519.pub"))
        self.assertNotIn("redacted", rec)     # not flagged sensitive (allowlist)...
        self.assertTrue(rec["sha"].startswith("D:"))  # ...but still digest-only
        self.assertFalse(self.store_contains(b"ssh-ed25519 AAAApublic"))

    def test_full_flow_leaves_no_content_in_store(self):
        # End-to-end: a Write + a Bash tree snapshot must leave no file bytes in
        # the store -- only digests, paths, and metadata.
        payload = {"session_id": "s", "tool_input": {"file_path": "app.py"}}
        hook.handle_pre(self.base, payload, "Write", self.work, self.salt, "w1")
        self.wf("app.py", b"UNIQUE_BODY_31337\n")
        hook.handle_post(self.base, payload, "Write", self.work, self.salt, "w1")
        pb = {"session_id": "s", "tool_input": {"command": "true"}}
        hook.handle_pre(self.base, pb, "Bash", self.work, self.salt, "b1")
        hook.handle_post(self.base, pb, "Bash", self.work, self.salt, "b1")
        self.assertFalse(self.store_contains(b"UNIQUE_BODY_31337"))


class TestBuildChangesCtime(unittest.TestCase):
    @staticmethod
    def large(size, mtime, ctime):
        return {"sha": None, "size": size, "toolarge": True, "mtime": mtime, "ctime": ctime}

    def test_ctime_only_difference_is_modified(self):
        # A rewrite that forges mtime+size but bumps ctime must be 'modified'.
        b = {"x": self.large(100, 5, 5)}
        a = {"x": self.large(100, 5, 9)}   # only ctime differs
        self.assertEqual(hook.build_changes(b, a, True, None)[0]["status"], "modified")

    def test_all_equal_is_read(self):
        b = {"x": self.large(100, 5, 5)}
        a = {"x": self.large(100, 5, 5)}
        self.assertEqual(hook.build_changes(b, a, True, None)[0]["status"], "read")


class TestNextSeqRobustness(StoreTestCase):
    def _write_session(self, sess, lines):
        p = hook.session_file(self.base, sess)
        with open(p, "w", encoding="utf-8") as fh:
            for o in lines:
                fh.write(json.dumps(o) + "\n")
        return p

    def test_huge_last_line_uses_seq_not_linecount(self):
        # >64KB last line forces the fallback; it must return last_seq+1, not
        # line_count+1 (which would be wrong here: 3 lines but seq 40/41/42).
        self._write_session("s", [
            {"seq": 40, "x": 1}, {"seq": 41, "x": 2},
            {"seq": 42, "pad": "Z" * 70000}])
        self.assertEqual(hook.next_seq(self.base, "s"), 43)

    def test_non_int_seq_in_tail_continues(self):
        self._write_session("s", [{"seq": 5}, {"seq": "corrupt"}])
        self.assertEqual(hook.next_seq(self.base, "s"), 6)

    def test_malformed_line_skipped(self):
        p = hook.session_file(self.base, "s")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"seq": 1}) + "\n")
            fh.write("{not json}\n")
            fh.write(json.dumps({"seq": 2}) + "\n")
        self.assertEqual(len(hook.read_session_events(self.base, "s")), 2)

    def test_non_dict_json_line_does_not_crash(self):
        # tr-1: a bare JSON value (int/list) has no .get -- next_seq and the
        # readers must skip it, not raise (which would silently drop the event).
        p = hook.session_file(self.base, "s")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"seq": 1}) + "\n")
            fh.write("12345\n")          # bare int line
            fh.write(json.dumps({"seq": 2}) + "\n")
        self.assertEqual(hook.next_seq(self.base, "s"), 3)
        self.assertEqual(len(hook.read_session_events(self.base, "s")), 2)
        self.assertEqual(
            [e["seq"] for e in hook.read_session_events_after(self.base, "s", 1)], [2])


class TestReadAfter(StoreTestCase):
    def test_tail_window_returns_overlap(self):
        p = hook.session_file(self.base, "s")
        with open(p, "w", encoding="utf-8") as fh:
            for i in range(1, 6):
                fh.write(json.dumps({"seq": i, "file_path": "f%d" % i}) + "\n")
        got = sorted(e["seq"] for e in hook.read_session_events_after(self.base, "s", 3))
        self.assertEqual(got, [4, 5])

    def test_full_fallback_when_window_too_small(self):
        # A huge OVERLAP event (seq 2) is pushed out of the 64KB tail, so the tail
        # window can't reach the boundary -> the code must fall back to a full scan
        # and still return BOTH overlap events (2 and 3), not just the visible one.
        p = hook.session_file(self.base, "s")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"seq": 1, "file_path": "early"}) + "\n")
            fh.write(json.dumps({"seq": 2, "file_path": "mid", "pad": "A" * 70000}) + "\n")
            fh.write(json.dumps({"seq": 3, "file_path": "late"}) + "\n")
        got = sorted(e["seq"] for e in hook.read_session_events_after(self.base, "s", 1))
        self.assertEqual(got, [2, 3])


class TestNotebookTools(StoreTestCase):
    def test_notebook_path_recorded(self):
        # NotebookEdit uses tool_input['notebook_path']; it must be captured.
        payload = {"session_id": "s", "tool_input": {"notebook_path": "nb.ipynb"}}
        hook.handle_pre(self.base, payload, "NotebookEdit", self.work, self.salt, "n1")
        self.wf("nb.ipynb", b'{"cells": []}\n')
        hook.handle_post(self.base, payload, "NotebookEdit", self.work, self.salt, "n1")
        ev = alog.load_events(self.base, "s")[0]
        self.assertEqual(ev["file_path"], "nb.ipynb")
        self.assertEqual(ev["changes"][0]["status"], "added")


class TestReaderCLI(StoreTestCase):
    def _emit(self, sess, tool, tid, **inp):
        payload = {"session_id": sess, "tool_input": inp}
        hook.handle_pre(self.base, payload, tool, self.work, self.salt, tid)
        for rel, content in inp.get("_write", []):
            self.wf(rel, content)
        hook.handle_post(self.base, payload, tool, self.work, self.salt, tid)

    def run_main(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.main(argv)
        return rc, buf.getvalue()

    def test_multi_session_header_and_full_tag(self):
        for sess, name in (("sessA", "a.txt"), ("sessB", "b.txt")):
            p = {"session_id": sess, "tool_input": {"file_path": name}}
            hook.handle_pre(self.base, p, "Write", self.work, self.salt, sess)
            self.wf(name, b"x")
            hook.handle_post(self.base, p, "Write", self.work, self.salt, sess)
        _, out = self.run_main(["--data", self.base, "show"])
        self.assertIn("multiple sessions", out)
        self.assertIn("{sessA}", out)   # full id, not truncated to 8 chars
        self.assertIn("{sessB}", out)

    def test_audit_fail_on_hit_exit_code(self):
        self.wf(".env", b"API=zzz\n")
        self._emit("s", "Read", "r1", file_path=".env")
        rc, _ = self.run_main(["--data", self.base, "audit", "--fail-on-hit"])
        self.assertEqual(rc, 2)
        rc, _ = self.run_main(["--data", self.base, "audit"])
        self.assertEqual(rc, 0)

    def test_sensitive_count_deduped_in_show(self):
        # A Bash that both names and writes a secret counts once (no double).
        p = {"session_id": "s", "tool_input": {"command": "echo x > c.env"}}
        hook.handle_pre(self.base, p, "Bash", self.work, self.salt, "b1")
        self.wf("c.env", b"x\n")
        hook.handle_post(self.base, p, "Bash", self.work, self.salt, "b1")
        _, out = self.run_main(["--data", self.base, "--session", "s", "show"])
        self.assertIn("1 sensitive access(es)", out)


class TestWalkWorktree(StoreTestCase):
    def test_records_symlinks_and_skips_skip_dirs(self):
        self.wf("keep.txt", b"x")
        self.wf(".git/HEAD", b"ref")           # in TREE_SKIP_DIRS
        self.wf("node_modules/p/i.js", b"y")   # in TREE_SKIP_DIRS
        os.symlink(os.path.join(self.work, "keep.txt"),
                   os.path.join(self.work, "link.txt"))
        found = {hook.rel_to_cwd(self.work, p) for p in hook.walk_worktree(self.work)}
        self.assertIn("keep.txt", found)
        self.assertNotIn(".git/HEAD", found)
        self.assertNotIn("node_modules/p/i.js", found)
        # T2d: symlinks are now RECORDED (as non-regular) -- never followed -- so a
        # Bash-created/replaced symlink is visible in the tree diff, not invisible.
        self.assertIn("link.txt", found)


# ===========================================================================
# Prompt capture (UserPromptSubmit) and token/cost capture (Stop)
# ===========================================================================

class TestRedactPrompt(unittest.TestCase):
    def test_masks_inline_secrets(self):
        # A prompt is prose, but a pasted secret leaks the same way -> mask it.
        out = hook.redact_prompt(
            "deploy with API_KEY=supersecret123 and Authorization: Bearer abc.def")
        self.assertNotIn("supersecret123", out)
        self.assertNotIn("abc.def", out)
        self.assertIn("<redacted>", out)

    def test_masks_url_credentials(self):
        out = hook.redact_prompt("connect to postgres://user:hunter2@db:5432/app")
        self.assertNotIn("hunter2", out)

    def test_benign_prose_unchanged(self):
        text = "add token tracking to the PoC and update the README"
        self.assertEqual(hook.redact_prompt(text), text)

    def test_truncates_huge_paste(self):
        out = hook.redact_prompt("x" * (hook.MAX_PROMPT_CHARS + 500))
        self.assertIn("truncated", out)
        self.assertLess(len(out), hook.MAX_PROMPT_CHARS + 100)


class TestTranscriptParse(StoreTestCase):
    def _transcript(self, rows):
        p = os.path.join(self.tmp, "transcript.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        return p

    @staticmethod
    def _asst(mid, model, usage, block="text"):
        return {"type": "assistant",
                "message": {"id": mid, "model": model, "usage": usage,
                            "content": [{"type": block}]}}

    def test_dedupes_by_message_id(self):
        # The SAME message.id is written once per content block with identical
        # usage; summing lines would multiply the turn's tokens. Dedupe by id.
        u = {"input_tokens": 2, "output_tokens": 403,
             "cache_creation_input_tokens": 35380, "cache_read_input_tokens": 20380}
        rows = [self._asst("msg_A", "claude-opus-4-8", u, "thinking"),
                self._asst("msg_A", "claude-opus-4-8", u, "tool_use"),
                self._asst("msg_A", "claude-opus-4-8", u, "tool_use"),
                self._asst("msg_B", "claude-sonnet-5", {"input_tokens": 5, "output_tokens": 9})]
        turns, off = hook.parse_transcript_turns(self._transcript(rows))
        self.assertEqual([t["message_id"] for t in turns], ["msg_A", "msg_B"])
        self.assertEqual(turns[0]["output_tokens"], 403)          # not 403*3
        self.assertEqual(turns[0]["cache_read_input_tokens"], 20380)
        self.assertGreater(off, 0)                                # offset advanced

    def test_ignores_non_assistant_and_corrupt_lines(self):
        p = os.path.join(self.tmp, "mixed.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "user", "message": {"content": "hi"}}) + "\n")
            fh.write("{ this is not json\n")
            fh.write("\n")
            fh.write(json.dumps(self._asst("m1", "claude-opus-4-8",
                                           {"input_tokens": 1, "output_tokens": 1})) + "\n")
        turns, _ = hook.parse_transcript_turns(p)
        self.assertEqual([t["message_id"] for t in turns], ["m1"])

    def test_missing_usage_and_model_degrade_safely(self):
        rows = [{"type": "assistant", "message": {"id": "m0", "model": 123}}]  # no usage, bad model
        turns, _ = hook.parse_transcript_turns(self._transcript(rows))
        self.assertEqual(turns[0]["input_tokens"], 0)
        self.assertIsNone(turns[0]["model"])

    def test_missing_file_returns_empty(self):
        self.assertEqual(hook.parse_transcript_turns(
            os.path.join(self.tmp, "nope.jsonl")), ([], 0))

    def test_never_raises_on_truncated_utf8_and_nan(self):
        # R4-2: a torn multi-byte char at EOF (mid-flush write) and NaN/Infinity
        # usage (json.loads accepts them) must yield [] / 0, never an escaping raise.
        p = os.path.join(self.tmp, "torn.jsonl")
        with open(p, "wb") as fh:
            fh.write(json.dumps(self._asst("m1", "claude-opus-4-8",
                                           {"output_tokens": 7})).encode() + b"\n")
            fh.write("日本語".encode("utf-8")[:-1])   # dangling partial multibyte
        turns, _ = hook.parse_transcript_turns(p)
        self.assertEqual([t["message_id"] for t in turns], ["m1"])   # no UnicodeDecodeError
        pn = os.path.join(self.tmp, "nan.jsonl")
        with open(pn, "w", encoding="utf-8") as fh:
            fh.write('{"type":"assistant","message":{"id":"n1",'
                     '"usage":{"input_tokens":NaN,"output_tokens":1e400}}}\n')
        turns, _ = hook.parse_transcript_turns(pn)      # int(nan)/int(inf) would raise
        self.assertEqual(turns[0]["input_tokens"], 0)
        self.assertEqual(turns[0]["output_tokens"], 0)

    def test_offset_reads_only_new_bytes(self):
        # R4-4: passing the returned offset back reads only the appended turn.
        p = os.path.join(self.tmp, "grow.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(self._asst("a", "claude-opus-4-8", {"output_tokens": 1})) + "\n")
        first, off = hook.parse_transcript_turns(p)
        self.assertEqual([t["message_id"] for t in first], ["a"])
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(self._asst("b", "claude-opus-4-8", {"output_tokens": 2})) + "\n")
        second, _ = hook.parse_transcript_turns(p, off)
        self.assertEqual([t["message_id"] for t in second], ["b"])   # not 'a' again

    def test_partial_final_line_not_consumed(self):
        # A trailing line with no newline is left for the next read (offset stops
        # at the last complete line).
        p = os.path.join(self.tmp, "partial.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(self._asst("a", "claude-opus-4-8", {"output_tokens": 1})) + "\n")
            fh.write('{"type":"assistant","message":{"id":"b"')   # torn, no newline
        turns, off = hook.parse_transcript_turns(p)
        self.assertEqual([t["message_id"] for t in turns], ["a"])
        # complete the torn line; re-reading from offset now sees 'b'
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(',"usage":{"output_tokens":2}}}\n')
        turns2, _ = hook.parse_transcript_turns(p, off)
        self.assertEqual([t["message_id"] for t in turns2], ["b"])


class TestPromptTurnCapture(StoreTestCase):
    def _transcript(self, rows):
        p = os.path.join(self.tmp, "t.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        return p

    def test_prompt_event_recorded_and_redacted(self):
        hook.handle_user_prompt(self.base, {
            "session_id": "s", "prompt": "ship it with API_KEY=leakme_9999"})
        evs = alog.load_events(self.base, "s")
        self.assertEqual(evs[0]["kind"], "prompt")
        self.assertEqual(evs[0]["chars"], len("ship it with API_KEY=leakme_9999"))
        self.assertNotIn("leakme_9999", evs[0]["prompt"])
        # and the secret is not sitting in the on-disk log either
        with open(hook.session_file(self.base, "s"), "r", encoding="utf-8") as fh:
            self.assertNotIn("leakme_9999", fh.read())

    def test_empty_prompt_ignored(self):
        hook.handle_user_prompt(self.base, {"session_id": "s", "prompt": "   "})
        self.assertEqual(alog.load_events(self.base, "s"), [])

    def test_turn_events_recorded_from_transcript(self):
        tp = self._transcript([
            {"type": "assistant", "message": {"id": "m1", "model": "claude-opus-4-8",
             "usage": {"input_tokens": 2, "output_tokens": 403,
                       "cache_read_input_tokens": 20380}}}])
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": tp})
        turns = [e for e in alog.load_events(self.base, "s") if e.get("kind") == "turn"]
        self.assertEqual(len(turns), 1)
        self.assertEqual(turns[0]["message_id"], "m1")
        self.assertEqual(turns[0]["output_tokens"], 403)

    def test_repeated_stop_does_not_double_count(self):
        # The transcript always holds the WHOLE session; a second Stop must add
        # only genuinely new turns (dedupe by message_id from the log itself).
        rows = [{"type": "assistant", "message": {"id": "m%d" % i,
                 "model": "claude-opus-4-8", "usage": {"output_tokens": 10}}}
                for i in range(2)]
        tp = self._transcript(rows)
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": tp})
        # a new turn appears, then Stop fires again over the grown transcript
        rows.append({"type": "assistant", "message": {"id": "m2",
                     "model": "claude-opus-4-8", "usage": {"output_tokens": 10}}})
        self._transcript(rows)
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": tp})
        turns = [e for e in alog.load_events(self.base, "s") if e.get("kind") == "turn"]
        self.assertEqual([t["message_id"] for t in turns], ["m0", "m1", "m2"])

    def test_missing_transcript_path_no_event(self):
        hook.handle_stop(self.base, {"session_id": "s"})
        self.assertEqual(alog.load_events(self.base, "s"), [])

    def test_seq_monotonic_across_kinds(self):
        # prompt -> tool -> turn all share one per-session monotonic seq.
        hook.handle_user_prompt(self.base, {"session_id": "s", "prompt": "go"})
        payload = {"session_id": "s", "tool_input": {"file_path": "a.py"}}
        hook.handle_pre(self.base, payload, "Write", self.work, self.salt, "w1")
        self.wf("a.py", b"x\n")
        hook.handle_post(self.base, payload, "Write", self.work, self.salt, "w1")
        tp = self._transcript([{"type": "assistant", "message": {"id": "m1",
             "model": "claude-opus-4-8", "usage": {"output_tokens": 5}}}])
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": tp})
        evs = alog.load_events(self.base, "s")
        self.assertEqual([e["seq"] for e in evs], [1, 2, 3])
        self.assertEqual([e.get("kind") for e in evs], ["prompt", None, "turn"])


class TestCost(unittest.TestCase):
    def test_price_for_prefix_and_unknown(self):
        self.assertEqual(alog.price_for("claude-opus-4-8"), (5.0, 25.0, 6.25, 0.50))
        self.assertEqual(alog.price_for("claude-haiku-4-5-20251001"),
                         (1.0, 5.0, 1.25, 0.10))
        self.assertEqual(alog.price_for("claude-fable-5"), (10.0, 50.0, 12.5, 1.0))
        self.assertIsNone(alog.price_for(None))

    def test_price_for_declines_rather_than_guessing_from_a_neighbour(self):
        """A model absent from the official pricing page must report no price, not
        borrow one from a neighbour. Fully-retired models are no longer listed
        there, so they land here rather than inheriting a same-family rate."""
        for unlisted in ("claude-opus-9", "claude-3-opus-20240229",
                         "claude-3-5-sonnet-20241022", "claude-3-haiku-20240307"):
            self.assertIsNone(alog.price_for(unlisted), unlisted)

    def test_modern_opus_is_not_priced_at_the_legacy_rate(self):
        """The regression this table was rewritten for: a bare `opus` family key
        priced 4.6/4.7/4.8/5 at the deprecated $15/$75, over-stating every modern
        Opus turn 3x. Modern Opus is $5/$25; only 4.1 and 4 keep the old rate."""
        for modern in ("claude-opus-5", "claude-opus-4-8", "claude-opus-4-7",
                       "claude-opus-4-6", "claude-opus-4-5"):
            self.assertEqual(alog.price_for(modern), (5.0, 25.0, 6.25, 0.50), modern)
        for legacy in ("claude-opus-4-1", "claude-opus-4-20250514"):
            self.assertEqual(alog.price_for(legacy)[0], 15.0, legacy)

    def test_price_for_longest_key_wins(self):
        """`opus-4` is a substring of `opus-4-8`, so a shorter (dearer) key must not
        shadow the exact one -- that is what makes one table serve both generations."""
        self.assertEqual(alog.price_for("claude-opus-4-8")[0], 5.0)
        self.assertEqual(alog.price_for("claude-opus-4-20250514")[0], 15.0)
        self.assertEqual(alog.price_for("claude-sonnet-4-6")[0], 3.0)

    def test_cache_rates_are_fixed_multiples_of_input(self):
        """Cache write is 1.25x input and cache read 0.1x input for every row, so a
        hand-edited table row cannot end up internally inconsistent."""
        for model, (inp, _out, cw, cr) in alog.MODEL_PRICING.items():
            self.assertAlmostEqual(cw, inp * 1.25, msg=model)
            self.assertAlmostEqual(cr, inp * 0.10, msg=model)

    def test_turn_cost_exact(self):
        self.assertAlmostEqual(
            alog.turn_cost({"model": "claude-opus-4-8", "input_tokens": 1_000_000}), 5.0)
        self.assertAlmostEqual(
            alog.turn_cost({"model": "claude-sonnet-5", "output_tokens": 1_000_000}), 15.0)
        self.assertAlmostEqual(
            alog.turn_cost({"model": "claude-opus-4-1", "input_tokens": 1_000_000}), 15.0)
        self.assertIsNone(alog.turn_cost({"model": "claude-opus-9",
                                          "input_tokens": 1_000_000}))

    def test_readme_example_costs_match_current_pricing(self):
        opus = {"model": "claude-opus-4-8", "input_tokens": 4,
                "output_tokens": 500, "cache_read_input_tokens": 20_000,
                "cache_creation_input_tokens": 40_000}
        haiku = {"model": "claude-haiku-4-5", "input_tokens": 800,
                 "output_tokens": 120, "cache_read_input_tokens": 2_000,
                 "cache_creation_input_tokens": 0}
        self.assertAlmostEqual(alog.turn_cost(opus), 0.27252)
        self.assertAlmostEqual(alog.turn_cost(haiku), 0.0016)
        self.assertEqual(alog.cost_summary([opus, haiku]), (63_424, 0.27412, 0))

    def test_turn_tokens_sums_all_four(self):
        ev = {"input_tokens": 1, "output_tokens": 2,
              "cache_creation_input_tokens": 3, "cache_read_input_tokens": 4}
        self.assertEqual(alog.turn_tokens(ev), 10)

    def test_short_model_strips_prefix_and_date(self):
        self.assertEqual(alog.short_model("claude-opus-4-8"), "opus-4-8")
        self.assertEqual(alog.short_model("claude-haiku-4-5-20251001"), "haiku-4-5")


class TestCostRenderCLI(StoreTestCase):
    def setUp(self):
        super().setUp()
        hook.handle_user_prompt(self.base, {"session_id": "s", "prompt": "add cost"})
        rows = [
            {"type": "assistant", "message": {"id": "m1", "model": "claude-opus-4-8",
             "usage": {"input_tokens": 2, "output_tokens": 403,
                       "cache_creation_input_tokens": 35380,
                       "cache_read_input_tokens": 20380}}},
            # An unreleased version: the case the "unknown model price" column
            # exists for. Every model that ships gets a rate; a future one has none.
            {"type": "assistant", "message": {"id": "m2", "model": "claude-opus-9",
             "usage": {"input_tokens": 10, "output_tokens": 20}}},
        ]
        tp = os.path.join(self.tmp, "t.jsonl")
        with open(tp, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": tp})

    def run_main(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.main(argv)
        return rc, buf.getvalue()

    def test_show_renders_prompt_and_turn(self):
        _, out = self.run_main(["--data", self.base, "show"])
        self.assertIn("prompt", out)
        self.assertIn('"add cost"', out)
        self.assertIn("turn", out)
        self.assertIn("opus-4-8", out)
        self.assertIn("~$", out)                    # a cost estimate is shown

    def test_cost_command_totals_and_unknown_price(self):
        _, out = self.run_main(["--data", self.base, "cost"])
        self.assertIn("opus-4-8", out)
        self.assertIn("price n/a", out)             # fable-5 has no price
        self.assertIn("TOTAL", out)
        self.assertIn("unknown model price", out)   # honest about the gap

    def test_sessions_shows_tokens_and_cost(self):
        _, out = self.run_main(["--data", self.base, "sessions"])
        self.assertIn("turns=2", out)
        self.assertIn("tokens=", out)
        self.assertIn("cost=", out)


class TestRedactionHardening(unittest.TestCase):
    """R4-1 / R4-3 / R4-8: prompt redaction gaps and prose over-masking."""

    def test_pem_private_key_masked_in_prompt(self):
        # R4-1: the file path masks private keys unconditionally; the prompt path
        # must too. Both a full BEGIN..END block and a dangling (truncated) header.
        block = ("debug this:\n-----BEGIN RSA PRIVATE KEY-----\n"
                 "MIIEpAIBAAKCAQEA_secretbody_ZZZ\n-----END RSA PRIVATE KEY-----\nthx")
        out = hook.redact_prompt(block)
        self.assertNotIn("MIIEpAIBAAKCAQEA_secretbody_ZZZ", out)
        self.assertIn("<redacted: private key>", out)
        dangling = "here: -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1_secretYYY"
        self.assertNotIn("b3BlbnNzaC1_secretYYY", hook.redact_prompt(dangling))

    def test_pem_private_key_masked_in_command(self):
        cmd = 'echo "-----BEGIN EC PRIVATE KEY-----\nkeybytes_secretQQQ\n-----END EC PRIVATE KEY-----"'
        self.assertNotIn("keybytes_secretQQQ", hook.redact_command(cmd))

    def test_prose_not_over_masked(self):
        # R4-3: ordinary prose with keyword:word must survive intact.
        for s in ("auth: yes please", "explain the token: economics",
                  "the ring Bearer carried it", "my secret: keep it simple"):
            self.assertEqual(hook.redact_prompt(s), s, s)

    def test_real_secret_values_still_masked_in_prompt(self):
        # ...but a value that looks like key material is still masked.
        for s, secret in (("api_key: aB3xK9mP2qR7wL5t", "aB3xK9mP2qR7wL5t"),
                          ("password: hunter2", "hunter2"),
                          ('token="s0m3-l0ng-t0k3n-value"', "s0m3-l0ng-t0k3n-value")):
            self.assertNotIn(secret, hook.redact_prompt(s), s)

    def test_command_bearer_still_greedy(self):
        # R4-3: commands keep greedy Bearer masking (short tokens included).
        self.assertNotIn("ABCDEF123456", hook.redact_command("curl -H 'Bearer ABCDEF123456'"))

    def test_stripe_and_jwt_shapes(self):
        # R4-8
        self.assertNotIn("abcdefghijklmnop1234",
                         hook.redact_prompt("key sk_live_" + "abcdefghijklmnop1234"))
        jwt = "eyJhbGciOiJI.eyJzdWIiOiIx.SflKxwRJSMeKKF"
        self.assertNotIn(jwt, hook.redact_prompt("token " + jwt))


class TestAlogReaderGuards(unittest.TestCase):
    """R4-6: alog cost/token readers must not crash on a hand-edited / junk log."""

    def test_non_string_model_degrades(self):
        self.assertEqual(alog.short_model(123), "?")
        self.assertIsNone(alog.price_for(123))
        self.assertIsNone(alog.turn_cost({"model": 123, "input_tokens": 5}))

    def test_non_numeric_tokens_do_not_crash(self):
        ev = {"model": "claude-opus-4-8", "input_tokens": float("nan"),
              "output_tokens": "oops", "cache_read_input_tokens": True}
        self.assertEqual(alog.turn_tokens(ev), 0)          # nan/str/bool -> 0
        self.assertEqual(alog.turn_cost(ev), 0.0)


class TestTranscriptSymlink(StoreTestCase):
    """R4-7: a symlinked transcript_path is refused (uniform read discipline)."""

    def _transcript(self, name):
        p = os.path.join(self.tmp, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "assistant", "message": {
                "id": "m1", "model": "claude-opus-4-8",
                "usage": {"output_tokens": 9}}}) + "\n")
        return p

    def test_symlinked_transcript_refused(self):
        real = self._transcript("real.jsonl")
        link = os.path.join(self.tmp, "link.jsonl")
        os.symlink(real, link)
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": link})
        self.assertEqual([e for e in alog.load_events(self.base, "s")
                          if e.get("kind") == "turn"], [])          # refused
        # the real (non-symlink) path works
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": real})
        turns = [e for e in alog.load_events(self.base, "s") if e.get("kind") == "turn"]
        self.assertEqual([t["message_id"] for t in turns], ["m1"])

    def test_cursor_advances_after_stop(self):
        real = self._transcript("t.jsonl")
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": real})
        self.assertGreater(hook.read_cursor(self.base, "s", real), 0)


class TestCursorFileIdentity(StoreTestCase):
    """Issue #6 (Low): the cursor is keyed by session_id only, so a session whose
    transcript FILE changes must not inherit the old file's offset."""

    def _transcript(self, name, message_id):
        p = os.path.join(self.tmp, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "assistant", "message": {
                "id": message_id, "model": "claude-opus-4-8",
                "usage": {"output_tokens": 9}}}) + "\n")
        return p

    def test_cursor_resets_when_transcript_path_changes(self):
        a = self._transcript("a.jsonl", "m1")
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": a})
        self.assertGreater(hook.read_cursor(self.base, "s", a), 0)
        # Same session, different transcript file: the stored offset must not apply.
        b = self._transcript("b.jsonl", "m2")
        self.assertEqual(hook.read_cursor(self.base, "s", b), 0)
        # And handle_stop on the new file records its turn from byte 0.
        hook.handle_stop(self.base, {"session_id": "s", "transcript_path": b})
        turns = [e for e in alog.load_events(self.base, "s")
                 if e.get("kind") == "turn"]
        self.assertEqual([t["message_id"] for t in turns], ["m1", "m2"])
        # The cursor now belongs to the new path.
        self.assertGreater(hook.read_cursor(self.base, "s", b), 0)
        self.assertEqual(hook.read_cursor(self.base, "s", a), 0)

    def test_legacy_cursor_without_path_resets_to_zero(self):
        # A cursor written by an older version has no "path" field: reading it
        # must reset to 0 (safe side -- a re-read is deduped by the turn gate).
        a = self._transcript("a.jsonl", "m1")
        cur = hook._cursor_path(self.base, "s")
        with open(cur, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"offset": 5}))
        self.assertEqual(hook.read_cursor(self.base, "s", a), 0)

    def test_cursor_write_records_path(self):
        hook.write_cursor(self.base, "s", 42, "/t/x.jsonl")
        with open(hook._cursor_path(self.base, "s"), encoding="utf-8") as fh:
            obj = json.loads(fh.read())
        self.assertEqual(obj, {"offset": 42, "path": "/t/x.jsonl"})


class TestTier1SecurityFixes(StoreTestCase):
    """Regressions for the pre-publish adversarial review's Tier-1 findings."""

    def _sessions_text(self):
        import glob
        out = ""
        for f in glob.glob(os.path.join(self.base, "sessions", "*.ndjson")):
            with open(f, encoding="utf-8") as fh:
                out += fh.read()
        return out

    def test_l1_url_credential_masked_across_truncation_boundary(self):
        # L1: a URL credential whose closing '@' falls beyond the length cap used to
        # leak because truncation ran BEFORE redaction. Redact-first masks it.
        pw = "S3cr3tPassw0rd12345"
        pad = "x" * (hook.MAX_COMMAND_CHARS - len("echo ")
                     - len("https://user:") - len(pw))
        cmd = "echo " + pad + "https://user:" + pw + "@evil.example/api"
        self.assertGreater(len(cmd), hook.MAX_COMMAND_CHARS)  # '@' is past the cap
        self.assertNotIn(pw, hook.redact_command(cmd))
        # same on the prompt path
        ppad = "y" * (hook.MAX_PROMPT_CHARS - len("postgres://u:") - len(pw))
        prompt = ppad + "postgres://u:" + pw + "@h/db"
        self.assertNotIn(pw, hook.redact_prompt(prompt))

    def test_l1_url_cred_regex_is_linear(self):
        # #9: URL_CRED_RE must not backtrack quadratically on long '://'-free text
        # (it now scans the UNtruncated string). Bounded scheme run keeps it linear.
        big = "a" * 40000
        t0 = time.time()
        hook.URL_CRED_RE.sub("", big)
        self.assertLess(time.time() - t0, 1.0)

    def test_l4_symlink_not_followed_to_target_bytes(self):
        # L4: opening O_NOFOLLOW means a symlink (incl. one swapped in after a
        # classify stat) is rejected as non-regular, never read to its target.
        target = self.wf("secret_target", b"AKIA" + b"ABCDEFGHIJKLMNOP super secret\n")
        link = os.path.join(self.work, "innocent.txt")
        os.symlink(target, link)
        rec = hook.snapshot_file(link, self.salt, hook.is_sensitive("innocent.txt"))
        self.assertEqual(rec.get("kind"), "non-regular")
        self.assertIsNone(rec.get("sha"))
        self.assertFalse(self.store_contains(b"super secret"))

    def test_c1_stdin_text_decode_failure_does_not_crash(self):
        # C1: sys.stdin.read() decodes with the process locale; under a non-UTF-8
        # locale an ordinary non-ASCII payload raises and used to crash the hook.
        # main() now reads bytes and decodes utf-8/replace, so it fails open AND
        # still records the event.
        import sys
        payload = json.dumps({
            "hook_event_name": "UserPromptSubmit", "session_id": "s1",
            "cwd": self.work, "prompt": "このファイルを直して",
        }).encode("utf-8")

        class FakeStdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

            def read(self):
                raise UnicodeDecodeError("shift_jis", b"", 0, 1, "illegal multibyte")

        old_stdin = sys.stdin
        old_env = os.environ.get("ALOG_DATA")
        os.environ["ALOG_DATA"] = self.base
        try:
            sys.stdin = FakeStdin(payload)
            rc = hook.main()
        finally:
            sys.stdin = old_stdin
            if old_env is None:
                os.environ.pop("ALOG_DATA", None)
            else:
                os.environ["ALOG_DATA"] = old_env
        self.assertEqual(rc, 0)                       # did not crash
        self.assertIn('"kind": "prompt"', self._sessions_text())  # and recorded it


class TestTier234Fixes(StoreTestCase):
    """Regressions for the Tier 2/3/4 findings (audit correctness, fail-open, perf)."""

    def _run_main(self, payload):
        import sys

        class FakeStdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        old_stdin = sys.stdin
        old_env = os.environ.get("ALOG_DATA")
        os.environ["ALOG_DATA"] = self.base
        try:
            sys.stdin = FakeStdin(json.dumps(payload).encode("utf-8"))
            return hook.main()
        finally:
            sys.stdin = old_stdin
            if old_env is None:
                os.environ.pop("ALOG_DATA", None)
            else:
                os.environ["ALOG_DATA"] = old_env

    # ---- Tier 3: fail-open (must never crash / silently drop) ----

    def test_t3a_non_string_event_name_no_crash(self):
        rc = self._run_main({"hook_event_name": ["PreToolUse"],  # unhashable
                             "cwd": self.work, "session_id": "s1"})
        self.assertEqual(rc, 0)

    def test_t3b_non_string_tool_name_no_crash(self):
        rc = self._run_main({"hook_event_name": "PreToolUse", "tool_name": ["Bash"],
                             "cwd": self.work, "session_id": "s1", "tool_input": {}})
        self.assertEqual(rc, 0)

    def test_t3c_non_dict_tool_input_records_event(self):
        # A non-dict tool_input used to raise .get() -> caught fail-open -> the whole
        # event silently vanished. It must be coerced and the event recorded.
        rc = self._run_main({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                             "cwd": self.work, "session_id": "s1",
                             "tool_input": ["not", "a", "dict"], "tool_use_id": "x"})
        self.assertEqual(rc, 0)
        evs = hook.read_session_events(self.base, "s1")
        self.assertTrue(any(e.get("tool") == "Bash" for e in evs))

    # ---- Tier 2a: a non-UTF-8 filename must not drop the whole event ----

    def test_t2a_non_utf8_filename_keeps_whole_event(self):
        bad = "extracted\udc80name.txt"          # a lone surrogate = non-UTF-8 name
        ev = {"seq": 1, "session": "s1", "tool": "Bash", "changes": [
            {"path": bad, "status": "added"},
            {"path": "normal.txt", "status": "added"}]}
        hook._append_event(self.base, "s1", ev)
        evs = hook.read_session_events(self.base, "s1")
        self.assertEqual(len(evs), 1)             # the event survived, not dropped
        self.assertEqual(len(evs[0]["changes"]), 2)   # BOTH changes, not just the bad one lost

    # ---- Tier 2b: pop_pending correlation invariants ----

    def test_t2b_primary_id_requires_matching_tool(self):
        hook.push_pending(self.base, "s1",
                          {"id": "A", "tool": "Edit", "file_path": "f", "before": {}})
        # same id, DIFFERENT tool -> must not pair (would fabricate Bash-vs-Edit diff)
        self.assertIsNone(hook.pop_pending(self.base, "s1", "Bash", None, "A"))
        # same id + same tool -> pairs correctly
        self.assertIsNotNone(hook.pop_pending(self.base, "s1", "Edit", "f", "A"))

    def test_t2b_legacy_does_not_steal_id_tagged_pre(self):
        hook.push_pending(self.base, "s1",
                          {"id": "A", "tool": "Edit", "file_path": "f", "before": {}})
        # an id-LESS Post must not hijack an id-tracked Pre via the legacy LIFO scan
        self.assertIsNone(hook.pop_pending(self.base, "s1", "Edit", "f", None))

    # ---- Tier 2c: a concurrent Bash must not be credited as exclusive ----

    def test_t2c_concurrent_bash_change_not_exclusive(self):
        def pl(cmd="sh script"):
            return {"session_id": "s1", "tool_input": {"command": cmd}, "cwd": self.work}
        hook.handle_pre(self.base, pl(), "Bash", self.work, self.salt, "b1")
        hook.handle_pre(self.base, pl(), "Bash", self.work, self.salt, "b2")
        with open(os.path.join(self.work, "Y.txt"), "w") as fh:
            fh.write("y")
        hook.handle_post(self.base, pl(), "Bash", self.work, self.salt, "b2")
        with open(os.path.join(self.work, "X.txt"), "w") as fh:
            fh.write("x")
        hook.handle_post(self.base, pl(), "Bash", self.work, self.salt, "b1")
        evs = hook.read_session_events(self.base, "s1")
        b1 = [e for e in evs if e.get("tool_use_id") == "b1"][0]
        by_path = {c["path"]: c for c in b1["changes"]}
        # Y.txt was created by the concurrent bash2, not b1: never 'exclusive'.
        self.assertIn("Y.txt", by_path)
        self.assertNotEqual(by_path["Y.txt"].get("attribution"), "exclusive")

    # ---- Tier 2d: a Bash-created symlink is no longer invisible ----

    def test_t2d_new_symlink_visible_as_added(self):
        with open(os.path.join(self.work, "a.txt"), "w") as fh:
            fh.write("hi")
        before = hook.snapshot_tree(self.base, self.work, self.salt, "s1")
        os.symlink("/etc/hostname", os.path.join(self.work, "link"))
        after = hook.snapshot_tree(self.base, self.work, self.salt, "s1")
        ch = {c["path"]: c["status"]
              for c in hook.build_changes(before, after, True, None, True, [])}
        self.assertEqual(ch.get("link"), "added")

    def test_t2d_regular_to_symlink_is_typechange(self):
        f = os.path.join(self.work, "config")
        with open(f, "w") as fh:
            fh.write("real")
        before = hook.snapshot_tree(self.base, self.work, self.salt, "s2")
        os.remove(f)
        os.symlink("/etc/hostname", f)
        after = hook.snapshot_tree(self.base, self.work, self.salt, "s2")
        ch = {c["path"]: c["status"]
              for c in hook.build_changes(before, after, True, None, True, [])}
        self.assertEqual(ch.get("config"), "typechange")   # not a fabricated 'deleted'

    def test_t2d_stable_symlink_not_noisy_typechange(self):
        # A symlink that does NOT change must read as unchanged, not typechange on
        # every Bash call (that would be constant noise in a repo with symlinks).
        os.symlink("/etc/hostname", os.path.join(self.work, "stable"))
        before = hook.snapshot_tree(self.base, self.work, self.salt, "s3")
        after = hook.snapshot_tree(self.base, self.work, self.salt, "s3")
        ch = {c["path"]: c["status"]
              for c in hook.build_changes(before, after, True, None, True, [])}
        self.assertEqual(ch.get("stable"), "read")


class TestTier5678Fixes(StoreTestCase):
    """Regressions for the Tier 5/6/7/8 findings (packaging, hygiene, quality, injection)."""

    # ---- Tier 5: SubagentStop must be wired in the shipped snippet ----

    def test_t5a_subagentstop_wired_in_settings_snippet(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "settings-snippet.json"), encoding="utf-8") as fh:
            snippet = json.load(fh)
        self.assertIn("SubagentStop", snippet["hooks"])
        self.assertIn("SubagentStop", hook.NONTOOL_EVENTS)  # and the hook handles it

    # ---- Tier 6a: token counts clamp to non-negative ----

    def test_t6a_negative_token_clamped_to_zero(self):
        self.assertEqual(hook._tok_int({"k": -5}, "k"), 0)      # would invert cost
        self.assertEqual(hook._tok_int({"k": -1.0}, "k"), 0)
        self.assertEqual(hook._tok_int({"k": 12}, "k"), 12)

    # ---- Tier 6b: write paths self-heal loosened permissions ----

    def test_t6b_log_permissions_self_heal(self):
        hook._append_event(self.base, "s", {"seq": 1, "changes": []})
        log = hook.session_file(self.base, "s")
        os.chmod(log, 0o644)                                    # loosen it
        hook._append_event(self.base, "s", {"seq": 2, "changes": []})  # heals on next write
        self.assertEqual(os.stat(log).st_mode & 0o077, 0, "log must re-tighten to 0600")

    def test_t6b_cursor_permissions_self_heal(self):
        hook.write_cursor(self.base, "s", 10, "/t/a.jsonl")
        cur = hook._cursor_path(self.base, "s")
        os.chmod(cur, 0o644)
        hook.write_cursor(self.base, "s", 20, "/t/a.jsonl")
        self.assertEqual(os.stat(cur).st_mode & 0o077, 0)

    # ---- Tier 7a: prose with trailing punctuation is not over-masked ----

    def test_t7a_prose_trailing_punctuation_survives(self):
        self.assertEqual(hook.redact_prompt("auth: yes."), "auth: yes.")
        self.assertEqual(hook.redact_prompt("the token: economics,"),
                         "the token: economics,")
        # real key material is still masked
        self.assertNotIn("aB3xK9mZ1qW8vT2p0",
                         hook.redact_prompt("api_key: aB3xK9mZ1qW8vT2p0"))

    # ---- Tier 8: terminal control characters are neutralised in output ----

    def test_t8_safe_strips_terminal_control_chars(self):
        self.assertNotIn("\x1b", alog._safe("x\x1b[31mRED\x1b[0m"))   # ANSI colour
        self.assertNotIn("\r", alog._safe("overwrite\rme"))          # carriage return
        self.assertNotIn("\x07", alog._safe("bell\x07"))             # BEL
        self.assertEqual(alog._safe("normal/path-1.txt"), "normal/path-1.txt")
        self.assertEqual(alog._safe("keep\ttab\nnl"), "keep\ttab\nnl")  # \t,\n kept

    def test_t8_show_output_has_no_escape_from_crafted_path(self):
        # A change whose path carries an ANSI escape must not reach the terminal raw.
        ev = {"seq": 1, "session": "s", "tool": "Write",
              "file_path": "eviltxt", "had_before": True,
              "changes": [{"path": "evil\x1b[2Jname.txt", "status": "added",
                           "before": None, "after": None, "sensitive": False}]}
        hook._append_event(self.base, "s", ev)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_show(self.base, "s", False)
        self.assertNotIn("\x1b", buf.getvalue())


class TestPostFixReviewFindings(StoreTestCase):
    """Regressions for the 13 findings of the post-Tier1-8 adversarial review
    (wf_0fb5088b). Each test targets one finding and was confirmed to FAIL on the
    pre-fix d409f8a code before the corresponding fix landed."""

    # ---- Finding 1 (HIGH): in-worktree store is never self-snapshotted ----

    def test_f1_in_worktree_store_not_walked(self):
        # ALOG_DATA inside the worktree under a NON-'.alog' name must be pruned from
        # the tree walk by its real path, so the store never re-snapshots itself
        # (quadratic growth) and the salt file is never digested with itself.
        store = os.path.join(self.work, "audit")     # not named '.alog'
        hook.ensure_dirs(store)
        salt = hook.get_salt(store)
        self.wf("app.py", b"print('hi')\n")
        paths = hook.walk_worktree(self.work, store)
        rels = {hook.rel_to_cwd(self.work, p) for p in paths}
        self.assertIn("app.py", rels)
        self.assertFalse(any(r.startswith("audit/") or r.startswith("audit" + os.sep)
                             for r in rels), "the store dir must not be walked")
        snap = hook.snapshot_tree(store, self.work, salt, "s1")
        self.assertNotIn("audit/salt", snap)

    # ---- Finding 4: a truncated salt is healed, never returned short ----

    def test_f4_zero_byte_salt_is_healed(self):
        base = os.path.join(self.tmp, "store4")
        hook.ensure_dirs(base)
        salt_path = os.path.join(base, "salt")
        with open(salt_path, "wb"):
            pass                                     # a 0-byte salt (dead writer)
        self.assertEqual(os.path.getsize(salt_path), 0)
        got = hook.get_salt(base)
        self.assertGreaterEqual(len(got), 16, "must never return a <16-byte salt")
        self.assertGreaterEqual(os.path.getsize(salt_path), 16, "the file is healed")
        # a healed salt yields a genuinely salted (non-sha256(content)) digest
        digest = hook.sensitive_digest(got, b"secret")
        self.assertNotEqual(digest, hook.sensitive_digest(b"", b"secret"))

    # ---- Finding 5: a repointed symlink surfaces as 'modified', not 'read' ----

    def test_f5_symlink_repoint_is_modified(self):
        link = os.path.join(self.work, "link")
        os.symlink("./safe.txt", link)
        before = hook.snapshot_tree(self.base, self.work, self.salt, "s5")
        os.remove(link)
        os.symlink("/etc/shadow", link)              # repoint, still a symlink
        after = hook.snapshot_tree(self.base, self.work, self.salt, "s5")
        ch = {c["path"]: c["status"]
              for c in hook.build_changes(before, after, True, None, True, [])}
        self.assertEqual(ch.get("link"), "modified",
                         "a symlink retarget must not hide as an unchanged 'read'")

    def test_f5_records_link_target(self):
        link = os.path.join(self.work, "l")
        os.symlink("/etc/hostname", link)
        rec = hook.snapshot_file(link, self.salt, False)
        self.assertEqual(rec.get("kind"), "non-regular")
        self.assertEqual(rec.get("link_target"), "/etc/hostname")

    # ---- Finding 6: a concurrent Read cannot claim a Bash write ----

    def test_f6_concurrent_read_does_not_claim_bash_write(self):
        def bash_pl(cmd="sh w.sh"):
            return {"session_id": "s6", "tool_input": {"command": cmd}, "cwd": self.work}
        read_pl = {"session_id": "s6", "tool_input": {"file_path": "foo.py"},
                   "cwd": self.work}
        hook.handle_pre(self.base, bash_pl(), "Bash", self.work, self.salt, "b1")
        # a Read of foo.py posts INSIDE the bash window (Pre+Post)
        hook.handle_pre(self.base, read_pl, "Read", self.work, self.salt, "r1")
        hook.handle_post(self.base, read_pl, "Read", self.work, self.salt, "r1")
        with open(os.path.join(self.work, "foo.py"), "w") as fh:
            fh.write("changed")                      # the Bash genuinely writes foo.py
        hook.handle_post(self.base, bash_pl(), "Bash", self.work, self.salt, "b1")
        evs = hook.read_session_events(self.base, "s6")
        b1 = [e for e in evs if e.get("tool_use_id") == "b1"][0]
        foo = {c["path"]: c for c in b1["changes"]}.get("foo.py")
        self.assertIsNotNone(foo)
        self.assertNotEqual(foo.get("attribution"), "claimed_by_concurrent",
                            "a read-only tool must not disown the Bash write")

    # ---- Finding 7: a deleted process cwd + missing payload cwd fails open ----

    def test_f7_getcwd_failure_fails_open(self):
        import sys

        class FakeStdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        # payload has NO cwd; force os.getcwd() to raise as if the cwd was deleted.
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Read",
                   "session_id": "s7", "tool_input": {"file_path": "x"}}
        old_stdin, old_getcwd = sys.stdin, os.getcwd
        old_env = os.environ.get("ALOG_DATA")
        os.environ["ALOG_DATA"] = self.base
        try:
            sys.stdin = FakeStdin(json.dumps(payload).encode("utf-8"))
            os.getcwd = lambda: (_ for _ in ()).throw(FileNotFoundError("cwd gone"))
            self.assertEqual(hook.main(), 0, "must return 0, not crash")
        finally:
            sys.stdin, os.getcwd = old_stdin, old_getcwd
            if old_env is None:
                os.environ.pop("ALOG_DATA", None)
            else:
                os.environ["ALOG_DATA"] = old_env

    # ---- Finding 8: a shrunk transcript resets the cursor (no stranding) ----

    def test_f8_shrunk_transcript_resets_offset(self):
        p = os.path.join(self.tmp, "t.jsonl")
        line = json.dumps({"type": "assistant", "message": {
            "id": "m1", "model": "claude-opus-4-8", "usage": {"output_tokens": 5}}}) + "\n"
        with open(p, "w") as fh:
            fh.write(line)
        # a stale cursor far beyond the (now short) file: must not seek past EOF and
        # freeze -- it resets to 0 and re-reads the turn.
        turns, off = hook.parse_transcript_turns(p, 10_000)
        self.assertEqual(len(turns), 1)
        self.assertEqual(turns[0]["message_id"], "m1")
        self.assertLessEqual(off, os.path.getsize(p))

    # ---- Finding 9: handle_stop still records turns (parse moved off-lock) ----

    def test_f9_handle_stop_records_turns_outside_lock(self):
        p = os.path.join(self.tmp, "t9.jsonl")
        with open(p, "w") as fh:
            fh.write(json.dumps({"type": "assistant", "message": {
                "id": "mm", "model": "claude-haiku-4-5",
                "usage": {"input_tokens": 3, "output_tokens": 7}}}) + "\n")
        hook.handle_stop(self.base, {"session_id": "s9", "transcript_path": p})
        turns = [e for e in hook.read_session_events(self.base, "s9")
                 if e.get("kind") == "turn"]
        self.assertEqual(len(turns), 1)
        self.assertEqual(turns[0]["message_id"], "mm")

    # ---- Finding 10: a newline in a path cannot forge a timeline line ----

    def test_f10_newline_in_path_cannot_forge_line(self):
        forged = "notes.txt\n          A prod.env  ⚠ sensitive"
        ev = {"seq": 1, "session": "s", "tool": "Write", "file_path": "notes.txt",
              "had_before": True, "changes": [
                  {"path": forged, "status": "added", "before": None, "after": None,
                   "sensitive": False}]}
        hook._append_event(self.base, "s", ev)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_show(self.base, "s", False)
        # the forged content stays on ONE physical line (no injected second line)
        change_lines = [ln for ln in buf.getvalue().splitlines() if "prod.env" in ln]
        self.assertTrue(change_lines)
        for ln in change_lines:
            self.assertIn("notes.txt", ln, "the path must not be split across lines")

    def test_f10_safe_inline_collapses_newlines(self):
        self.assertNotIn("\n", alog._safe_inline("a\nb"))
        self.assertNotIn("\r", alog._safe_inline("a\rb"))

    # ---- Finding 11: cmd_cost sanitizes the model name ----

    def test_f11_cost_sanitizes_model(self):
        for mid in ("m1", "m2"):
            hook._append_event(self.base, "s", {
                "seq": 1, "session": "s", "kind": "turn", "message_id": mid,
                "model": "claude-opus\x1b[31m", "input_tokens": 1, "output_tokens": 1,
                "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_cost(self.base, "s")
        self.assertNotIn("\x1b", buf.getvalue())

    # ---- Finding 12: the empty-state hint names the real settings file ----

    def test_f12_cost_empty_hint_names_real_file(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_cost(self.base, "s-none")       # no turn events
        out = buf.getvalue()
        self.assertIn("settings-snippet.json", out)
        self.assertNotIn("settings.example.json", out)
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertTrue(os.path.exists(os.path.join(repo_root, "settings-snippet.json")))

    # ---- Finding 13: a sensitive file is not double-counted ----

    def test_f13_no_double_count_relative_token(self):
        # './.env' in a command + the change record for '.env' must count ONCE.
        self.wf(".env", b"SECRET=x\n")
        pl = {"session_id": "s13", "tool_input": {"command": "cat ./.env >> ./.env"},
              "cwd": self.work}
        hook.handle_pre(self.base, pl, "Bash", self.work, self.salt, "c1")
        with open(os.path.join(self.work, ".env"), "a") as fh:
            fh.write("MORE=y\n")
        hook.handle_post(self.base, pl, "Bash", self.work, self.salt, "c1")
        evs = hook.read_session_events(self.base, "s13")
        ev = [e for e in evs if e.get("tool_use_id") == "c1"][0]
        # the command-ref marker is normalized to '.env' (matches the change path)
        self.assertIn(".env", ev.get("cmd_sensitive", []))
        self.assertNotIn("./.env", ev.get("cmd_sensitive", []))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_audit(self.base, "s13", False)
        out = buf.getvalue()
        # exactly one sensitive access for the single file (not 2)
        self.assertIn("1 sensitive access(es)", out)


class TestSecondReviewFindings(StoreTestCase):
    """Regressions for the SECOND adversarial review (wf_f76ad071). Several of these
    target defects introduced by the first-pass fixes; each was confirmed to FAIL on
    the d2dd10c code before the corresponding fix landed."""

    # ---- R2: Google AIza key covered by command redaction ----

    def test_r2_google_key_redacted_in_command(self):
        key = "AIza" + "b" * 35
        out = hook.redact_command("curl https://api?key=" + key)
        self.assertNotIn(key, out)
        self.assertIn("<redacted>", out)

    # ---- R3: a NAME-sensitive read surfaces in the audit view / --fail-on-hit ----

    def test_r3_sensitive_read_shows_in_audit(self):
        self.wf(".env", b"TOKEN=ghp_" + b"a" * 30 + b"\n")
        pl = {"session_id": "s3", "tool_input": {"file_path": ".env"}, "cwd": self.work}
        hook.handle_pre(self.base, pl, "Read", self.work, self.salt, "r1")
        hook.handle_post(self.base, pl, "Read", self.work, self.salt, "r1")
        ev = [e for e in hook.read_session_events(self.base, "s3")
              if e.get("tool_use_id") == "r1"][0]
        ch = ev["changes"][0]
        self.assertTrue(ch.get("redacted"))
        self.assertTrue(ch.get("sensitive"))
        self.assertTrue(alog.is_agent_sensitive(ev, ch), "a read secret must count")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.cmd_audit(self.base, "s3", False, fail_on_hit=True)
        self.assertNotIn("(none)", buf.getvalue())
        self.assertEqual(rc, 2, "--fail-on-hit must trip on a sensitive read")

    # ---- R4 (HIGH): a concurrent Bash's whole-tree 'read' must not claim a write ----

    def test_r4_concurrent_bash_read_does_not_claim_write(self):
        self.wf(".env", b"SECRET=v0\n")
        self.wf("y.txt", b"y0\n")

        def pl(cmd="sh s"):
            return {"session_id": "s4", "tool_input": {"command": cmd}, "cwd": self.work}
        hook.handle_pre(self.base, pl(), "Bash", self.work, self.salt, "A")   # window opens
        hook.handle_pre(self.base, pl(), "Bash", self.work, self.salt, "B")
        with open(os.path.join(self.work, "y.txt"), "w") as fh:
            fh.write("y1\n")                       # B modifies only y.txt (observes .env)
        hook.handle_post(self.base, pl(), "Bash", self.work, self.salt, "B")
        with open(os.path.join(self.work, ".env"), "w") as fh:
            fh.write("SECRET=v1\n")                # A genuinely rewrites .env
        hook.handle_post(self.base, pl(), "Bash", self.work, self.salt, "A")
        evs = hook.read_session_events(self.base, "s4")
        a = [e for e in evs if e.get("tool_use_id") == "A"][0]
        env = {c["path"]: c for c in a["changes"]}.get(".env")
        self.assertEqual(env.get("status"), "modified")
        # A genuine concurrent Bash can never PROVE it authored a path (its whole-tree
        # diff only shows the tree changed), so it never claims: A's real .env write
        # must not be disowned via 'claimed_by_concurrent'. Honest outcome is
        # 'ambiguous' (see test_f3_concurrent_bash_write_interleave for the harder
        # interleaving that the earlier read-only gate missed).
        self.assertNotEqual(env.get("attribution"), "claimed_by_concurrent")

    # ---- R5: a relative cwd + deleted process cwd fails open ----

    def test_r5_relative_cwd_getcwd_failure_fails_open(self):
        import sys

        class FakeStdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        payload = {"hook_event_name": "PreToolUse", "tool_name": "Read",
                   "session_id": "s5", "tool_input": {"file_path": "x"},
                   "cwd": "some/relative/dir"}          # RELATIVE -> abspath calls getcwd
        old_stdin, old_getcwd = sys.stdin, os.getcwd
        old_env = os.environ.get("ALOG_DATA")
        os.environ["ALOG_DATA"] = self.base
        try:
            sys.stdin = FakeStdin(json.dumps(payload).encode("utf-8"))
            os.getcwd = lambda: (_ for _ in ()).throw(FileNotFoundError("cwd gone"))
            self.assertEqual(hook.main(), 0)
        finally:
            sys.stdin, os.getcwd = old_stdin, old_getcwd
            if old_env is None:
                os.environ.pop("ALOG_DATA", None)
            else:
                os.environ["ALOG_DATA"] = old_env

    # ---- R6: corrupt token fields don't crash the reader ----

    def test_r6_render_and_cost_tolerate_corrupt_tokens(self):
        ev = {"seq": 1, "session": "s", "kind": "turn", "message_id": "m",
              "model": "claude-opus-4-8", "input_tokens": float("inf"),
              "output_tokens": float("nan"), "cache_read_input_tokens": "x",
              "cache_creation_input_tokens": 0}
        hook._append_event(self.base, "s6", ev)
        for fn in (lambda: alog.cmd_show(self.base, "s6", False),
                   lambda: alog.cmd_cost(self.base, "s6")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(fn(), 0)            # renders, does not raise

    # ---- R7: a crafted session id can't inject terminal escapes ----

    def test_r7_session_id_sanitized_in_output(self):
        evil = "evil\x1b[31mX"
        hook._append_event(self.base, evil, {"seq": 1, "session": evil, "changes": []})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_sessions(self.base)
        self.assertNotIn("\x1b", buf.getvalue())
        self.assertNotIn("\x1b", alog.sess_tag({"session": evil}, True))

    # ---- R8: a malformed session id never aborts all recording ----

    def test_r8_non_string_session_id_no_raise(self):
        self.assertEqual(hook._safe_session(12345), hook._safe_session(12345))  # stable
        self.assertTrue(hook._safe_session([1, 2]))                            # no raise
        self.assertTrue(hook._safe_session("\ud800abc"))                       # surrogate

    def test_r8_int_session_records_events(self):
        pl = {"session_id": 777, "tool_input": {"command": "echo hi"}, "cwd": self.work}
        hook.handle_pre(self.base, pl, "Bash", self.work, self.salt, "x")
        hook.handle_post(self.base, pl, "Bash", self.work, self.salt, "x")
        evs = hook.read_session_events(self.base, 777)
        self.assertTrue(any(e.get("tool") == "Bash" for e in evs))

    # ---- R9: packaging nits ----

    def test_r9_sdist_includes_contributing(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "pyproject.toml"), encoding="utf-8") as fh:
            txt = fh.read()
        self.assertIn("CONTRIBUTING.md", txt)

    def test_r9_readme_has_no_invalid_runpip(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "README.md"), encoding="utf-8") as fh:
            self.assertNotIn("runpip", fh.read())


class TestThirdReviewFindings(StoreTestCase):
    """Regressions for the THIRD adversarial review (wf_509fbd2a). Includes the
    completion of the R4 concurrent-Bash fix and the R8 injectivity regression; each
    was confirmed to FAIL on the pre-fix tree before its fix landed."""

    # ---- F1 (MUST): connection-string creds never at rest (structural now) ----

    def test_f1_url_cred_in_file_never_at_rest(self):
        # v0.2: no content is stored for ANY file, so the old sniff-based
        # withholding test reduces to the structural no-bytes-at-rest invariant.
        p = self.wf("database.yml",
                    b"prod:\n  url: postgres://appuser:Sup3rSecretDbPass@db.internal:5432/prod\n")
        rec = hook.snapshot_file(p, self.salt, False)
        self.assertTrue(rec["sha"].startswith("D:"))
        self.assertFalse(self.store_contains(b"Sup3rSecretDbPass"))

    # ---- F2: URL_CRED_RE masks a whole @/:-bearing password ----

    def test_f2_url_password_with_at_fully_masked(self):
        out = hook.redact_command("mongodb+srv://admin:MyP@ssw0rd@cluster0.mongodb.net/db")
        self.assertNotIn("ssw0rd", out)          # the tail after the inner '@' too
        self.assertIn("<redacted>", out)
        self.assertIn("@cluster0.mongodb.net", out)   # host preserved

    def test_f2_url_password_with_colon_masked(self):
        out = hook.redact_command("redis://user:pa:ss@host:6379")
        self.assertNotIn("pa:ss", out)
        self.assertIn("<redacted>", out)

    # ---- F2b: a webhook URL hides its credential in the path ----

    def test_f2b_slack_webhook_token_masked(self):
        out = hook.redact_command(
            # Short segments on purpose: a realistically shaped webhook is caught by
            # GitHub push protection even as a test fixture.
            "curl -X POST https://hooks.slack.com/services/T0/B0/TOKEN123 -d msg")
        self.assertNotIn("TOKEN123", out)                     # the posting credential
        self.assertIn("https://hooks.slack.com/services/", out)   # where, still visible
        self.assertIn("<redacted>", out)

    def test_f2b_discord_webhook_token_masked(self):
        out = hook.redact_command(
            "curl https://discord.com/api/webhooks/123456789/AbCdEfGhIjKlMnOpQrStUvWxYz")
        self.assertNotIn("AbCdEfGhIjKlMnOpQrStUvWxYz", out)
        self.assertIn("https://discord.com/api/webhooks/", out)

    def test_f2b_webhook_without_scheme_or_with_port_masked(self):
        # The same URL shows up scheme-less in logs, as http://, and with an explicit :443.
        for text in ("posted to hooks.slack.com/services/T0/B0/XXXXXXXXXXXX",
                     "curl http://hooks.slack.com/services/T0/B0/XXXXXXXXXXXX",
                     "curl https://hooks.slack.com:443/services/T0/B0/XXXXXXXXXXXX"):
            out = hook.redact_command(text)
            self.assertNotIn("XXXXXXXXXXXX", out, text)
            self.assertIn("<redacted>", out, text)

    def test_f2b_webhook_prefix_alone_not_masked(self):
        # Nothing after the prefix is not a credential; masking it would be noise.
        plain = "docs: https://hooks.slack.com/services/"
        self.assertEqual(hook.redact_command(plain), plain)

    def test_f2b_ordinary_url_untouched(self):
        out = hook.redact_command("curl https://api.github.com/repos/o/r/issues")
        self.assertEqual(out, "curl https://api.github.com/repos/o/r/issues")

    # ---- F3 (HIGH): complete the R4 fix -- a concurrent Bash never claims ----

    def test_f3_concurrent_bash_write_interleave(self):
        # The harder interleaving the read-only gate missed: A writes .env BEFORE
        # B-Post, so B records .env as 'modified' (an authored status). A concurrent
        # Bash still cannot prove it authored .env, so A's real write must NOT be
        # stamped claimed_by_concurrent.
        self.wf(".env", b"SECRET=v0\n")

        def pl(cmd="sh s"):
            return {"session_id": "s3b", "tool_input": {"command": cmd}, "cwd": self.work}
        hook.handle_pre(self.base, pl(), "Bash", self.work, self.salt, "A")
        hook.handle_pre(self.base, pl(), "Bash", self.work, self.salt, "B")
        with open(os.path.join(self.work, ".env"), "w") as fh:
            fh.write("SECRET=v1\n")               # A is the real author
        hook.handle_post(self.base, pl(), "Bash", self.work, self.salt, "B")  # B sees .env modified
        hook.handle_post(self.base, pl(), "Bash", self.work, self.salt, "A")
        a = [e for e in hook.read_session_events(self.base, "s3b")
             if e.get("tool_use_id") == "A"][0]
        env = {c["path"]: c for c in a["changes"]}.get(".env")
        self.assertEqual(env.get("status"), "modified")
        self.assertNotEqual(env.get("attribution"), "claimed_by_concurrent",
                            "a concurrent Bash's own 'modified' diff is not authorship proof")

    # ---- F4: nseq boundary captured before the snapshot ----

    def test_f4_event_posted_during_snapshot_is_in_window(self):
        # Inject a concurrent single-file Post DURING the Bash before-snapshot. Its
        # seq must fall inside the Bash's overlap window (claimed_by_concurrent), which
        # only holds if nseq_at_pre was captured BEFORE the snapshot (not after).
        self.wf("shared.txt", b"v0\n")
        orig = hook._snapshot
        state = {"injected": False}

        def spy(base, tool, ti, cwd, salt, session):
            if tool == "Bash" and not state["injected"]:
                state["injected"] = True
                hook._append_event(base, session, {
                    "seq": hook.next_seq(base, session), "session": session,
                    "tool": "Edit", "tool_use_id": "e1", "file_path": "shared.txt",
                    # sensitive Edit change whose FINAL state matches the Bash's after
                    # (salted digest of "v1\n"), so the claim fires: a claim requires
                    # same-final-state + sensitive (W3 + digest-match gates).
                    "changes": [{"path": "shared.txt", "status": "modified",
                                 "sensitive": True, "redacted": True,
                                 "after": self.dg(b"v1\n")}]})
            return orig(base, tool, ti, cwd, salt, session)

        pl = {"session_id": "s4b", "tool_input": {"command": "sh s"}, "cwd": self.work}
        hook._snapshot = spy
        try:
            hook.handle_pre(self.base, pl, "Bash", self.work, self.salt, "A")
        finally:
            hook._snapshot = orig
        with open(os.path.join(self.work, "shared.txt"), "w") as fh:
            fh.write("v1\n")                       # A modifies the same path
        hook.handle_post(self.base, pl, "Bash", self.work, self.salt, "A")
        a = [e for e in hook.read_session_events(self.base, "s4b")
             if e.get("tool_use_id") == "A"][0]
        sh = {c["path"]: c for c in a["changes"]}.get("shared.txt")
        self.assertEqual(sh.get("attribution"), "claimed_by_concurrent",
                         "an Edit posted during the snapshot must be inside the window")

    # ---- F5: skip-dir blind spot documented ----

    def test_f5_skip_dir_limitation_documented(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "README.md"), encoding="utf-8") as fh:
            self.assertIn(".git/hooks", fh.read())
        with open(os.path.join(root, "hook.py"), encoding="utf-8") as fh:
            self.assertIn("KNOWN LIMITATION", fh.read())

    # ---- F6: a non-ValueError json error fails open ----

    def test_f6_recursionerror_payload_fails_open(self):
        import sys

        class FakeStdin:
            def __init__(self, d):
                self.buffer = io.BytesIO(d)

        real_loads = hook.json.loads

        def boom(*a, **k):
            raise RecursionError("too deep")
        old_stdin = sys.stdin
        try:
            sys.stdin = FakeStdin(b'{"hook_event_name":"PreToolUse"}')
            hook.json.loads = boom
            self.assertEqual(hook.main(), 0)       # must not propagate RecursionError
        finally:
            sys.stdin = old_stdin
            hook.json.loads = real_loads

    # ---- F7: _write_stack removes its tmp on write failure ----

    def test_f7_write_stack_cleans_tmp_on_failure(self):
        path = hook.pending_path(self.base, "s7")
        with self.assertRaises(TypeError):
            hook._write_stack(path, [{"bad": {1, 2, 3}}])   # a set is not JSON-serializable
        self.assertFalse(os.path.exists(path + ".tmp"), "no stray .tmp left behind")

    # ---- F8: cmd_audit tolerates a missing tool + sanitizes it ----

    def test_f8_cmd_audit_missing_tool_no_crash(self):
        hook._append_event(self.base, "s8", {
            "seq": 1, "session": "s8", "changes": [
                {"status": "read", "sensitive": True, "path": ".env"}]})   # no 'tool'
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.cmd_audit(self.base, "s8", False, fail_on_hit=True)
        self.assertEqual(rc, 2)                    # the access is reported, no crash
        self.assertIn(".env", buf.getvalue())

    def test_f8_crafted_tool_name_sanitized(self):
        ev = {"seq": 1, "session": "s8b", "tool": "Bash\x1b[2m", "had_before": True,
              "file_path": "x", "changes": [
                  {"path": "y", "status": "added", "sensitive": False}]}
        hook._append_event(self.base, "s8b", ev)
        for fn in (lambda: alog.cmd_show(self.base, "s8b", False),
                   lambda: alog.cmd_audit(self.base, "s8b", False)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                fn()
            self.assertNotIn("\x1b", buf.getvalue())

    # ---- F9: load_events survives a non-numeric ts/seq ----

    def test_f9_corrupt_ts_does_not_brick_reader(self):
        path = hook.session_file(self.base, "s9")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"seq": 1, "session": "s9", "ts": 1.0, "tool": "Read",
                                 "changes": []}) + "\n")
            fh.write(json.dumps({"seq": "BAD", "session": "s9", "ts": "BAD",
                                 "tool": "Read", "changes": []}) + "\n")
        evs = alog.load_events(self.base, "s9")    # must not raise TypeError on sort
        self.assertEqual(len(evs), 2)

    # ---- F10: size fields sanitized ----

    def test_f10_size_fields_sanitized(self):
        ev = {"seq": 1, "session": "s10", "tool": "Write", "had_before": True,
              "file_path": "big", "changes": [
                  {"path": "big", "status": "modified", "large": True,
                   "before_size": "0\x1b[31m", "after_size": 1,
                   "before": None, "after": None, "sensitive": False}]}
        hook._append_event(self.base, "s10", ev)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_show(self.base, "s10", False)
        self.assertNotIn("\x1b", buf.getvalue())

    # ---- F11: is_allowlisted docstring matches the no-storage model ----

    def test_f11_is_allowlisted_docstring_corrected(self):
        doc = hook.is_allowlisted.__doc__ or ""
        self.assertNotIn("SKIP the content sniff", doc)
        self.assertIn("no content is ever stored", doc)

    # ---- F12: reader _num clamps negatives ----

    def test_f12_num_clamps_negative(self):
        self.assertEqual(alog._num(-5), 0)
        self.assertEqual(alog._num(-1.0), 0)
        self.assertEqual(alog.turn_tokens({"input_tokens": -500, "output_tokens": 10}), 10)

    # ---- F13: int and str session ids never collide ----

    def test_f13_int_and_str_session_distinct(self):
        self.assertNotEqual(hook._safe_session(1), hook._safe_session("1"))
        self.assertEqual(hook._safe_session(1), hook._safe_session(1))   # still stable


class TestScopeOneFixes(StoreTestCase):
    """Regressions for the 3-way (Workflow + Codex + AGY) fourth-review fixes."""

    # ---- L1: GitHub token family redacted in commands ----
    def test_l1_github_token_family_redacted(self):
        self.assertNotIn("ghs_" + "A" * 30,
                         hook.redact_command("gh auth ghs_" + "A" * 30))

    # ---- L4: symlink target redacted ----
    def test_l4_symlink_target_redacted(self):
        link = os.path.join(self.work, "l")
        os.symlink("postgres://alice:hunter2secret@db/prod", link)
        rec = hook.snapshot_file(link, self.salt, False)
        self.assertIn("<redacted>", rec.get("link_target", ""))
        self.assertNotIn("hunter2secret", rec.get("link_target", ""))

    # ---- L5: flag / short-flag credential redaction ----
    def test_l5_multispace_and_short_flags(self):
        self.assertNotIn("hunter2", hook.redact_command("deploy --password    hunter2"))
        self.assertNotIn("hunter2", hook.redact_command("sshpass -p hunter2 ssh host"))
        self.assertNotIn("hunter2", hook.redact_command("curl -u alice:hunter2 https://x"))

    # ---- A1: a real Bash secret write is never disowned by an orphan Pre ----
    def test_a1_orphan_pre_does_not_disown_bash_secret_write(self):
        self.wf("config/secrets.env", b"TOKEN=old\n")
        # an Edit Pre targets the secret but is REJECTED -> never posts (orphan)
        hook.handle_pre(self.base, {"session_id": "sa1", "cwd": self.work,
                                    "tool_input": {"file_path": "config/secrets.env"}},
                        "Edit", self.work, self.salt, "orphan")
        pl = {"session_id": "sa1", "cwd": self.work,
              "tool_input": {"command": "echo LEAK >> config/secrets.env"}}
        hook.handle_pre(self.base, pl, "Bash", self.work, self.salt, "b1")
        with open(os.path.join(self.work, "config/secrets.env"), "a") as fh:
            fh.write("TOKEN=rotated\n")
        hook.handle_post(self.base, pl, "Bash", self.work, self.salt, "b1")
        ev = [e for e in hook.read_session_events(self.base, "sa1")
              if e.get("tool_use_id") == "b1"][0]
        ch = {c["path"]: c for c in ev["changes"]}.get("config/secrets.env")
        self.assertEqual(ch.get("status"), "modified")
        self.assertNotEqual(ch.get("attribution"), "claimed_by_concurrent")
        self.assertTrue(alog.is_agent_sensitive(ev, ch),
                        "an orphan Pre must not drop a real secret write from the audit")

    # ---- A2: chmod (mode-only change) is visible ----
    def test_a2_mode_change_is_modified(self):
        p = self.wf("deploy.sh", b"#!/bin/sh\necho hi\n")
        os.chmod(p, 0o644)
        before = hook.snapshot_file(p, self.salt, False)
        os.chmod(p, 0o755)                       # chmod +x, content unchanged
        after = hook.snapshot_file(p, self.salt, False)
        ch = hook.build_changes({"deploy.sh": before}, {"deploy.sh": after},
                                True, None, False, [])[0]
        self.assertEqual(ch["status"], "modified")
        self.assertEqual(ch.get("mode_change"), [0o644, 0o755])

    # ---- R-a: PEM masking is linear (no ReDoS) and correct ----
    def test_ra_pem_mask_linear_and_correct(self):
        out = hook.mask_pem_blocks(
            "-----BEGIN PRIVATE KEY-----\nSECRETBODY\n-----END PRIVATE KEY-----")
        self.assertNotIn("SECRETBODY", out)
        self.assertIn("<redacted: private key>", out)
        # many headers, no footer: must finish fast (quadratic would hang)
        t0 = time.monotonic()
        big = hook.mask_pem_blocks("-----BEGIN PRIVATE KEY-----x" * 4000)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertNotIn("BEGIN PRIVATE KEY", big)

    # ---- R-b: a torn UTF-8 byte doesn't disable session reads ----
    def test_rb_torn_utf8_does_not_break_reads(self):
        path = hook.session_file(self.base, "srb")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(json.dumps({"seq": 1, "kind": "turn", "message_id": "m"}).encode() + b"\n")
            fh.write(b'{"seq":2,"broken":"\xff\xfe bad bytes"}\n')   # invalid UTF-8
        evs = hook.read_session_events(self.base, "srb")   # must not raise
        self.assertTrue(any(e.get("message_id") == "m" for e in evs))

    # ---- RS-b: corrupt seq/ts don't crash the reader ----
    def test_rsb_corrupt_seq_ts_no_crash(self):
        hook._append_event(self.base, "srs", {"seq": "corrupt", "tool": "Bash",
                                              "ts": "notnum", "changes": [
                                                  {"path": ".env", "status": "modified",
                                                   "sensitive": True, "before": None,
                                                   "after": None}]})
        for fn in (lambda: alog.cmd_show(self.base, "srs", True),
                   lambda: alog.cmd_audit(self.base, "srs", True, fail_on_hit=True)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                fn()                                # must not raise ValueError/TypeError

    # ---- RS-c: a lone surrogate path doesn't crash the reader ----
    def test_rsc_surrogate_path_no_crash(self):
        ev = {"seq": 1, "tool": "Write", "had_before": True, "file_path": "x",
              "changes": [{"path": "bad\udc80name.txt", "status": "added",
                           "before": None, "after": None, "sensitive": False}]}
        hook._append_event(self.base, "ssc", ev)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_show(self.base, "ssc", False)  # print() must not UnicodeEncodeError
        self.assertNotIn("\udc80", buf.getvalue())

    # ---- RS-d: a null/non-list changes field doesn't crash the reader ----
    def test_rsd_null_changes_no_crash(self):
        path = hook.session_file(self.base, "srd")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"seq": 1, "tool": "Bash", "changes": None,
                                 "cmd_sensitive": None}) + "\n")
        for fn in (lambda: alog.cmd_show(self.base, "srd", False),
                   lambda: alog.cmd_audit(self.base, "srd", False),
                   lambda: alog.cmd_sessions(self.base)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                fn()                                # must not raise TypeError


class TestRoundSixFixes(StoreTestCase):
    """Regressions for the 3-way (Workflow+Codex+AGY) FIFTH review fixes."""

    # ---- S1: cwd-relative classifier bypass (classify by absolute path) ----
    def test_s1_cwd_relative_ssh_config_flagged(self):
        sshdir = os.path.join(self.work, ".ssh")
        os.makedirs(sshdir)
        p = os.path.join(sshdir, "config")
        with open(p, "w") as fh:
            fh.write("Host x\n  User me\n")          # innocuous name 'config'
        snap = hook.snapshot_set([p], sshdir, self.salt)
        self.assertTrue(snap["config"].get("redacted"),
                        ".ssh/ segment must be seen via the absolute path")

    # ---- S2: private-key flag redaction parity in commands ----
    def test_s2_private_key_flag_redacted(self):
        self.assertNotIn("aB3xK9mNpQrStUv012",
                         hook.redact_command("run --private-key aB3xK9mNpQrStUv012"))

    # ---- S4/S5: exact names + dir-segment precedence ----
    def test_s4_bare_secrets_name_sensitive(self):
        self.assertTrue(hook.is_sensitive("secrets"))
        self.assertTrue(hook.is_sensitive(".secret"))

    def test_s5_secrets_dir_overrides_allowlist(self):
        self.assertTrue(hook.is_sensitive("secrets/.env.example"))
        self.assertTrue(hook.is_sensitive("/home/u/.ssh/config"))

    # ---- S6: a hard link of a secret leaks no bytes (nothing is stored) ----
    def test_s6_hardlink_leaks_no_bytes(self):
        # v0.2: the hardlink withholding special-case is gone -- there is no
        # storage tier for an alias to leak into. The digest is salted, so the
        # alias's record confirms nothing about the secret's content either.
        env = self.wf(".env", b"correct horse battery staple\n")
        alias = os.path.join(self.work, "notes.txt")
        os.link(env, alias)                          # hard link, non-sensitive name
        rec = hook.snapshot_file(alias, self.salt, False)
        self.assertTrue(rec["sha"].startswith("D:"))
        self.assertFalse(self.store_contains(b"correct horse battery staple"))

    # ---- S7: symlink alias to a secret is flagged ----
    def test_s7_symlink_alias_read_flagged(self):
        self.wf(".env", b"SECRET=v\n")
        alias = os.path.join(self.work, "alias.txt")
        os.symlink(".env", alias)
        rec = hook.snapshot_file(alias, self.salt, False)
        self.assertTrue(rec.get("target_sensitive"))
        # command-path scan flags the alias (which resolves to a secret target)
        self.assertIn("alias.txt", hook.scan_cmd_for_secrets("cat alias.txt", self.work))

    # ---- R1: curl --user / attached -u ----
    def test_r1_curl_user_forms_redacted(self):
        for cmd in ("curl --user alice:hunter2 https://x",
                    "curl --user=alice:hunter2 https://x",
                    "curl -ualice:hunter2 https://x"):
            self.assertNotIn("hunter2", hook.redact_command(cmd), cmd)

    # ---- R2: dangling PEM header does not swallow the rest ----
    def test_r2_dangling_pem_preserves_command(self):
        out = hook.redact_command('echo "-----BEGIN PRIVATE KEY-----"; rm -rf /tmp/x')
        self.assertIn("rm -rf /tmp/x", out)          # the rm must remain visible
        self.assertIn("<redacted: private key>", out)

    # ---- A1: a no-op Write must not claim a Bash write ----
    def test_a1_noop_write_does_not_claim_bash_write(self):
        self.wf(".env", b"SECRET=v0\n")

        def bpl(cmd="sh s"):
            return {"session_id": "a1b", "cwd": self.work, "tool_input": {"command": cmd}}
        wpl = {"session_id": "a1b", "cwd": self.work, "tool_input": {"file_path": ".env"}}
        hook.handle_pre(self.base, bpl(), "Bash", self.work, self.salt, "B")
        # a Write that writes IDENTICAL bytes (no-op) posts inside the window
        hook.handle_pre(self.base, wpl, "Write", self.work, self.salt, "W")
        hook.handle_post(self.base, wpl, "Write", self.work, self.salt, "W")
        with open(os.path.join(self.work, ".env"), "w") as fh:
            fh.write("SECRET=v1\n")                   # Bash genuinely changes it
        hook.handle_post(self.base, bpl(), "Bash", self.work, self.salt, "B")
        ev = [e for e in hook.read_session_events(self.base, "a1b")
              if e.get("tool_use_id") == "B"][0]
        env = {c["path"]: c for c in ev["changes"]}.get(".env")
        self.assertEqual(env.get("status"), "modified")
        self.assertNotEqual(env.get("attribution"), "claimed_by_concurrent")
        self.assertTrue(alog.is_agent_sensitive(ev, env))

    # ---- A2: coarse-FS (whole-second mtime) forces a re-hash ----
    def test_a2_wholesecond_mtime_rehashes(self):
        p = self.wf("c.conf", b"AAAAAAAAAA")
        os.utime(p, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
        calls = {"n": 0}
        orig = hook.snapshot_file

        def counting(*a, **k):
            calls["n"] += 1
            return orig(*a, **k)
        hook.snapshot_file = counting
        try:
            hook.snapshot_tree(self.base, self.work, self.salt, "a2")
            calls["n"] = 0
            hook.snapshot_tree(self.base, self.work, self.salt, "a2")  # warm
        finally:
            hook.snapshot_file = orig
        self.assertGreaterEqual(calls["n"], 1, "whole-second mtime must not be trusted")

    # ---- B1: a FIFO transcript path does not hang / record ----
    def test_b1_fifo_transcript_is_refused(self):
        fifo = os.path.join(self.tmp, "t.fifo")
        os.mkfifo(fifo)
        hook.handle_stop(self.base, {"session_id": "b1", "transcript_path": fifo})
        turns = [e for e in hook.read_session_events(self.base, "b1")
                 if e.get("kind") == "turn"]
        self.assertEqual(turns, [])                  # refused, did not hang/record

    # ---- C2: a directory session file doesn't crash or disappear in the reader ----
    def test_c2_directory_session_file_is_a_gap(self):
        os.makedirs(os.path.join(self.base, "sessions", "bad.ndjson"))
        evs = alog.load_events(self.base, None)                  # no raise
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["kind"], "session_file_unreadable")
        self.assertEqual(evs[0]["count"], 1)

    # ---- C3: a list-valued model doesn't crash cost ----
    def test_c3_list_model_no_crash(self):
        hook._append_event(self.base, "c3", {"seq": 1, "kind": "turn",
                                             "model": ["crafted"], "input_tokens": 1})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(alog.cmd_cost(self.base, "c3"), 0)

    # ---- C4: bidi/format chars are folded ----
    def test_c4_bidi_folded(self):
        self.assertNotIn("‮", alog._safe("prod‮.env"))
        self.assertNotIn("⁦", alog._safe_inline("a⁦b"))

    # ---- D2: a legacy id shape (version BEFORE family) still resolves ----
    def test_d2_legacy_model_priced(self):
        """`claude-3-5-haiku-20241022` orders the version before the family, so a
        `haiku-3-5`-style key would never match it -- the key has to be written in
        the legacy order. Models Anthropic no longer lists at all report no price
        rather than borrowing a same-family rate."""
        self.assertEqual(alog.price_for("claude-3-5-haiku-20241022")[0], 0.80)
        for delisted in ("claude-3-5-sonnet-20241022", "claude-3-opus-20240229"):
            self.assertIsNone(alog.price_for(delisted), delisted)

    # ---- AGY6-2: transcript read is bounded (no unbounded slurp) ----
    def test_bounded_transcript_read(self):
        p = os.path.join(self.tmp, "big.jsonl")
        line = json.dumps({"type": "assistant", "message": {
            "id": "m{0}", "model": "claude-opus-4-8",
            "usage": {"output_tokens": 1}}})
        with open(p, "w") as fh:
            for i in range(5):
                fh.write(line.replace("m{0}", "m%d" % i) + "\n")
        orig = hook.MAX_TRANSCRIPT_READ
        hook.MAX_TRANSCRIPT_READ = len(line) + 1     # ~one line per read
        try:
            seen, off, guard = set(), 0, 0
            while guard < 50:
                guard += 1
                turns, off2 = hook.parse_transcript_turns(p, off)
                for t in turns:
                    seen.add(t["message_id"])
                if off2 == off:
                    break
                off = off2
            self.assertEqual(seen, {"m0", "m1", "m2", "m3", "m4"})
        finally:
            hook.MAX_TRANSCRIPT_READ = orig

    # ---- D1: wheel does not ship the generic 'hook' module ----
    def test_d1_wheel_excludes_hook(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "pyproject.toml"), encoding="utf-8") as fh:
            txt = fh.read()
        self.assertIn('only-include = ["alog.py"]', txt)


class TestRoundSixReviewFixes(StoreTestCase):
    """Regressions for the SIXTH (3-way) review, incl. a critical regression the
    round-6 placeholder carve-out introduced."""

    # ---- Codex-4 (verified): PostToolUseFailure is captured ----
    def test_codex4_posttooluse_failure_records_event(self):
        import sys

        class FakeStdin:
            def __init__(self, d):
                self.buffer = io.BytesIO(d)
        self.wf("f.txt", b"v0\n")
        old, old_env = sys.stdin, os.environ.get("ALOG_DATA")
        os.environ["ALOG_DATA"] = self.base
        try:
            for evn in ("PreToolUse", "PostToolUseFailure"):
                if evn == "PostToolUseFailure":
                    with open(os.path.join(self.work, "f.txt"), "w") as fh:
                        fh.write("partial\n")        # a failed command's partial write
                sys.stdin = FakeStdin(json.dumps({
                    "hook_event_name": evn, "tool_name": "Bash", "session_id": "c4",
                    "cwd": self.work, "tool_use_id": "x",
                    "tool_input": {"command": "sh s"}}).encode())
                hook.main()
        finally:
            sys.stdin = old
            if old_env is None:
                os.environ.pop("ALOG_DATA", None)
            else:
                os.environ["ALOG_DATA"] = old_env
        evs = hook.read_session_events(self.base, "c4")
        post = [e for e in evs if e.get("tool_use_id") == "x" and "changes" in e][0]
        self.assertEqual(post.get("outcome"), "failure")
        self.assertTrue(any(c["path"] == "f.txt" and c["status"] == "modified"
                            for c in post["changes"]), "failed tool's write is captured")

    # ---- Codex-6: an external change during Read is not attributed to Read ----
    def test_codex6_external_change_during_read(self):
        before = {"f": {"sha": "a" * 64, "size": 3}}
        after = {"f": {"sha": "b" * 64, "size": 3}}
        ch = hook.build_changes(before, after, True, "f", False, [], read_only=True)[0]
        self.assertEqual(ch["status"], "read")       # not 'modified' under Read
        self.assertTrue(ch.get("external_change"))

    # ---- Codex-8: a non-string before/after doesn't crash the diff reader ----
    def test_codex8_nonstring_sha_no_crash(self):
        hook._append_event(self.base, "c8", {"seq": 1, "tool": "Write",
                                             "changes": [{"path": "x", "status": "modified",
                                                          "before": 123, "after": None}]})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(alog.cmd_diff(self.base, "c8", None), 0)   # no AttributeError

    # ---- W3: a different-state concurrent Write must not suppress a Bash secret write ----
    def test_w3_different_state_write_does_not_hide_bash_secret(self):
        self.wf(".env", b"TOKEN=old\n")

        def bpl():
            return {"session_id": "w3", "cwd": self.work,
                    "tool_input": {"command": "sh s"}}
        wpl = {"session_id": "w3", "cwd": self.work,
               "tool_input": {"file_path": ".env"}}
        hook.handle_pre(self.base, bpl(), "Bash", self.work, self.salt, "B")
        hook.handle_pre(self.base, wpl, "Edit", self.work, self.salt, "E")
        with open(os.path.join(self.work, ".env"), "w") as fh:
            fh.write("TOKEN=edit-state\n")            # Edit writes ONE state
        hook.handle_post(self.base, wpl, "Edit", self.work, self.salt, "E")
        with open(os.path.join(self.work, ".env"), "w") as fh:
            fh.write("TOKEN=ghp_" + "a" * 30 + "\n")  # Bash writes a DIFFERENT secret state
        hook.handle_post(self.base, bpl(), "Bash", self.work, self.salt, "B")
        bev = [e for e in hook.read_session_events(self.base, "w3")
               if e.get("tool_use_id") == "B"][0]
        nc = {c["path"]: c for c in bev["changes"]}.get(".env")
        self.assertTrue(nc.get("redacted"))
        self.assertNotEqual(nc.get("attribution"), "claimed_by_concurrent",
                            "an Edit whose final state differs must not claim the Bash write")
        self.assertTrue(alog.is_agent_sensitive(bev, nc),
                        "the secret write must surface (no false all-clear)")


class TestSeventhReviewFixes(StoreTestCase):
    """Regressions for the SEVENTH review (AGY) -- three of these were regressions in
    the round-6 fixes themselves (S1 abspath, W1 placeholder $, B1 TOCTOU)."""

    # ---- AGY-3 (self-introduced): ancestor 'secrets/' must not over-withhold ----
    def test_agy3_ancestor_generic_dir_not_over_withheld(self):
        self.assertFalse(hook.abspath_has_sensitive_dir("/home/u/projects/secrets/repo/app.py"))
        self.assertFalse(hook.is_sensitive("app.py"))
        # but a cwd INSIDE .ssh, and a within-repo secrets/ subdir, are still flagged
        self.assertTrue(hook.abspath_has_sensitive_dir("/home/u/.ssh/config"))
        self.assertTrue(hook.is_sensitive("secrets/db.txt"))

    def test_agy3_end_to_end_repo_under_secrets(self):
        # a repo cloned under an ancestor 'secrets' dir must still store ordinary files
        deep = os.path.join(self.work, "secrets", "repo")
        os.makedirs(deep)
        p = os.path.join(deep, "app.py")
        with open(p, "w") as fh:
            fh.write("print('hi')\n")
        snap = hook.snapshot_set([p], deep, self.salt)
        self.assertFalse(snap["app.py"].get("redacted"),
                         "an ordinary file under an ancestor secrets/ is not sensitive")

    # ---- AGY-1 (self-introduced TOCTOU): a FIFO transcript never blocks ----
    def test_agy1_fifo_transcript_nonblocking(self):
        fifo = os.path.join(self.tmp, "t.fifo")
        os.mkfifo(fifo)
        # parse must return immediately (non-blocking open + fstat reject), not hang
        turns, off = hook.parse_transcript_turns(fifo, 0)
        self.assertEqual(turns, [])


class TestSeventhReviewCodexFixes(StoreTestCase):
    """Regressions for the 7th review's Codex/Workflow findings."""

    # ---- Codex-4: a symlinked PARENT dir must not bypass classification ----
    def test_codex4_symlinked_parent_withheld(self):
        secrets = os.path.join(self.work, "secrets")
        os.makedirs(secrets)
        with open(os.path.join(secrets, "opaque.txt"), "w") as fh:
            fh.write("swordfish\n")                # innocuous-looking content
        os.symlink(secrets, os.path.join(self.work, "alias"))
        p = os.path.join(self.work, "alias", "opaque.txt")   # reached via symlinked parent
        snap = hook.snapshot_set([p], self.work, self.salt)
        rec = snap[hook.rel_to_cwd(self.work, p)]
        self.assertTrue(rec.get("redacted"),
                        "a file under a symlinked-to-secrets/ parent must be flagged")

    # ---- Codex-5: a concurrent Write with a DIFFERENT final state must not claim ----
    def test_codex5_different_final_state_not_claimed(self):
        self.wf("creds/secrets.env", b"base\n")

        def bpl():
            return {"session_id": "c5", "cwd": self.work, "tool_input": {"command": "sh s"}}
        wpl = {"session_id": "c5", "cwd": self.work,
               "tool_input": {"file_path": "creds/secrets.env"}}
        hook.handle_pre(self.base, bpl(), "Bash", self.work, self.salt, "B")
        hook.handle_pre(self.base, wpl, "Edit", self.work, self.salt, "E")
        with open(os.path.join(self.work, "creds/secrets.env"), "w") as fh:
            fh.write("password: firstsecret\n")    # Edit's final state
        hook.handle_post(self.base, wpl, "Edit", self.work, self.salt, "E")
        with open(os.path.join(self.work, "creds/secrets.env"), "w") as fh:
            fh.write("password: secondsecret\n")   # Bash's DIFFERENT final state
        hook.handle_post(self.base, bpl(), "Bash", self.work, self.salt, "B")
        bev = [e for e in hook.read_session_events(self.base, "c5")
               if e.get("tool_use_id") == "B"][0]
        nc = {c["path"]: c for c in bev["changes"]}.get("creds/secrets.env")
        self.assertNotEqual(nc.get("attribution"), "claimed_by_concurrent")
        self.assertTrue(alog.is_agent_sensitive(bev, nc))

    # ---- Codex-1: .vault-token/.envrc classified sensitive ----
    def test_codex1_more_tokens_and_names(self):
        self.assertTrue(hook.is_sensitive(".vault-token"))
        self.assertTrue(hook.is_sensitive(".envrc"))

    # ---- Codex-2 / Workflow-3: a plain-word password in a PROMPT is masked ----
    def test_codex2_prompt_plainword_password_masked(self):
        self.assertNotIn("swordfish", hook.redact_prompt("The password: swordfish"))
        self.assertEqual(hook.redact_prompt("auth: yes"), "auth: yes")   # prose spared

    # ---- Codex-6: a FIFO swapped into the store doesn't hang the hook (write side) ----
    def test_codex6_fifo_lock_does_not_hang(self):
        import sys

        class FakeStdin:
            def __init__(self, d):
                self.buffer = io.BytesIO(d)
        # pre-create the session lock as a FIFO; the O_WRONLY open must fail fast (ENXIO
        # via O_NONBLOCK), not block -> main returns 0, no hang.
        os.makedirs(os.path.join(self.base, "locks"), exist_ok=True)
        os.mkfifo(os.path.join(self.base, "locks",
                               hook._safe_session("cf") + ".lock"))
        old, old_env = sys.stdin, os.environ.get("ALOG_DATA")
        os.environ["ALOG_DATA"] = self.base
        try:
            sys.stdin = FakeStdin(json.dumps({
                "hook_event_name": "PreToolUse", "tool_name": "Read", "session_id": "cf",
                "cwd": self.work, "tool_input": {"file_path": "x"}}).encode())
            self.assertEqual(hook.main(), 0)      # returns, does not hang
        finally:
            sys.stdin = old
            if old_env is None:
                os.environ.pop("ALOG_DATA", None)
            else:
                os.environ["ALOG_DATA"] = old_env

    # ---- Codex-7: malformed session/markers don't crash the reader ----
    def test_codex7_malformed_session_and_markers_no_crash(self):
        path = hook.session_file(self.base, "c7")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"seq": 1, "ts": 1, "session": [], "tool": "Bash",
                                 "had_before": True, "changes": [],
                                 "cmd_sensitive": [{}]}) + "\n")
        for fn in (lambda: alog.cmd_show(self.base, None, False),
                   lambda: alog.cmd_audit(self.base, None, False),
                   lambda: alog.cmd_sessions(self.base)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                fn()                              # no TypeError on the set/membership


class TestSeventhReviewMediums(StoreTestCase):
    """Regressions for the round-7 MEDIUM findings."""

    # ---- short DB password flags (scoped) ----
    def test_short_db_password_flags(self):
        self.assertNotIn("MyS3cretPass",
                         hook.redact_command("mysql -uroot -pMyS3cretPass -e SELECT"))
        self.assertNotIn("MyRedisPassw0rd",
                         hook.redact_command("redis-cli -h h -a MyRedisPassw0rd ping"))
        # a docker/psql -p is a PORT, must NOT be masked
        self.assertIn("8080", hook.redact_command("docker run -p 8080:80 img"))
        self.assertIn("5432", hook.redact_command("psql -h db -p 5432 -U u"))

    # ---- dangling PEM header no longer swallows trailing command tokens ----
    def test_dangling_pem_keeps_trailing_tokens(self):
        out = hook.redact_command("echo -----BEGIN PRIVATE KEY----- rm file")
        self.assertIn("rm file", out)
        self.assertIn("<redacted: private key>", out)

    # ---- redaction is bounded (a huge command doesn't stall) ----
    def test_redaction_bounded_on_huge_command(self):
        import time
        big = "x" * 5_000_000
        t0 = time.monotonic()
        out = hook.redact_command(big)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertIn("truncated", out)

    # ---- U+2028/U+2029 line separators are folded in reader output ----
    def test_line_separators_folded(self):
        self.assertNotIn(" ", alog._safe("a b"))
        self.assertNotIn(" ", alog._safe_inline("a b"))

    # ---- a sensitive Bash 'present' (no-Pre) is surfaced, not a false all-clear ----
    def test_bash_present_sensitive_surfaced(self):
        ev = {"tool": "Bash"}
        # sensitive 'present' (before unknown) -> counts (possible write)
        self.assertTrue(alog.is_agent_sensitive(
            ev, {"sensitive": True, "status": "present"}))
        # non-sensitive 'read'/'missing' under Bash still suppressed
        self.assertFalse(alog.is_agent_sensitive(
            ev, {"sensitive": True, "status": "read"}))


class TestFinalClaudeReviewFixes(unittest.TestCase):
    """Round-8 (Claude-only) review: robustness/DoS asymmetries where a
    defense applied in one place was missing from its mirror site."""

    # ---- a FIFO swapped in for a fixed-path store READ must not block the ----
    # hook forever. get_salt() runs on every event BEFORE the session lock, so
    # a blocking O_RDONLY open of a writer-less FIFO wedges the whole session.
    def test_get_salt_survives_fifo_swap(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo on this platform")
        import threading
        tmp = tempfile.mkdtemp(prefix="agent-trail-fifo.")
        try:
            base = os.path.join(tmp, ".alog")
            hook.ensure_dirs(base)
            salt_path = os.path.join(base, "salt")
            with contextlib.suppress(OSError):
                os.remove(salt_path)
            os.mkfifo(salt_path)                 # writer-less FIFO in the store

            result = {}

            def run():
                result["salt"] = hook.get_salt(base)

            t = threading.Thread(target=run, daemon=True)
            t.start()
            # The claim is that get_salt RETURNS -- a blocking open on a
            # writer-less FIFO hangs forever, so any finite budget distinguishes
            # the two. The budget is deliberately generous rather than tight:
            # get_salt's own heal-retry loop is 100 rounds with a 5ms sleep each,
            # i.e. at least 0.5s of sleeping plus 100 exists/open/read rounds
            # before it can give up. A 2s budget left almost no headroom for that
            # on a contended runner, and this test flaked on macOS CI accordingly.
            # (`Thread.join()` returns None, so the old `join(2.0) or ...` was
            # just the is_alive check written twice.)
            t.join(30.0)
            self.assertFalse(t.is_alive(),
                             "get_salt blocked on a FIFO-swapped salt file")
            self.assertEqual(len(result.get("salt", b"")), 16)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestFinalGateReviewFixes(StoreTestCase):
    """Round-9 (final gate) review: `alog audit` must tolerate a crafted store
    with a non-string `command` -- the CMD-REF line sliced the raw field before
    sanitizing, so a tampered int/dict command crashed the whole audit (and
    silently skipped --fail-on-hit). `show` was immune (it sanitizes first)."""

    def _write_session(self, sess, lines):
        p = hook.session_file(self.base, sess)
        with open(p, "w", encoding="utf-8") as fh:
            for o in lines:
                fh.write(json.dumps(o) + "\n")
        return p

    def test_audit_survives_non_string_command(self):
        # A tampered Bash event: non-string truthy `command` + a sensitive marker.
        # Pre-fix `(command or "")[:50]` -> 12345[:50] -> TypeError aborts audit.
        self._write_session("s", [
            {"tool": "Bash", "seq": 1, "ts": 1, "session": "s",
             "command": 12345, "cmd_sensitive": ["prod.env"]}])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.cmd_audit(self.base, "s", False, fail_on_hit=True)
        self.assertEqual(rc, 2)                     # the sensitive hit still gates
        self.assertIn("prod.env", buf.getvalue())   # and the CMD-REF still prints


# ===========================================================================
# Issue #5 / #7: tree-walk ceilings, realpath memoization, lock-drop marker
# ===========================================================================

class CeilingTestCase(StoreTestCase):
    """StoreTestCase plus save/restore of the ALOG_MAX_TREE_* env vars."""

    def setUp(self):
        super().setUp()
        self._prev_env = {k: os.environ.get(k)
                          for k in ("ALOG_MAX_TREE_FILES", "ALOG_MAX_TREE_SECONDS")}

    def tearDown(self):
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        super().tearDown()


class TestWalkCeiling(CeilingTestCase):
    def test_walk_stops_at_file_count_ceiling(self):
        # #5: the walk must STOP as soon as the ceiling is exceeded -- not
        # enumerate the whole tree and complain afterwards.
        for i in range(100):
            self.wf("d{0}/f{1}.txt".format(i % 5, i), b"x")
        with self.assertRaises(hook.TreeCeilingExceeded) as ctx:
            hook.walk_worktree(self.work, self.base, max_files=5)
        self.assertEqual(ctx.exception.reason, "file_count")
        self.assertLessEqual(ctx.exception.files_seen, 10)   # early stop, not 100

    def test_snapshot_skipped_emits_gap_event_and_empty_changes(self):
        # #5 end-to-end: over-ceiling tree -> Pre and Post each record a
        # tree_snapshot_skipped event, and the tool event carries NO fabricated
        # changes (before unknown + after unknown must not invent added/deleted).
        for i in range(12):
            self.wf("f{0}.txt".format(i), b"x")
        os.environ["ALOG_MAX_TREE_FILES"] = "10"
        payload = {"session_id": "ceil", "cwd": self.work,
                   "tool_input": {"command": "true"}}
        hook.handle_pre(self.base, payload, "Bash", self.work, self.salt, "t1")
        hook.handle_post(self.base, payload, "Bash", self.work, self.salt, "t1")
        evs = hook.read_session_events(self.base, "ceil")
        skips = [e for e in evs if e.get("kind") == "tree_snapshot_skipped"]
        self.assertEqual([e.get("phase") for e in skips], ["pre", "post"])
        for e in skips:
            self.assertEqual(e.get("reason"), "file_count")
            self.assertEqual(e.get("max_files"), 10)
            self.assertGreater(e.get("files_seen"), 10)
        tool_evs = [e for e in evs if not e.get("kind")]
        self.assertEqual(len(tool_evs), 1)
        ev = tool_evs[0]
        self.assertEqual(ev["changes"], [])
        self.assertEqual(ev.get("snapshot_skipped"), "file_count")
        self.assertTrue(ev.get("before_snapshot_skipped"))
        self.assertFalse(ev.get("had_before"))
        self.assertEqual(ev.get("command"), "true")   # command still captured
        # No manifest was persisted for the skipped snapshots: an aborted walk
        # must never evict/replace the (here: nonexistent) warm cache.
        self.assertEqual(hook.load_manifest(self.base, "ceil"), {})
        # The reader renders the gap as a gap (no crash, no tool-line fallback).
        line = alog.render_nontool(skips[0], False, False)
        self.assertIn("skipped", line)

    def test_time_budget_ceiling(self):
        # #5: an exceeded elapsed-time budget raises with reason=time_budget.
        for i in range(3):
            self.wf("t{0}.txt".format(i), b"x")
        os.environ["ALOG_MAX_TREE_SECONDS"] = "0.000000001"
        with self.assertRaises(hook.TreeCeilingExceeded) as ctx:
            hook.snapshot_tree(self.base, self.work, self.salt, "s-time")
        self.assertEqual(ctx.exception.reason, "time_budget")

    def test_hashing_loop_checks_deadline_every_file(self):
        # Codex follow-up to #5: the hashing loop must check the time budget on
        # EVERY file. The old every-64 modulo check let the final (or only)
        # chunk of <=63 files overrun ALOG_MAX_TREE_SECONDS -- worst case 63 x
        # MAX_HASH_BYTES reads on a slow mount. Simulate the slow mount with a
        # fake monotonic clock advancing 1s per call: on this 5-file tree the
        # per-chunk check never fired at all, so the snapshot completed instead
        # of raising.
        for i in range(5):
            self.wf("slow{0}.txt".format(i), b"x")
        os.environ["ALOG_MAX_TREE_SECONDS"] = "3"
        ticks = {"now": 0.0}

        def fake_monotonic():
            ticks["now"] += 1.0
            return ticks["now"]

        real_monotonic = time.monotonic
        hook.time.monotonic = fake_monotonic
        try:
            with self.assertRaises(hook.TreeCeilingExceeded) as ctx:
                hook.snapshot_tree(self.base, self.work, self.salt, "s-perfile")
        finally:
            hook.time.monotonic = real_monotonic
        self.assertEqual(ctx.exception.reason, "time_budget")
        # The overrun was caught inside the hashing loop, well before the old
        # 64-file granularity would ever have looked at the clock.
        self.assertLessEqual(ctx.exception.files_seen, 5)

    def test_zero_disables_ceilings(self):
        for i in range(12):
            self.wf("z{0}.txt".format(i), b"x")
        os.environ["ALOG_MAX_TREE_FILES"] = "0"
        os.environ["ALOG_MAX_TREE_SECONDS"] = "0"
        snap = hook.snapshot_tree(self.base, self.work, self.salt, "s-off")
        self.assertEqual(len(snap), 12)

    def test_env_defaults_and_garbage(self):
        os.environ.pop("ALOG_MAX_TREE_FILES", None)
        os.environ.pop("ALOG_MAX_TREE_SECONDS", None)
        self.assertEqual(hook.tree_max_files(), hook.DEFAULT_MAX_TREE_FILES)
        self.assertEqual(hook.tree_max_seconds(), hook.DEFAULT_MAX_TREE_SECONDS)
        os.environ["ALOG_MAX_TREE_FILES"] = "banana"
        os.environ["ALOG_MAX_TREE_SECONDS"] = "nan"
        self.assertEqual(hook.tree_max_files(), hook.DEFAULT_MAX_TREE_FILES)
        self.assertEqual(hook.tree_max_seconds(), hook.DEFAULT_MAX_TREE_SECONDS)

    def test_under_ceiling_tree_still_fully_recorded(self):
        # Guard against over-eager skipping: a small tree under the ceilings
        # must snapshot exactly as before.
        os.environ["ALOG_MAX_TREE_FILES"] = "100"
        self.wf("ok.txt", b"x")
        payload = {"session_id": "small", "cwd": self.work,
                   "tool_input": {"command": "true"}}
        hook.handle_pre(self.base, payload, "Bash", self.work, self.salt, "t1")
        hook.handle_post(self.base, payload, "Bash", self.work, self.salt, "t1")
        evs = hook.read_session_events(self.base, "small")
        self.assertFalse([e for e in evs if e.get("kind") == "tree_snapshot_skipped"])
        ev = evs[-1]
        self.assertTrue(ev.get("had_before"))
        self.assertEqual([c["path"] for c in ev["changes"]], ["ok.txt"])

    def test_skip_path_holds_hook_contract_via_cli(self):
        # The CLI entry must exit 0 with a clean stdout on the skip path too.
        import subprocess
        import sys as _sys
        for i in range(12):
            self.wf("c{0}.txt".format(i), b"x")
        env = dict(os.environ)
        env["ALOG_MAX_TREE_FILES"] = "10"
        env["ALOG_DATA"] = self.base
        env.pop("ALOG_DEBUG", None)
        for ev_name in ("PreToolUse", "PostToolUse"):
            payload = {"hook_event_name": ev_name, "session_id": "cli",
                       "tool_name": "Bash", "tool_use_id": "t1",
                       "cwd": self.work, "tool_input": {"command": "true"}}
            p = subprocess.run([_sys.executable, os.path.join(HERE, "hook.py")],
                               input=json.dumps(payload), capture_output=True,
                               text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout, "")          # no stdout pollution
            self.assertEqual(p.stderr, "")          # silent without ALOG_DEBUG
        skips = [e for e in hook.read_session_events(self.base, "cli")
                 if e.get("kind") == "tree_snapshot_skipped"]
        self.assertEqual(len(skips), 2)


class TestLockDropMarker(StoreTestCase):
    def test_drop_is_recorded_and_marker_appended_on_next_write(self):
        # #7 MEDIUM: a session-lock timeout drops the event; the NEXT successful
        # write must append an events_dropped marker so the gap is visible.
        import fcntl as _fcntl
        sess = "locked"
        lock_path = os.path.join(self.base, "locks",
                                 hook._safe_session(sess) + ".lock")
        os.makedirs(os.path.dirname(lock_path), exist_ok=True)
        holder = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
        prev_timeout = hook.LOCK_ACQUIRE_TIMEOUT
        hook.LOCK_ACQUIRE_TIMEOUT = 0.05
        try:
            _fcntl.flock(holder, _fcntl.LOCK_EX)
            with self.assertRaises(TimeoutError):   # main() would swallow this
                hook.handle_user_prompt(self.base, {"session_id": sess,
                                                    "prompt": "lost prompt"})
            self.assertEqual(hook.read_session_events(self.base, sess), [])
            _fcntl.flock(holder, _fcntl.LOCK_UN)
            hook.handle_user_prompt(self.base, {"session_id": sess,
                                                "prompt": "second prompt"})
        finally:
            hook.LOCK_ACQUIRE_TIMEOUT = prev_timeout
            os.close(holder)
        evs = hook.read_session_events(self.base, sess)
        self.assertEqual([e.get("kind") for e in evs],
                         ["events_dropped", "prompt"])
        self.assertEqual(evs[0]["count"], 1)
        self.assertEqual(evs[0]["reason"], "session_lock_timeout")
        self.assertEqual(evs[0]["seq"], 1)
        self.assertEqual(evs[1]["seq"], 2)
        # The counter was reset: a third write adds no second marker.
        hook.handle_user_prompt(self.base, {"session_id": sess, "prompt": "third"})
        evs = hook.read_session_events(self.base, sess)
        self.assertEqual([e.get("kind") for e in evs],
                         ["events_dropped", "prompt", "prompt"])
        # The reader renders the marker as a gap line.
        self.assertIn("dropped", alog.render_nontool(evs[0], False, False))


class TestRealpathMemo(StoreTestCase):
    def test_memoized_verdicts_equal_uncached(self):
        # #7 HIGH: the per-parent realpath memo must return the SAME sensitivity
        # verdict as the uncached per-file realpath, across every case class:
        # plain files, sensitive segments, symlinked sensitive parents, and a
        # symlink file whose target is sensitive.
        self.wf("plain.txt", b"a")
        self.wf("sub/deep/nested.py", b"b")
        self.wf("secrets/inner.txt", b"c")
        self.wf(".env", b"d")
        real_ssh = os.path.join(self.tmp, "realhome", ".ssh")
        os.makedirs(real_ssh)
        with open(os.path.join(real_ssh, "config"), "w") as fh:
            fh.write("Host x\n")
        os.makedirs(os.path.join(self.work, "sub2"))
        os.symlink(real_ssh, os.path.join(self.work, "sub2", "alias"))
        os.symlink(os.path.join(self.work, "secrets", "inner.txt"),
                   os.path.join(self.work, "linkfile"))
        paths = [
            os.path.join(self.work, "plain.txt"),
            os.path.join(self.work, "sub", "deep", "nested.py"),
            os.path.join(self.work, "secrets", "inner.txt"),
            os.path.join(self.work, ".env"),
            os.path.join(self.work, "sub2", "alias", "config"),  # symlinked parent
            os.path.join(self.work, "linkfile"),                 # symlink file
        ]
        rcwd = os.path.realpath(self.work)
        cache = {}
        verdicts = []
        for ap in paths:
            disp = hook.rel_to_cwd(self.work, ap)
            expected = hook.path_is_sensitive(ap, disp, self.work)  # uncached
            actual = hook.path_is_sensitive(ap, disp, self.work, rcwd, cache)
            self.assertEqual(actual, expected, ap)
            verdicts.append(expected)
        # Sanity: the fixture really exercises both verdicts, and the alias /
        # linkfile cases are only catchable through realpath resolution.
        self.assertEqual(verdicts, [False, False, True, True, True, True])
        self.assertTrue(cache)                     # the memo was actually used

    def test_cache_hit_detects_parent_swap(self):
        # Codex follow-up to #7: a bare per-parent memo kept serving a stale
        # resolution for the rest of the snapshot after the parent was swapped,
        # widening the documented realpath race from per-file to per-snapshot.
        # Every cache hit must revalidate the parent's (st_dev, st_ino)
        # fingerprint: resolve one file under a real dir (populating the memo),
        # rename the dir away and plant a symlink to another dir at the same
        # lexical path, then resolve a second file under that path -- the
        # second resolution must reflect the NEW target.
        box = os.path.join(self.work, "box")
        self.wf("box/first.txt", b"a")
        target = os.path.join(self.tmp, "elsewhere")
        os.makedirs(target)
        with open(os.path.join(target, "second.txt"), "wb") as fh:
            fh.write(b"b")
        cache = {}
        first = hook._realpath_cached(os.path.join(box, "first.txt"), cache)
        self.assertEqual(first,
                         os.path.join(os.path.realpath(box), "first.txt"))
        self.assertTrue(cache)                     # the memo was populated
        os.rename(box, box + ".moved")             # swap: real dir -> symlink
        os.symlink(target, box)
        second = hook._realpath_cached(os.path.join(box, "second.txt"), cache)
        self.assertEqual(second,
                         os.path.join(os.path.realpath(target), "second.txt"))

    def test_parent_swap_to_sensitive_dir_reclassifies(self):
        # The security consequence of the stale memo: a parent swapped to a
        # symlink into ~/.ssh mid-snapshot must flag subsequent files under it
        # as sensitive, not inherit the pre-swap verdict through the cache.
        real_ssh = os.path.join(self.tmp, "realhome", ".ssh")
        os.makedirs(real_ssh)
        with open(os.path.join(real_ssh, "config"), "w") as fh:
            fh.write("Host x\n")
        box = os.path.join(self.work, "box")
        self.wf("box/plain.txt", b"a")
        rcwd = os.path.realpath(self.work)
        cache = {}
        self.assertFalse(hook.path_is_sensitive(
            os.path.join(box, "plain.txt"), "box/plain.txt", self.work,
            rcwd, cache))
        os.rename(box, box + ".moved")
        os.symlink(real_ssh, box)
        self.assertTrue(hook.path_is_sensitive(
            os.path.join(box, "config"), "box/config", self.work,
            rcwd, cache))

    def test_snapshot_tree_flags_symlinked_parent_secret(self):
        # End-to-end guard: snapshot_tree (which passes the memo) still flags a
        # file whose PARENT is a symlink into a sensitive dir. walk_worktree
        # never descends symlinked dirs, so exercise the classification via a
        # relative-path secrets segment reached through the resolved form.
        self.wf("secrets/token.txt", b"t0k3n")
        os.symlink(os.path.join(self.work, "secrets"),
                   os.path.join(self.work, "alias"))
        snap = hook.snapshot_tree(self.base, self.work, self.salt, "memo-e2e")
        self.assertTrue(snap["secrets/token.txt"]["redacted"])
        self.assertTrue(snap["secrets/token.txt"]["sha"].startswith("S:"))


class TestManifestDumpSkip(StoreTestCase):
    def test_unchanged_tree_does_not_rewrite_manifest(self):
        # #7 HIGH (cheap win): a no-change snapshot must not re-dump the O(N)
        # manifest JSON. os.replace gives the file a new inode + mtime, so an
        # unchanged stat proves the dump was skipped.
        self.wf("a.txt", b"a")
        self.wf("b.txt", b"b")
        hook.snapshot_tree(self.base, self.work, self.salt, "mskip")
        mpath = hook.manifest_path(self.base, "mskip")
        st1 = os.stat(mpath)
        hook.snapshot_tree(self.base, self.work, self.salt, "mskip")  # warm, no change
        st2 = os.stat(mpath)
        self.assertEqual((st1.st_ino, st1.st_mtime_ns),
                         (st2.st_ino, st2.st_mtime_ns))
        # A real change must still refresh the manifest.
        self.wf("c.txt", b"c")
        hook.snapshot_tree(self.base, self.work, self.salt, "mskip")
        manifest = hook.load_manifest(self.base, "mskip")
        self.assertIn(os.path.join(self.work, "c.txt"), manifest)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestGapsAreNotAllClears(CeilingTestCase):
    """#8 (HIGH): the hook records a gap, so the READER must not hide it.

    `alog audit --fail-on-hit` printed "(none) -- no sensitive files were
    accessed" and exited 0 over a log that said outright it had skipped a
    snapshot. Wired into CI that is a green light on an audit that cannot see.
    """

    def _skip_a_snapshot(self, session="gap"):
        os.environ["ALOG_MAX_TREE_FILES"] = "1"
        for i in range(5):
            self.wf("f{0}.txt".format(i), b"x")
        payload = {"session_id": session, "cwd": self.work,
                   "tool_input": {"command": "true"}}
        hook.handle_pre(self.base, payload, "Bash", self.work, self.salt, "t1")
        kinds = [e.get("kind") for e in hook.read_session_events(self.base, session)]
        self.assertIn("tree_snapshot_skipped", kinds,
                      "precondition: the hook must have recorded the gap")

    def test_audit_surfaces_the_gap_and_fails_the_gate(self):
        self._skip_a_snapshot()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.cmd_audit(self.base, "gap", False, fail_on_hit=True)
        out = buf.getvalue()
        self.assertIn("INCOMPLETE", out, "the gap must be stated, not omitted")
        self.assertIn("snapshot skipped", out)
        self.assertEqual(rc, 3, "an incomplete audit must not exit 0 under --fail-on-hit")

    def test_diff_surfaces_the_gap(self):
        self._skip_a_snapshot("gap2")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_diff(self.base, "gap2", None)
        out = buf.getvalue()
        self.assertIn("INCOMPLETE", out)
        self.assertIn("NOT proof of none", out,
                      "'no file changes recorded' must be qualified when data is missing")

    def test_a_complete_audit_is_still_clean_and_exits_zero(self):
        # The qualification must not fire when there is nothing to qualify.
        self.wf("a.txt", b"x")
        payload = {"session_id": "clean", "cwd": self.work,
                   "tool_input": {"command": "true"}}
        hook.handle_pre(self.base, payload, "Bash", self.work, self.salt, "t1")
        hook.handle_post(self.base, payload, "Bash", self.work, self.salt, "t1")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.cmd_audit(self.base, "clean", False, fail_on_hit=True)
        out = buf.getvalue()
        self.assertNotIn("INCOMPLETE", out)
        self.assertIn("(none)", out)
        self.assertEqual(rc, 0)

    def test_unreadable_session_file_is_a_gap_and_fails_the_gate(self):
        hook._append_event(self.base, "blocked", {
            "seq": 1, "session": "blocked", "tool": "Read",
            "changes": [{"path": ".env", "status": "read", "sensitive": True}]})
        path = hook.session_file(self.base, "blocked")
        os.chmod(path, 0o000)
        try:
            # Root can bypass mode bits; this platform cannot exercise chmod-based
            # denial faithfully, so leave that integration case to a non-root run.
            try:
                fd = os.open(path, os.O_RDONLY)
            except OSError:
                pass
            else:
                os.close(fd)
                self.skipTest("current user can read a chmod 000 file")
            evs = alog.load_events(self.base, "blocked")
            gaps = alog._gap_events(evs)
            self.assertEqual([(e["kind"], e["count"]) for e in gaps],
                             [("session_file_unreadable", 1)])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = alog.main(["--data", self.base, "--session", "blocked",
                                "audit", "--fail-on-hit"])
            out = buf.getvalue()
            self.assertIn("INCOMPLETE", out)
            self.assertIn("could not be safely read", out)
            self.assertEqual(rc, 3)
        finally:
            os.chmod(path, 0o600)

    def test_truncated_final_line_is_a_gap_and_fails_the_gate(self):
        path = hook.session_file(self.base, "torn")
        with open(path, "w", encoding="utf-8") as fh:
            # This was a sensitive Read event before its final NDJSON record tore.
            fh.write('{"seq":1,"session":"torn","tool":"Read","changes":[')
        evs = alog.load_events(self.base, "torn")
        gaps = alog._gap_events(evs)
        self.assertEqual([(e["kind"], e["count"]) for e in gaps],
                         [("session_lines_undecodable", 1)])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.main(["--data", self.base, "--session", "torn",
                            "audit", "--fail-on-hit"])
        out = buf.getvalue()
        self.assertIn("INCOMPLETE", out)
        self.assertIn("1 undecodable line(s)", out)
        self.assertIn("IN WHAT WAS RECORDED", out)
        self.assertEqual(rc, 3)

    def test_load_gap_does_not_hide_a_valid_sensitive_event(self):
        hook._append_event(self.base, "mixed", {
            "seq": 1, "session": "mixed", "tool": "Read",
            "changes": [{"path": ".env", "status": "read", "sensitive": True}]})
        with open(hook.session_file(self.base, "mixed"), "a", encoding="utf-8") as fh:
            fh.write("{torn final record")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = alog.cmd_audit(self.base, "mixed", False, fail_on_hit=True)
        out = buf.getvalue()
        self.assertIn("INCOMPLETE", out)
        self.assertIn(".env", out)
        self.assertIn("1 sensitive access(es)", out)
        self.assertEqual(rc, 2)


class TestWalkErrorIsAGap(CeilingTestCase):
    """#8 (HIGH): an unreadable subtree used to read as "nothing changed"."""

    def test_unreadable_directory_raises_a_walk_error_gap(self):
        blocked = os.path.join(self.work, "blocked")
        os.makedirs(blocked)
        self.wf("blocked/secret.txt", b"changed behind your back")
        os.chmod(blocked, 0o000)
        try:
            with self.assertRaises(hook.TreeCeilingExceeded) as ctx:
                hook.walk_worktree(self.work)
            self.assertEqual(ctx.exception.reason, "walk_error")
            self.assertIn("blocked", ctx.exception.detail)
        finally:
            os.chmod(blocked, 0o755)

    def test_flat_directory_is_bounded_while_enumerating(self):
        # os.walk materialised the whole scandir result before the first check,
        # so a single huge directory outran both ceilings. The explicit scandir
        # traversal must trip while consuming entries.
        for i in range(200):
            self.wf("f{0}".format(i), b"x")
        with self.assertRaises(hook.TreeCeilingExceeded) as ctx:
            hook.walk_worktree(self.work, max_files=50)
        self.assertEqual(ctx.exception.reason, "file_count")
        self.assertLessEqual(ctx.exception.files_seen, 60,
                             "must stop near the ceiling, not after the whole listing")

    def test_symlinks_are_still_recorded_and_never_descended(self):
        os.makedirs(os.path.join(self.work, "real"))
        self.wf("real/a.txt", b"a")
        os.symlink(os.path.join(self.work, "real"), os.path.join(self.work, "linkdir"))
        got = hook.walk_worktree(self.work)
        names = sorted(os.path.relpath(p, self.work) for p in got)
        self.assertIn("linkdir", names, "a symlinked dir must be recorded")
        self.assertNotIn(os.path.join("linkdir", "a.txt"), names,
                         "a symlinked dir must not be descended")



class TestQuotedKeyRedaction(unittest.TestCase):
    """#8: JSON/YAML quoted keys bypassed redaction, so `{"password": "x"}` in a
    prompt or a curl body went into the NDJSON log verbatim. The bare-key rule
    cannot see them -- the closing quote sits between the name and the ':'."""

    def _assert_masked(self, text, secret, prose=False):
        out = hook._apply_secret_subs(text, prose)
        self.assertNotIn(secret, out, "secret survived redaction: " + out)
        self.assertIn("<redacted>", out)

    def test_json_quoted_keys(self):
        # Short dictionary words on purpose: a token-SHAPE rule must not be what
        # makes this pass, or the test would not be testing the key rule.
        self._assert_masked('{"password": "swordfish"}', "swordfish")
        self._assert_masked('{"client_secret":"hunter2"}', "hunter2")
        self._assert_masked('{"api_key": "orange"}', "orange")

    def test_single_quoted_yaml_style_key(self):
        self._assert_masked("'token': 'banana'", "banana")

    def test_inside_a_command_body(self):
        self._assert_masked('curl -d \'{"api_key": "melon"}\' https://x.test', "melon")

    def test_high_confidence_key_masks_even_in_prose(self):
        self._assert_masked('パスワードは {"password": "swordfish"} です',
                            "swordfish", prose=True)

    def test_ordinary_prose_survives(self):
        # The narrowing must not start eating normal text.
        out = hook._apply_secret_subs('{"auth": "yes"}', True)
        self.assertEqual(out, '{"auth": "yes"}')


class TestSecretDirectorySegments(unittest.TestCase):
    """#8: `.secrets/` `.secret/` `secret/` were classified NON-sensitive, so
    `audit --fail-on-hit` could exit 0 over a read of `.secrets/token.txt`."""

    def _sens(self, rel):
        cwd = "/tmp/w"
        return hook.path_is_sensitive(os.path.join(cwd, rel), rel, cwd)

    def test_secret_directory_variants_are_sensitive(self):
        for rel in (".secrets/token.txt", ".secret/token.txt",
                    "secret/token.txt", "secrets/token.txt"):
            self.assertTrue(self._sens(rel), rel)

    def test_words_merely_starting_with_secret_are_not(self):
        for rel in ("docs/secretary.md", "notes/secretariat.txt", "src/main.py"):
            self.assertFalse(self._sens(rel), rel)


class TestStoreSymlinkRefused(unittest.TestCase):
    """#8: `.alog` symlinked at another directory got our subdirectories created
    inside it, its permissions changed, and a file named `salt` there could be
    overwritten by the healing path."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agent-trail-symlink.")
        self.victim = os.path.join(self.tmp, "victim")
        os.makedirs(self.victim)
        with open(os.path.join(self.victim, "salt"), "w", encoding="utf-8") as fh:
            fh.write("important")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_symlinked_store_root_is_refused(self):
        link = os.path.join(self.tmp, "store")
        os.symlink(self.victim, link)
        with self.assertRaises(hook.StorePathUnsafe):
            hook.ensure_dirs(link)
        # and nothing was created or clobbered in the target
        self.assertEqual(sorted(os.listdir(self.victim)), ["salt"])
        with open(os.path.join(self.victim, "salt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "important")

    def test_symlinked_subdir_is_refused(self):
        base = os.path.join(self.tmp, "store2")
        os.makedirs(base)
        os.symlink(self.victim, os.path.join(base, "sessions"))
        with self.assertRaises(hook.StorePathUnsafe):
            hook.ensure_dirs(base)
        self.assertEqual(sorted(os.listdir(self.victim)), ["salt"])

    def test_a_regular_file_where_the_store_should_be_is_refused(self):
        path = os.path.join(self.tmp, "notadir")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x")
        with self.assertRaises(hook.StorePathUnsafe):
            hook.ensure_dirs(path)

    def test_a_normal_store_still_works(self):
        base = os.path.join(self.tmp, "ok")
        hook.ensure_dirs(base)
        for sub in ("sessions", "pending", "locks", "manifests", "cursors"):
            self.assertTrue(os.path.isdir(os.path.join(base, sub)), sub)


class TestCursorFileIdentity(StoreTestCase):
    """#8: the cursor keyed on PATH only, so a transcript replaced at the same
    pathname by a different file of at least the old size resumed at the old
    offset and permanently lost every turn before it. The size clamp only catches
    a replacement that is SHORTER."""

    def _write(self, path, text):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_same_path_replacement_resets_the_cursor(self):
        tpath = os.path.join(self.tmp, "t.jsonl")
        self._write(tpath, "x" * 500)
        hook.write_cursor(self.base, "s", 400, tpath)
        self.assertEqual(hook.read_cursor(self.base, "s", tpath), 400)

        # Replace with a DIFFERENT file (new inode) that is not shorter.
        os.remove(tpath)
        self._write(tpath, "y" * 900)
        self.assertEqual(
            hook.read_cursor(self.base, "s", tpath), 0,
            "a new file at the same path must not inherit the old offset")

    def test_same_file_keeps_the_cursor(self):
        tpath = os.path.join(self.tmp, "t2.jsonl")
        self._write(tpath, "x" * 500)
        hook.write_cursor(self.base, "s2", 400, tpath)
        with open(tpath, "a", encoding="utf-8") as fh:   # append: same inode
            fh.write("z" * 100)
        self.assertEqual(hook.read_cursor(self.base, "s2", tpath), 400,
                         "appending must not throw the cursor away")

    def test_legacy_cursor_without_identity_resets(self):
        tpath = os.path.join(self.tmp, "t3.jsonl")
        self._write(tpath, "x" * 100)
        with open(hook._cursor_path(self.base, "s3"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"offset": 50, "path": tpath}))   # pre-identity
        self.assertEqual(hook.read_cursor(self.base, "s3", tpath), 0)

    def test_missing_transcript_resets(self):
        tpath = os.path.join(self.tmp, "gone.jsonl")
        self._write(tpath, "x" * 100)
        hook.write_cursor(self.base, "s4", 50, tpath)
        os.remove(tpath)
        self.assertEqual(hook.read_cursor(self.base, "s4", tpath), 0)


class TestSensitiveSizeNotPersisted(StoreTestCase):
    """#8: `alog diff` suppresses a sensitive file's size, but the raw byte count
    still sat in cleartext in the two artifacts the reader never renders -- an
    orphaned pending Pre and the Bash tree manifest (both the cached record AND
    its stat reuse key). That contradicted README's "sensitive files record no
    size" and leaked a side channel on key type / token shape to anyone who could
    read the store."""

    SECRET = "ANTHROPIC_API_KEY=sk-ant-notreal-000\n"     # a distinctive length

    @staticmethod
    def _contains_number(node, n):
        """True if the parsed JSON holds `n` as an actual NUMBER, anywhere.

        Parsed, not regexed. The manifest carries the length as a bare ARRAY
        element in its reuse key, so a `"size":N` substring search walks straight
        past it -- but a plain digit search over the raw text matches digits
        inside a random hex digest too, which made this test pass or fail
        depending on the salt. Walking the decoded values is exact.
        """
        if isinstance(node, bool):
            return False
        if isinstance(node, int):
            return node == n
        if isinstance(node, dict):
            return any(TestSensitiveSizeNotPersisted._contains_number(v, n)
                       for v in node.values())
        if isinstance(node, list):
            return any(TestSensitiveSizeNotPersisted._contains_number(v, n)
                       for v in node)
        return False

    def _raw_length_hits(self, n):
        """Every store artifact holding `n` as a JSON number."""
        hits = []
        for dirpath, _dirs, files in os.walk(self.base):
            for name in files:
                path = os.path.join(dirpath, name)
                try:
                    text = pathlib.Path(path).read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                for line in text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        node = json.loads(line)
                    except ValueError:
                        continue
                    if self._contains_number(node, n):
                        hits.append(os.path.relpath(path, self.base))
                        break
        return hits

    def test_no_artifact_keeps_a_sensitive_file_byte_length(self):
        env = os.path.join(self.work, ".env")
        with open(env, "w", encoding="utf-8") as fh:
            fh.write(self.SECRET)
        n = len(self.SECRET)
        # A Read that never gets its Post (orphaned pending) + a Bash tree snapshot.
        hook.handle_pre(self.base, {"session_id": "s1", "cwd": self.work,
                                    "tool_input": {"file_path": env}},
                        "Read", self.work, self.salt, "t1")
        hook.handle_pre(self.base, {"session_id": "s2", "cwd": self.work,
                                    "tool_input": {"command": "ls"}},
                        "Bash", self.work, self.salt, "b1")
        self.assertEqual(self._raw_length_hits(n), [])

    def test_size_digest_still_detects_a_size_change(self):
        """The digest replaces the number for storage only -- every consumer
        compares sizes for equality, so change detection must survive."""
        same = hook._size_field(self.salt, 37, True)
        self.assertEqual(same, hook._size_field(self.salt, 37, True))
        self.assertNotEqual(same, hook._size_field(self.salt, 38, True))
        self.assertTrue(same.startswith("Z:"))

    def test_non_sensitive_size_is_still_the_plain_number(self):
        """Don't over-redact: a normal file's size is part of the diff story."""
        self.assertEqual(hook._size_field(self.salt, 37, False), 37)
        pub = os.path.join(self.work, "public.txt")
        with open(pub, "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        self.assertEqual(hook.snapshot_file(pub, self.salt, False)["size"], 6)

    def test_diff_never_renders_a_digest_as_a_size(self):
        """before_size/after_size are gated on the sensitive flag, so the digest
        string must never reach the reader's size columns."""
        env = os.path.join(self.work, ".env")
        with open(env, "w", encoding="utf-8") as fh:
            fh.write(self.SECRET)
        before = {".env": hook.snapshot_file(env, self.salt, True)}
        with open(env, "a", encoding="utf-8") as fh:
            fh.write("EXTRA=1\n")
        after = {".env": hook.snapshot_file(env, self.salt, True)}
        changes = hook.build_changes(before, after, True, None)
        self.assertEqual(len(changes), 1)
        rec = changes[0]
        self.assertEqual(rec["status"], "modified")     # change still detected
        self.assertTrue(rec["sensitive"])
        self.assertNotIn("before_size", rec)
        self.assertNotIn("after_size", rec)


class TestTamperedStatusDoesNotAbort(StoreTestCase):
    """T2-1: a crafted event with an UNHASHABLE status (`{}` / `[]`) raised
    TypeError inside `STATUS_LETTER.get(...)`, aborting the whole command --
    including `audit --fail-on-hit`, whose non-zero exit is what CI keys on. One
    junk line must never take the audit down with it."""

    def _write(self, session, change):
        hook._append_event(self.base, session,
                           {"seq": 1, "tool": "Edit", "changes": [change]})

    def _run(self, fn, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fn(*args)
        return rc, buf.getvalue()

    def test_unhashable_status_renders_as_unknown_in_show(self):
        self._write("s1", {"path": "a.txt", "status": {}, "sensitive": False})
        rc, out = self._run(alog.cmd_show, self.base, "s1", False)
        self.assertEqual(rc, 0)
        self.assertIn("a.txt", out)

    def test_unhashable_status_does_not_abort_audit(self):
        self._write("s2", {"path": ".env", "status": [], "sensitive": True})
        rc, out = self._run(alog.cmd_audit, self.base, "s2", False, True)
        # The sensitive access must still be reported, and --fail-on-hit still exit 2.
        self.assertEqual(rc, 2)
        self.assertIn(".env", out)

    def test_unhashable_status_does_not_abort_diff(self):
        self._write("s3", {"path": "a.txt", "status": {}, "before": "D:1",
                           "after": "D:2"})
        rc, _out = self._run(alog.cmd_diff, self.base, "s3", None)
        self.assertEqual(rc, 0)


class TestSymlinkRetargetRendering(StoreTestCase):
    """T2-3: a non-regular record carries a hardcoded size 0, so a symlink REPOINT
    (`ln -sf /etc/shadow link`) rendered as `modified: link (0 -> 0 bytes, +0)` --
    the security-relevant case reading like a no-op edit."""

    def test_retarget_is_named_not_shown_as_a_zero_byte_edit(self):
        link = os.path.join(self.work, "link")
        target_a = os.path.join(self.work, "a.txt")
        target_b = os.path.join(self.work, "b.txt")
        for t in (target_a, target_b):
            with open(t, "w", encoding="utf-8") as fh:
                fh.write("x")
        os.symlink(target_a, link)
        before = {"link": hook.snapshot_file(link, self.salt, False)}
        os.remove(link)
        os.symlink(target_b, link)
        after = {"link": hook.snapshot_file(link, self.salt, False)}

        changes = hook.build_changes(before, after, True, None)
        self.assertEqual(len(changes), 1)
        rec = changes[0]
        self.assertEqual(rec["status"], "modified")      # the repoint IS a change
        self.assertEqual(rec.get("kind"), "non-regular")
        self.assertTrue(rec.get("link_changed"))

        out = "\n".join(alog.render_one_diff({"seq": 1, "tool": "Bash"}, rec))
        self.assertIn("symlink retargeted", out)
        self.assertNotIn("0 -> 0 bytes", out)

    def test_unchanged_symlink_is_not_called_a_retarget(self):
        link = os.path.join(self.work, "link")
        target = os.path.join(self.work, "a.txt")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("x")
        os.symlink(target, link)
        rec = hook.snapshot_file(link, self.salt, False)
        changes = hook.build_changes({"link": rec}, {"link": rec}, True, None)
        self.assertEqual(changes[0]["status"], "read")
        self.assertFalse(changes[0].get("link_changed"))


class TestLegacyObjectStoreWarning(StoreTestCase):
    """T2-2: `alog diff` printed "file content is never stored" even against a v0.1
    store whose `objects/` directory still holds the bytes. v0.2 stopped writing
    there but never deletes it, so the claim was false for any upgraded store."""

    def _diff(self, session):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            alog.cmd_diff(self.base, session, None)
        return buf.getvalue()

    def _one_change(self, session):
        hook._append_event(self.base, session,
                           {"seq": 1, "tool": "Edit",
                            "changes": [{"path": "a.txt", "status": "modified",
                                         "before": "D:1", "after": "D:2"}]})

    def test_clean_store_keeps_the_never_stored_note(self):
        self._one_change("s1")
        self.assertIn("never stored", self._diff("s1"))
        self.assertFalse(alog.legacy_object_store(self.base))

    def test_legacy_objects_dir_replaces_the_note_with_a_warning(self):
        objects = os.path.join(self.base, "objects")
        os.makedirs(objects)
        with open(os.path.join(objects, "ab12"), "w", encoding="utf-8") as fh:
            fh.write("stored file content from v0.1")
        self._one_change("s2")
        out = self._diff("s2")
        self.assertTrue(alog.legacy_object_store(self.base))
        self.assertIn("HOLDS FILE CONTENT", out)
        self.assertNotIn("content is never stored", out)

    def test_empty_objects_dir_is_not_flagged(self):
        """An emptied-out legacy dir holds nothing; don't cry wolf."""
        os.makedirs(os.path.join(self.base, "objects"))
        self._one_change("s3")
        self.assertFalse(alog.legacy_object_store(self.base))
        self.assertIn("never stored", self._diff("s3"))

    def test_unreadable_objects_dir_fails_toward_the_warning(self):
        objects = os.path.join(self.base, "objects")
        os.makedirs(objects)
        with open(os.path.join(objects, "ab12"), "w", encoding="utf-8") as fh:
            fh.write("stored file content from v0.1")
        self._one_change("s4")
        os.chmod(objects, 0o000)
        try:
            try:
                os.listdir(objects)
            except OSError:
                pass
            else:
                self.skipTest("current user can list a chmod 000 directory")
            self.assertTrue(alog.legacy_object_store(self.base))
            out = self._diff("s4")
            self.assertIn("HOLDS FILE CONTENT", out)
            self.assertNotIn("content is never stored", out)
        finally:
            os.chmod(objects, 0o700)


class TestLegacyPlainHexEventRenders(StoreTestCase):
    """T3-1: backward readability of a v0.1 event (plain unsalted 64-hex digests,
    no `D:`/`S:` prefix) is promised but was never tested."""

    def test_v01_event_renders_without_crashing(self):
        b, a = "a" * 64, "b" * 64
        hook._append_event(self.base, "s1",
                           {"seq": 1, "tool": "Edit",
                            "changes": [{"path": "old.txt", "status": "modified",
                                         "before": b, "after": a,
                                         "before_size": 10, "after_size": 12}]})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(alog.cmd_diff(self.base, "s1", None), 0)
            self.assertEqual(alog.cmd_show(self.base, "s1", False), 0)
        out = buf.getvalue()
        self.assertIn("old.txt", out)
        self.assertIn("10", out)          # sizes still render for a legacy record
        self.assertIn("12", out)

    def test_v01_plain_hex_is_not_mistaken_for_a_sensitive_digest(self):
        """Only an `S:` prefix marks sensitive; a plain 64-hex digest must not
        trip the sensitive branch and hide an ordinary file's diff."""
        rec = {"path": "old.txt", "status": "modified",
               "before": "s" * 64, "after": "b" * 64,
               "before_size": 10, "after_size": 12}
        out = "\n".join(alog.render_one_diff({"seq": 1, "tool": "Edit"}, rec))
        self.assertNotIn("sensitive", out)
        self.assertIn("modified", out)


class TestSlackTokenRedaction(unittest.TestCase):
    """T3-2: `xapp-` / `xoxe-` masking in redact_command is live behaviour that
    lost its only test when the sniff tests were deleted."""

    # DELIBERATELY SHORT fixtures. A realistic-length Slack token here is matched
    # by GitHub's secret scanner and Push Protection rejects the push -- a dummy
    # of the real SHAPE is still a "secret" to the scanner. These keep the prefix
    # and separator structure the redaction regexes key on, and nothing more.
    SHAPES = ("xoxb-1-2-abcd", "xoxp-1-2-abcd", "xoxa-1-2-abcd",
              "xoxe-1-abcdefgh", "xapp-1-A1-2-abcdefgh")

    def test_slack_token_shapes_are_masked(self):
        for token in self.SHAPES:
            out = hook.redact_command(
                "curl -H 'Authorization: Bearer " + token + "'")
            self.assertNotIn(token, out, token)

    def test_the_fixtures_would_survive_an_unredacted_path(self):
        """Guard against the fixtures being so short they stop matching: if a
        shape ever falls out of the regex, this test must fail rather than the
        masking test passing because there was nothing to mask."""
        for token in self.SHAPES:
            self.assertNotEqual(hook.redact_command("x " + token), "x " + token,
                                token)

    def test_masking_keeps_the_command_name(self):
        out = hook.redact_command("curl -d token=xoxb-1-2-abcd")
        self.assertTrue(out.startswith("curl"), out)


class TestOrdinaryChangeKeepsSizes(StoreTestCase):
    """T3-3: the size fields on ordinary added/modified/deleted changes had no unit
    test -- only the sensitive-omission path did, so a regression that dropped
    sizes everywhere would have gone unnoticed."""

    def _rec(self, path, text):
        p = os.path.join(self.work, path)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return hook.snapshot_file(p, self.salt, False)

    def test_added_modified_deleted_all_carry_sizes(self):
        before = {"a.txt": self._rec("a.txt", "12345"),
                  "gone.txt": self._rec("gone.txt", "xyz")}
        after = {"a.txt": self._rec("a.txt", "1234567890"),
                 "new.txt": self._rec("new.txt", "hi")}
        by_path = {c["path"]: c for c in
                   hook.build_changes(before, after, True, None)}

        self.assertEqual(by_path["a.txt"]["status"], "modified")
        self.assertEqual(by_path["a.txt"]["before_size"], 5)
        self.assertEqual(by_path["a.txt"]["after_size"], 10)

        self.assertEqual(by_path["new.txt"]["status"], "added")
        self.assertEqual(by_path["new.txt"]["after_size"], 2)

        self.assertEqual(by_path["gone.txt"]["status"], "deleted")
        self.assertEqual(by_path["gone.txt"]["before_size"], 3)

    def test_renderer_shows_the_byte_delta(self):
        rec = {"path": "a.txt", "status": "modified", "before": "D:1",
               "after": "D:2", "before_size": 5, "after_size": 10}
        out = "\n".join(alog.render_one_diff({"seq": 1, "tool": "Edit"}, rec))
        self.assertIn("5 -> 10 bytes", out)
        self.assertIn("+5", out)


class TestCursorSurvivesInodeReuse(StoreTestCase):
    """CI regression: dev/ino alone is not file identity.

    A filesystem may hand a newly created file the inode a just-deleted one
    released, and Linux ext4/overlayfs does so routinely -- the same-path
    replacement test passed on macOS and failed on ubuntu for exactly that
    reason. When the inode matches, the cursor was judged still valid and the
    replacement transcript's leading turns were silently skipped, which is the
    bug the identity check exists to prevent.

    Inode reuse cannot be provoked reliably, so it is FORCED here: `os.stat` is
    pinned to the pre-replacement result. Without the head digest the cursor
    survives and the test fails on every platform.
    """

    def _write(self, path, text):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_replacement_onto_the_same_inode_still_resets(self):
        tpath = os.path.join(self.tmp, "t.jsonl")
        self._write(tpath, "x" * 500)
        hook.write_cursor(self.base, "s", 400, tpath)
        pinned = os.stat(tpath)             # capture BEFORE the replacement
        os.remove(tpath)
        self._write(tpath, "y" * 500)       # different file, identical length

        real_stat = os.stat
        os.stat = lambda p, *a, **kw: (
            pinned if p == tpath else real_stat(p, *a, **kw))
        try:
            self.assertEqual(
                hook.read_cursor(self.base, "s", tpath), 0,
                "a replacement that lands on the reused inode must still reset")
        finally:
            os.stat = real_stat

    def test_append_to_a_short_file_keeps_the_cursor(self):
        """The window is pinned at write time, so a transcript shorter than the
        cap does not invalidate its own cursor every time it grows -- which a
        naive 'hash up to N bytes' would do on every single turn."""
        tpath = os.path.join(self.tmp, "short.jsonl")
        self._write(tpath, "x" * 10)        # far below CURSOR_HEAD_BYTES
        hook.write_cursor(self.base, "s2", 8, tpath)
        for _ in range(3):
            with open(tpath, "a", encoding="utf-8") as fh:
                fh.write("z" * 10)
            self.assertEqual(hook.read_cursor(self.base, "s2", tpath), 8)

    def test_truncation_resets_the_cursor(self):
        tpath = os.path.join(self.tmp, "t3.jsonl")
        self._write(tpath, "x" * 500)
        hook.write_cursor(self.base, "s3", 400, tpath)
        self._write(tpath, "x" * 100)
        self.assertEqual(hook.read_cursor(self.base, "s3", tpath), 0)

    def test_legacy_cursor_without_a_head_digest_resets(self):
        """A cursor written by an older version has no head window; re-reading is
        safe (recorded_turn_ids dedups), trusting it is not."""
        tpath = os.path.join(self.tmp, "t4.jsonl")
        self._write(tpath, "x" * 500)
        st = os.stat(tpath)
        with open(hook._cursor_path(self.base, "s4"), "w", encoding="utf-8") as fh:
            json.dump({"offset": 400, "path": tpath,
                       "dev": st.st_dev, "ino": st.st_ino}, fh)
        self.assertEqual(hook.read_cursor(self.base, "s4", tpath), 0)


class TestSessionIdValidation(StoreTestCase):
    """--session names a file inside the store; it must not be able to name one
    outside it. The loader already hardens the file it opens (regular-only,
    O_NOFOLLOW); this covers WHICH file it is allowed to open."""

    def _outside(self, content):
        p = os.path.join(self.tmp, "outside.ndjson")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        return p

    def test_a_traversing_session_id_is_rejected_before_any_read(self):
        self._outside('{"ts":1,"kind":"tool","command":"SECRET-CMD"}\n')
        for sid in ("../outside", "../../outside", "a/../../outside",
                    "/etc/passwd", "a\0b"):
            with self.subTest(sid=sid):
                with self.assertRaises(SystemExit) as cm:
                    alog.load_events(self.base, sid)
                self.assertIn("invalid --session", str(cm.exception))
                self.assertNotIn("SECRET-CMD", str(cm.exception))

    def test_recorded_ids_still_load(self):
        os.makedirs(alog.sessions_dir(self.base), exist_ok=True)
        with open(os.path.join(alog.sessions_dir(self.base), "s-1.ndjson"),
                  "w", encoding="utf-8") as fh:
            fh.write('{"ts":1,"seq":1,"kind":"tool","session":"s-1"}\n')
        self.assertEqual(len(alog.load_events(self.base, "s-1")), 1)
        self.assertTrue(alog.valid_session_id("s-1"))
        self.assertTrue(alog.valid_session_id("0a1b2c3d.e4f5"))

    def test_odd_but_in_store_names_stay_readable(self):
        """A listed file like 'bad id.ndjson' is inside the store: rejecting it would
        make `alog sessions` abort for every session because of one odd name."""
        os.makedirs(alog.sessions_dir(self.base), exist_ok=True)
        with open(os.path.join(alog.sessions_dir(self.base), "bad id.ndjson"),
                  "w", encoding="utf-8") as fh:
            fh.write('{"ts":1,"seq":1,"kind":"tool","session":"bad id"}\n')
        self.assertIn("bad id", alog.list_session_ids(self.base))
        self.assertEqual(len(alog.load_events(self.base, "bad id")), 1)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(alog.cmd_sessions(self.base), 0)
        self.assertIn("bad id", buf.getvalue())

    def test_dot_named_session_files_stay_inside_the_store(self):
        """'..ndjson' / '...ndjson' list as '.' / '..'; they are files in sessions/,
        not directory references, so listing and loading them must not abort."""
        d = alog.sessions_dir(self.base)
        os.makedirs(d, exist_ok=True)
        for sid in (".", ".."):
            with open(os.path.join(d, sid + ".ndjson"), "w", encoding="utf-8") as fh:
                fh.write('{"ts":1,"seq":1,"kind":"tool","session":"x"}\n')
            self.assertEqual(len(alog.load_events(self.base, sid)), 1)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(alog.cmd_sessions(self.base), 0)

    def test_an_empty_named_session_file_is_one_session_not_all(self):
        """'.ndjson' lists as the id ''. It must neither abort `alog sessions` nor be
        mistaken for "no --session given" and pull in every other session."""
        d = alog.sessions_dir(self.base)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, ".ndjson"), "w", encoding="utf-8") as fh:
            fh.write('{"ts":1,"seq":1,"kind":"tool","session":"x"}\n')
        with open(os.path.join(d, "real.ndjson"), "w", encoding="utf-8") as fh:
            fh.write('{"ts":1,"seq":1,"kind":"tool","session":"real"}\n'
                     '{"ts":2,"seq":2,"kind":"tool","session":"real"}\n')
        self.assertIn("", alog.list_session_ids(self.base))
        self.assertEqual(len(alog.load_events(self.base, "")), 1)
        self.assertEqual(len(alog.load_events(self.base, None)), 3)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(alog.cmd_sessions(self.base), 0)
        self.assertIn("real", buf.getvalue())

    def test_validator_accepts_exactly_what_the_hook_writes(self):
        """_safe_session is the writer; every name it can emit must be readable."""
        for raw in ("plain", "a/b", "a_b", "", "..", "日本語", 1, ["x"]):
            with self.subTest(raw=raw):
                self.assertTrue(alog.valid_session_id(hook._safe_session(raw)))


class TestCdAcrossPrePost(StoreTestCase):
    """A Bash `cd sub && ...` makes Claude Code report a DIFFERENT cwd on the Post
    than on the Pre. The Post must still find its Pre (same store) and diff against
    the Pre's walk root, or parent-level changes vanish and an orphan Pre lingers."""

    def _run(self, evn, tid, cwd, command):
        import sys

        class FakeStdin:
            def __init__(self, d):
                self.buffer = io.BytesIO(d)
        old = sys.stdin
        try:
            sys.stdin = FakeStdin(json.dumps({
                "hook_event_name": evn, "tool_name": "Bash", "session_id": "cdsess",
                "cwd": cwd, "tool_use_id": tid,
                "tool_input": {"command": command}}).encode())
            hook.main()
        finally:
            sys.stdin = old

    def setUp(self):
        super().setUp()
        self._saved_env = {k: os.environ.pop(k, None)
                           for k in ("ALOG_DATA", "CLAUDE_PROJECT_DIR")}

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        super().tearDown()

    def test_post_after_cd_pairs_with_pre_and_sees_parent_changes(self):
        a = self.work
        sub = os.path.join(a, "sub")
        os.makedirs(sub)
        self.wf("keep.txt", b"keep\n")
        store = os.path.join(a, ".alog")
        cmd = "cd sub && echo hi > ../new.txt && rm ../keep.txt"
        self._run("PreToolUse", "t1", a, cmd)
        self.wf("new.txt", b"hi\n")                       # the command's real effects
        os.remove(os.path.join(a, "keep.txt"))
        self._run("PostToolUse", "t1", sub, cmd)

        evs = hook.read_session_events(store, "cdsess")
        post = [e for e in evs if e.get("tool_use_id") == "t1" and "changes" in e]
        self.assertEqual(len(post), 1, "Post must land in the Pre's store")
        post = post[0]
        self.assertTrue(post["had_before"])
        got = {c["path"]: c["status"] for c in post["changes"]}
        self.assertEqual(got.get("new.txt"), "added")
        self.assertEqual(got.get("keep.txt"), "deleted")
        self.assertEqual(hook.list_pending(store, "cdsess"), [], "no orphan Pre")
        self.assertFalse(os.path.exists(os.path.join(sub, ".alog", "pending",
                                                     "cdsess.json")))

        # A later Bash in A is not made 'ambiguous' by a lingering orphan Pre.
        self._run("PreToolUse", "t2", a, "echo x > later.txt")
        self.wf("later.txt", b"x\n")
        self._run("PostToolUse", "t2", a, "echo x > later.txt")
        ev2 = [e for e in hook.read_session_events(store, "cdsess")
               if e.get("tool_use_id") == "t2" and "changes" in e][0]
        self.assertEqual(ev2["concurrent"], [])
        rec = [c for c in ev2["changes"] if c["path"] == "later.txt"][0]
        self.assertEqual(rec.get("attribution"), "exclusive")

    def test_post_after_cd_uses_pre_root_with_alog_data(self):
        # With a fixed ALOG_DATA the store is shared, but the Post must still diff
        # against the Pre's walk root, not walk A/sub with sub-relative paths.
        os.environ["ALOG_DATA"] = self.base
        a = self.work
        sub = os.path.join(a, "sub")
        os.makedirs(sub)
        self.wf("keep.txt", b"keep\n")
        self.wf("sub/inner.txt", b"i\n")
        cmd = "cd sub && rm ../keep.txt"
        self._run("PreToolUse", "t1", a, cmd)
        os.remove(os.path.join(a, "keep.txt"))
        self._run("PostToolUse", "t1", sub, cmd)
        post = [e for e in hook.read_session_events(self.base, "cdsess")
                if e.get("tool_use_id") == "t1" and "changes" in e][0]
        got = {c["path"]: c["status"] for c in post["changes"]
               if c["status"] != "read"}
        self.assertEqual(got, {"keep.txt": "deleted"})
        self.assertEqual(post["cwd"], a)
        self.assertEqual(post["post_cwd"], sub)

    def test_later_tool_in_subdir_reuses_session_store(self):
        # Once the session has a store at A, a tool whose cwd is A/sub keeps
        # writing there instead of fragmenting a new A/sub/.alog.
        a = self.work
        sub = os.path.join(a, "sub")
        os.makedirs(sub)
        self._run("PreToolUse", "t1", a, "true")
        self._run("PostToolUse", "t1", a, "true")
        self._run("PreToolUse", "t2", sub, "true")
        self._run("PostToolUse", "t2", sub, "true")
        ids = [e.get("tool_use_id") for e in
               hook.read_session_events(os.path.join(a, ".alog"), "cdsess")]
        self.assertIn("t2", ids)
        self.assertFalse(os.path.exists(os.path.join(sub, ".alog")))


class TestStorePruning(StoreTestCase):
    """Per-session manifests/pending/cursors were never deleted, so the store grew
    one file per session forever. Stale ones are pruned by mtime, throttled."""

    def _mk(self, sub, name, age_days):
        p = os.path.join(self.base, sub, name)
        with open(p, "w") as fh:
            fh.write("{}")
        t = time.time() - age_days * 86400
        os.utime(p, (t, t))
        return p

    def test_stale_files_pruned_fresh_kept_and_throttled(self):
        old = [self._mk(s, "old" + ext, 30) for s, ext in
               (("manifests", ".json"), ("pending", ".json"), ("cursors", ".json"))]
        fresh = [self._mk(s, "new" + ext, 0) for s, ext in
                 (("manifests", ".json"), ("pending", ".json"), ("cursors", ".json"))]
        lock = self._mk("locks", "old.lock", 30)        # locks are never pruned
        session_log = self._mk("sessions", "old.ndjson", 30)  # audit data is kept
        hook.prune_stale_store(self.base)
        for p in old:
            self.assertFalse(os.path.exists(p), p)
        for p in fresh + [lock, session_log]:
            self.assertTrue(os.path.exists(p), p)
        # Throttled: a second call within the interval does not rescan.
        again = self._mk("manifests", "old2.json", 30)
        hook.prune_stale_store(self.base)
        self.assertTrue(os.path.exists(again))

    def test_main_prunes_stale_manifest(self):
        import sys

        class FakeStdin:
            def __init__(self, d):
                self.buffer = io.BytesIO(d)
        stale = self._mk("manifests", "gone.json", 30)
        old, old_env = sys.stdin, os.environ.get("ALOG_DATA")
        os.environ["ALOG_DATA"] = self.base
        try:
            sys.stdin = FakeStdin(json.dumps({
                "hook_event_name": "PreToolUse", "tool_name": "Bash",
                "session_id": "p", "cwd": self.work, "tool_use_id": "x",
                "tool_input": {"command": "true"}}).encode())
            hook.main()
        finally:
            sys.stdin = old
            if old_env is None:
                os.environ.pop("ALOG_DATA", None)
            else:
                os.environ["ALOG_DATA"] = old_env
        self.assertFalse(os.path.exists(stale))
