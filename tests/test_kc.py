import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KC_PATH = os.path.join(REPO_ROOT, "bin", "kc")

loader = importlib.machinery.SourceFileLoader("kc_mod", KC_PATH)
spec = importlib.util.spec_from_loader("kc_mod", loader)
kc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kc)


class TestKcPureLogic(unittest.TestCase):
    def test_sh_quote_handles_single_quotes_and_specials(self):
        raw = "a'b\"c$HOME\\d e"
        quoted = kc.sh_quote(raw)
        out = subprocess.check_output(["/bin/sh", "-c", f"X={quoted}; printf '%s' \"$X\""], text=True)
        self.assertEqual(out, raw)

    def test_fish_quote_escapes_backslashes_and_quotes(self):
        raw = "x'y\\z$var"
        quoted = kc.fish_quote(raw)
        self.assertTrue(quoted.startswith("'") and quoted.endswith("'"))
        if os.path.exists("/opt/homebrew/bin/fish"):
            out = subprocess.check_output(
                ["/opt/homebrew/bin/fish", "-c", f"set -l X {quoted}; printf '%s' \"$X\""], text=True
            )
            self.assertEqual(out, raw)

    def test_parse_exec_args_direct_and_alias(self):
        pairs, cmd = kc.parse_exec_args(["API_KEY", "DST_KEY=SRC_KEY", "--", "env"])
        self.assertEqual(pairs, [("API_KEY", "API_KEY"), ("DST_KEY", "SRC_KEY")])
        self.assertEqual(cmd, ["env"])

    def test_parse_exec_args_rejects_bad_syntax(self):
        with self.assertRaises(ValueError):
            kc.parse_exec_args(["API_KEY", "env"])
        with self.assertRaises(ValueError):
            kc.parse_exec_args(["API_KEY", "--"])
        with self.assertRaises(ValueError):
            kc.parse_exec_args(["bad-name", "--", "true"])

    def test_reveal_guard_blocks_ai_agents_and_pipes(self):
        ok, msg = kc.check_reveal_allowed("TOK", env={"CLAUDECODE": "1"}, stdin_tty=True, stdout_tty=True)
        self.assertFalse(ok)
        self.assertIn("CLAUDECODE", msg)

        ok2, msg2 = kc.check_reveal_allowed("TOK", env={}, stdin_tty=False, stdout_tty=True)
        self.assertFalse(ok2)
        self.assertIn("non-interactive", msg2)

        ok3, _ = kc.check_reveal_allowed("TOK", env={}, stdin_tty=True, stdout_tty=True)
        self.assertTrue(ok3)


@unittest.skipUnless(sys.platform == "darwin", "macOS Keychain integration tests require Darwin")
class TestKcKeychainIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = os.environ.copy()
        self.env["KC_SERVICE"] = "kc-unit-test-ephemeral"
        self.env["KC_CONFIG_DIR"] = self.tmp.name
        self.env["KC_RAYCAST_DIR"] = os.path.join(self.tmp.name, "raycast-scripts")

    def tearDown(self):
        for name in ("TEST_ALPHA", "TEST_BETA", "TEST_MCP"):
            subprocess.run(
                ["/usr/bin/security", "delete-generic-password", "-s", "kc-unit-test-ephemeral", "-a", name],
                capture_output=True,
            )
        for acct in ("target-a:TEST_ALPHA", "target-b:TEST_ALPHA"):
            subprocess.run(
                ["/usr/bin/security", "delete-generic-password", "-s", "kc-unit-test-target", "-a", acct],
                capture_output=True,
            )
        self.tmp.cleanup()

    def run_kc(self, *args, input_text=None):
        return subprocess.run(
            [sys.executable, KC_PATH, *args],
            input=input_text,
            text=True,
            capture_output=True,
            env=self.env,
        )

    def test_lifecycle_set_status_exec_rename_delete(self):
        secret = "s3cr3t!Value'With\"Quotes=42"
        r = self.run_kc("set-stdin", "TEST_ALPHA", "--mcp-only", input_text=secret)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(secret, r.stdout)

        st = self.run_kc("status")
        self.assertEqual(st.returncode, 0)
        self.assertIn("TEST_ALPHA", st.stdout)
        self.assertIn("mcp-only", st.stdout)
        self.assertNotIn(secret, st.stdout)

        # mcp-only variable must NOT appear in `kc env sh`
        env_out = self.run_kc("env", "sh")
        self.assertNotIn("TEST_ALPHA", env_out.stdout)

        # `kc exec` with alias injects exact value in child process RAM
        ex = self.run_kc(
            "exec", "INJECTED_VAR=TEST_ALPHA", "--",
            sys.executable, "-c", "import os; print(os.environ['INJECTED_VAR'] == " + repr(secret) + ")"
        )
        self.assertEqual(ex.returncode, 0, ex.stderr)
        self.assertEqual(ex.stdout.strip(), "True")

        # Rename preserves value and scope
        rn = self.run_kc("rename", "TEST_ALPHA", "TEST_BETA")
        self.assertEqual(rn.returncode, 0, rn.stderr)

        dl = self.run_kc("delete", "TEST_BETA")
        self.assertEqual(dl.returncode, 0)

    def test_sync_raycast_populates_dropdown_names_without_values(self):
        rc_dir = os.path.join(self.tmp.name, "raycast-scripts")
        os.makedirs(rc_dir, exist_ok=True)
        sample = os.path.join(rc_dir, "kc-copy.sh")
        with open(sample, "w") as f:
            f.write(
                "#!/bin/bash\n"
                "# kc-managed-dropdown\n"
                '# @raycast.argument1 {"type": "dropdown", "placeholder": "Select", "data": []}\n'
            )
        self.env["KC_RAYCAST_DIR"] = rc_dir
        dummy_val = "example-test-value"
        r = self.run_kc("set-stdin", "TEST_MCP", "--mcp-only", input_text=dummy_val)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(sample) as f:
            updated = f.read()
        self.assertIn("TEST_MCP (mcp-only)", updated)
        self.assertNotIn(dummy_val, updated)
        self.run_kc("delete", "TEST_MCP")

    def test_audit_metadata_tracks_timestamp_and_actor(self):
        self.env["KC_ACTOR"] = "alice-secops"
        r = self.run_kc("set-stdin", "TEST_ALPHA", "--mcp-only", input_text="example-val-99")
        self.assertEqual(r.returncode, 0, r.stderr)
        st = self.run_kc("status")
        self.assertEqual(st.returncode, 0)
        self.assertIn("alice-secops (kc-stdin)", st.stdout)
        self.run_kc("delete", "TEST_ALPHA")

    def test_sync_and_create_flag_and_pending_status(self):
        secret = "sync-example-val-130"
        integ_path = os.path.join(self.tmp.name, "local-integrations.json")
        with open(integ_path, "w") as f:
            json.dump(
                {
                    "extra_keychain_views": [
                        {"service": "kc-unit-test-target", "accounts": ["target-a:TEST_ALPHA", "target-b:TEST_ALPHA"]}
                    ],
                    "sync_on_set": {
                        "TEST_ALPHA": [
                            {"service": "kc-unit-test-target", "account": "target-a:TEST_ALPHA", "create": True},
                            {"service": "kc-unit-test-target", "account": "target-b:TEST_ALPHA"},
                        ]
                    },
                },
                f,
            )

        # set-stdin creates target-a (create=True) and leaves target-b pending until explicit 'kc sync'
        r = self.run_kc("set-stdin", "TEST_ALPHA", "--mcp-only", input_text=secret)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kc-unit-test-target/target-a:TEST_ALPHA", r.stdout)
        self.assertNotIn(secret, r.stdout)

        st_before = self.run_kc("status")
        self.assertIn("target-b:TEST_ALPHA", st_before.stdout)

        sy = self.run_kc("sync", "TEST_ALPHA")
        self.assertEqual(sy.returncode, 0, sy.stderr)
        self.assertIn("1 created, 0 updated, 1 unchanged", sy.stdout)
        self.assertNotIn(secret, sy.stdout)
        self.run_kc("delete", "TEST_ALPHA")


if __name__ == "__main__":
    unittest.main()
