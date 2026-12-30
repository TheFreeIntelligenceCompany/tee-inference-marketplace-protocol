"""Automated tests for the TIMP Hermes Agent plugins (`timp` and `timp-provider`)."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERMES_ROOT = Path(__file__).resolve().parent.parent
STANDALONE_DIR = HERMES_ROOT / "timp"
PROVIDER_DIR = HERMES_ROOT / "timp-provider"


def _load_pkg(name: str, directory: Path):
    spec = importlib.util.spec_from_file_location(
        name,
        directory / "__init__.py",
        submodule_search_locations=[str(directory)],
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeHermesContext:
    """Minimal stand-in for Hermes PluginManager's `ctx` passed to `register(ctx)`."""

    def __init__(self) -> None:
        self.tools: dict[str, dict] = {}
        self.commands: dict[str, dict] = {}
        self.cli_commands: dict[str, dict] = {}
        self.skills: dict[str, str] = {}

    def register_tool(self, *, name, toolset, schema, handler, check_fn=None, emoji=""):
        self.tools[name] = {
            "toolset": toolset,
            "schema": schema,
            "handler": handler,
            "check_fn": check_fn,
            "emoji": emoji,
        }

    def register_command(self, name, *, handler, description="", args_hint=""):
        self.commands[name] = {
            "handler": handler,
            "description": description,
            "args_hint": args_hint,
        }

    def register_cli_command(self, *, name, help="", description="", setup_fn=None, handler_fn=None):
        self.cli_commands[name] = {
            "help": help,
            "description": description,
            "setup_fn": setup_fn,
            "handler_fn": handler_fn,
        }

    def register_skill(self, name, path):
        self.skills[name] = path


class TestHermesManifestsAndRegistration(unittest.TestCase):
    def test_manifests_and_bundled_policies_match_production(self):
        for plugin_dir, expected_kind in (
            (STANDALONE_DIR, "kind: standalone"),
            (PROVIDER_DIR, "kind: model-provider"),
        ):
            yaml_text = (plugin_dir / "plugin.yaml").read_text(encoding="utf-8")
            self.assertIn(expected_kind, yaml_text)
            self.assertIn("manifest_version: 2", yaml_text)
            policy = json.loads((plugin_dir / "policy.json").read_text(encoding="utf-8"))
            self.assertEqual(policy["chain_id"], 8453)
            self.assertEqual(policy["contract"].lower(), "0xb93dd3c9570d60fa8cf316b9cdf8a73430aba7d2")
            self.assertEqual(policy["market"].lower(), "0x15753349264a3b813348ce38493f13859ab264f4")
            self.assertIn("Jaython/Qwen4-35B-A3B-FP8-Uncensored", policy["models"])

    def test_standalone_register_matches_manifest_provides_tools(self):
        mod = _load_pkg("hermes_timp_test", STANDALONE_DIR)
        ctx = FakeHermesContext()
        mod.register(ctx)

        expected_tools = {"timp_status", "timp_proof", "timp_verify_provider", "timp_private_inference"}
        self.assertEqual(set(ctx.tools.keys()), expected_tools)
        yaml_text = (STANDALONE_DIR / "plugin.yaml").read_text(encoding="utf-8")
        for tool_name in expected_tools:
            self.assertIn(f"- {tool_name}", yaml_text)
            schema = ctx.tools[tool_name]["schema"]
            self.assertEqual(schema["name"], tool_name)
            self.assertTrue(schema["description"])

        self.assertIn("timp", ctx.commands)
        self.assertIn("timp", ctx.cli_commands)
        self.assertIn("timp", ctx.skills)
        self.assertTrue((Path(ctx.skills["timp"]) / "SKILL.md").is_file())

    def test_provider_profile_and_error_classification(self):
        mod = _load_pkg("hermes_timp_provider_test", PROVIDER_DIR)
        prof = mod.build_profile()
        self.assertEqual(prof["name"], "timp")
        self.assertIn("tee", prof["aliases"])
        self.assertEqual(prof["api_mode"], "chat_completions")
        self.assertTrue(prof["supports_streaming"])
        self.assertIn("Jaython/Qwen4-35B-A3B-FP8-Uncensored", prof["static_models"])

        empty_err = mod.classify_api_error("wallet is empty")
        self.assertIsNotNone(empty_err)
        self.assertFalse(empty_err["retryable"])
        att_err = mod.classify_api_error("TDX quote report_data mismatch")
        self.assertIsNotNone(att_err)
        self.assertFalse(att_err["retryable"])
        self.assertIsNone(mod.classify_api_error("random transient 502"))

    def test_provider_account_status_does_not_start_proxy(self):
        mod = _load_pkg("hermes_timp_provider_status", PROVIDER_DIR)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ,
            {"HERMES_HOME": tmp, "HOME": tmp, "PATH": "/usr/bin:/bin"},
            clear=True,
        ):
            status = mod.account_status()
            self.assertFalse(status["proxy_running"])
            self.assertEqual(status["network"], "Base (8453)")
            self.assertFalse((Path(tmp) / "timp" / "wallet.key").exists())

    def test_external_proxy_needs_its_own_token(self):
        provider = _load_pkg("hermes_timp_provider_token", PROVIDER_DIR)
        _load_pkg("hermes_timp_token", STANDALONE_DIR)
        runtime = sys.modules["hermes_timp_token.runtime"]
        external = {"TIMP_PROXY_URL": "http://127.0.0.1:9"}
        for get_proxy in (provider._proxy.get_proxy, runtime.get_proxy):
            with mock.patch.dict(os.environ, external, clear=True):
                with self.assertRaisesRegex(RuntimeError, "TIMP_API_KEY"):
                    get_proxy().ensure_started()
            with mock.patch.dict(os.environ, {**external, "TIMP_API_KEY": "secret"}, clear=True):
                self.assertEqual(get_proxy().ensure_started().api_key, "secret")


class TestWalletAndCommandsOffline(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_pkg("hermes_timp_cmd_test", STANDALONE_DIR)
        self.rt = sys.modules["hermes_timp_cmd_test.runtime"]
        self.cmds = sys.modules["hermes_timp_cmd_test.commands"]
        self.cli = sys.modules["hermes_timp_cmd_test.cli"]

    def test_wallet_creation_permissions_and_idempotency(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_addr = "0x1111111111111111111111111111111111111111"
            with mock.patch.dict(
                os.environ,
                {"HERMES_HOME": tmp, "HOME": tmp, "TIMP_WALLET_KEY_FILE": ""},
                clear=False,
            ), mock.patch.object(
                self.rt, "_run_python_helper", return_value=fake_addr
            ):
                key_path, addr, created = self.rt.load_or_create_wallet()
                self.assertTrue(created)
                self.assertEqual(addr, fake_addr)
                self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

                key_path2, addr2, created2 = self.rt.load_or_create_wallet()
                self.assertFalse(created2)
                self.assertEqual(key_path2, key_path)
                self.assertEqual(addr2, fake_addr)

    def test_withdraw_defaults_to_preview_and_validates_address(self):
        out_bad = self.cmds.timp_command("withdraw not-an-address")
        self.assertIn("Invalid Base destination address", out_bad)

        fake_addr = "0x2222222222222222222222222222222222222222"
        dest = "0x3333333333333333333333333333333333333333"
        with mock.patch.object(self.rt, "find_wallet_key_file", return_value=Path("/tmp/fake.key")), mock.patch.object(
            self.rt, "derive_wallet_address", return_value=fake_addr
        ), mock.patch.object(
            self.rt, "fetch_balances", return_value=self.rt.WalletBalances(8453, 50_000_000_000_000, 1_500_000)
        ):
            preview = self.cmds.timp_command(f"withdraw {dest}")
            self.assertIn("preview (no transaction sent)", preview)
            self.assertIn(f"/timp withdraw {dest} --confirm", preview)
            self.assertIn("1.500000 USDC", preview)

    def test_cli_parser_wiring(self):
        parser = argparse.ArgumentParser()
        self.cli.setup_cli(parser)
        parsed = parser.parse_args(["withdraw", "0x3333333333333333333333333333333333333333", "--confirm"])
        self.assertEqual(parsed.action, "withdraw")
        self.assertTrue(parsed.confirm)

    def test_unknown_subcommand_shows_usage(self):
        msg = self.cmds.timp_command("nonsense")
        self.assertIn("Unknown /timp subcommand", msg)
        self.assertIn("/timp setup", msg)


@unittest.skipUnless(os.environ.get("TIMP_LIVE_TEST") == "1", "Set TIMP_LIVE_TEST=1 for live Base mainnet H200 test")
class TestLiveBaseMainnetIntegration(unittest.TestCase):
    def test_live_verify_inference_and_proof(self):
        mod = _load_pkg("hermes_timp_live", STANDALONE_DIR)
        tools = sys.modules["hermes_timp_live.tools"]
        rt = sys.modules["hermes_timp_live.runtime"]
        try:
            st = json.loads(tools.handle_timp_status())
            self.assertTrue(st["verifier_installed"], st)
            self.assertTrue(st["wallet_initialized"], st)

            ver = json.loads(tools.handle_timp_verify_provider())
            self.assertTrue(ver["ok"], ver)

            inf = json.loads(
                tools.handle_timp_private_inference({"prompt": "Reply with the single word: HERMES_OK", "max_tokens": 64})
            )
            self.assertNotIn("error", inf, inf)
            self.assertIn("HERMES_OK", inf["answer"])

            proof = json.loads(tools.handle_timp_proof())
            self.assertTrue(proof["ok"], proof)
        finally:
            rt.get_proxy().stop()


if __name__ == "__main__":
    unittest.main()
