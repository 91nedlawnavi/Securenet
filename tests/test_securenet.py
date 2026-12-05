import contextlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
CLI = runpy.run_path(str(ROOT / "securenet"))["main"].__globals__
CONFIG = runpy.run_path(str(ROOT / "tools/network_config.py"))


class ModeTests(unittest.TestCase):
    def test_protected_setup_failure_keeps_the_selected_guard(self):
        for mode, activate in (("tor", "activate_tor"), ("vpn", "activate_vpn")):
            with self.subTest(mode=mode):
                commands = []

                def arm(argv, **kwargs):
                    commands.append(argv)

                def fail():
                    self.assertEqual(commands, [[str(CLI["GUARD"]), mode]])
                    raise RuntimeError("link unavailable")

                with patch.dict(CLI, run=arm, **{activate: fail}):
                    with self.assertRaisesRegex(RuntimeError, "link unavailable.*guard remains armed"):
                        CLI["activate_guarded"](mode)
                self.assertEqual(len(commands), 1)

    def test_guard_install_failure_precedes_network_changes(self):
        activate = Mock()
        with patch.dict(CLI, run=Mock(side_effect=RuntimeError("nft failed")), activate_tor=activate):
            with self.assertRaisesRegex(RuntimeError, "nft failed"):
                CLI["activate_guarded"]("tor")
        activate.assert_not_called()

    def test_off_attempts_all_teardown_steps_and_reports_errors(self):
        restore = Mock(side_effect=RuntimeError("resolver unavailable"))
        guard = Mock()
        with patch.dict(CLI, disconnect_vpn=Mock(side_effect=RuntimeError("VPN still up")),
                        set_resolver=restore, run=guard):
            with self.assertRaisesRegex(RuntimeError, "VPN still up.*resolver unavailable"):
                CLI["off"]()
        restore.assert_called_once_with(tor_dns=False)
        guard.assert_called_once_with([str(CLI["GUARD"]), "off"], check=True)

    def test_deactivation_waits_for_kernel_link_removal(self):
        active = Mock(side_effect=[True, True, False])
        command = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        with patch.dict(CLI, active_vpn=active, run=command), patch("time.sleep") as delay:
            CLI["disconnect_vpn"]()
        command.assert_called_once()
        delay.assert_called_once()

    def test_mode1_reconnects_active_wifi_and_only_updates_stale_settings(self):
        compliant = {**CLI["WIFI_PRIVACY"], "ipv4.dhcp-send-hostname": "0", "ipv6.dhcp-send-hostname": "false"}
        profiles = {"current": compliant, "saved": compliant, "stale": {**compliant, "ipv4.dhcp-send-hostname": "1"}}
        details = "\n\n".join(
            "\n".join([f"connection.uuid:{uuid}", *(f"{key}:{value}" for key, value in properties.items())])
            for uuid, properties in profiles.items()
        )
        replies = [
            "current:802-11-wireless:wlp2s0\nsaved:802-11-wireless:\nstale:802-11-wireless:\n",
            details,
        ]
        command = Mock(side_effect=lambda *args, **kw: subprocess.CompletedProcess(
            args, 0, replies.pop(0) if replies else "", ""))
        mac = Mock(side_effect=["02:11:22:33:44:55", "06:11:22:33:44:55"])
        with patch.dict(CLI, run=command, current_mac=mac), contextlib.redirect_stdout(io.StringIO()):
            CLI["harden_wifi_profiles"](rotate_mac=True)

        calls = [call.args[0] for call in command.call_args_list]
        self.assertEqual(len(calls), 4)
        self.assertIn("connection.uuid,", calls[1][5])
        self.assertEqual(calls[1][8:], ["uuid", "current", "uuid", "saved", "uuid", "stale"])
        self.assertEqual(calls[2], ["nmcli", "connection", "modify", "uuid", "stale",
                                    "ipv4.dhcp-send-hostname", "no"])
        self.assertEqual(calls[3][-6:], ["connection", "up", "uuid", "current", "ifname", "wlp2s0"])
        self.assertEqual(mac.call_count, 2)

    def test_mode1_falls_back_when_reactivation_keeps_the_same_mac(self):
        command = Mock()
        address = "02:11:22:33:44:55"
        with patch.dict(CLI, run=command, wifi_profiles=lambda: [("wifi", "wlan0")],
                        wifi_profile_settings=lambda profiles: {"wifi": CLI["WIFI_PRIVACY"]},
                        current_mac=lambda dev: address), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "Could not verify a fresh MAC address"):
                CLI["harden_wifi_profiles"](rotate_mac=True)

        calls = [call.args[0] for call in command.call_args_list]
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0], calls[2])
        self.assertEqual(calls[1][-3:], ["device", "disconnect", "wlan0"])

    def test_tor_check_requires_a_boolean_and_an_ip_string(self):
        for data in ({"IsTor": False, "IP": "192.0.2.5"}, {"IsTor": "true", "IP": "192.0.2.5"},
                     {"IsTor": True, "IP": 1}, {"IsTor": True, "IP": "bad"}, [], None):
            with self.subTest(data=data):
                result = subprocess.CompletedProcess([], 0, json.dumps(data), "")
                with patch.dict(CLI, https=Mock(return_value=result)), self.assertRaises(ValueError):
                    CLI["tor_exit_ip"](20)
        with patch.dict(CLI, run=Mock(return_value=subprocess.CompletedProcess(
                [], 0, '{"IsTor":true,"IP":"192.0.2.5"}', ""))) as namespace:
            self.assertEqual(str(CLI["tor_exit_ip"](45)), "192.0.2.5")
            args = namespace["run"].call_args.args[0]
            self.assertEqual(args[:5], ["curl", "-q", "-4", "--noproxy", "*"])
            self.assertEqual(args[args.index("--max-time") + 1], "45")

    def test_guard_query_failure_is_reported(self):
        with patch.dict(CLI, run=Mock(return_value=subprocess.CompletedProcess([], 1, "", "permission denied"))):
            with self.assertRaisesRegex(RuntimeError, "permission denied"):
                CLI["guard_mode"]()

    def test_tor_wait_retries_dns_and_bounds_https_by_remaining_time(self):
        clock = [0]

        def sleep(seconds):
            clock[0] += seconds

        def exit_ip(timeout):
            limits.append(timeout)
            if len(limits) == 1:
                sleep(timeout)
                raise ValueError("HTTPS timed out")
            return "192.0.2.5"

        limits = []
        dns = Mock(side_effect=[[], ["192.0.2.1"], ["192.0.2.1"]])
        with patch.dict(CLI, dns_answers=dns, tor_exit_ip=exit_ip), patch("time.monotonic", lambda: clock[0]), \
             patch("time.sleep", sleep), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(CLI["verify_tor_path"](wait=True))
        self.assertEqual(limits, [65, 51])

    def test_browser_stops_when_mode_verification_fails(self):
        failed = subprocess.CalledProcessError(1, ["sudo"])
        with patch("os.geteuid", return_value=1000), patch("subprocess.run", side_effect=failed) as call:
            with self.assertRaises(subprocess.CalledProcessError):
                CLI["launch_browser"]("https://example.com")
        call.assert_called_once()
        self.assertEqual(call.call_args.args[0][-2:], ["mode", "3"])

    def test_tailnet_peer_waits_for_login_state(self):
        for state in ("Running", "NeedsLogin"):
            with self.subTest(state=state):
                result = subprocess.CompletedProcess([], 0, json.dumps({"BackendState": state}), "")
                with patch.dict(CLI, run=Mock(return_value=result)):
                    if state == "Running":
                        CLI["start_tailnet"]()
                    else:
                        with self.assertRaisesRegex(RuntimeError, state):
                            CLI["start_tailnet"]()

    def test_legacy_resolver_is_replaced_and_override_removed(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            resolv = base / "resolv.conf"
            resolv.symlink_to(base / "missing-old-tor-resolver")
            nm = base / "nm.conf"
            nm.write_text("nameserver 127.0.0.1\n")
            override = base / "run" / "tor.conf"
            with patch.dict(CLI, RESOLV_CONF=resolv, NM_RESOLV=nm, TOR_DNS_CONF=override, run=Mock()):
                CLI["set_resolver"](tor_dns=True)
                self.assertEqual(resolv.readlink(), nm)
                self.assertIn("servers=127.0.0.1", override.read_text())
                CLI["set_resolver"](tor_dns=False)
                self.assertFalse(override.exists())
                self.assertEqual(resolv.readlink(), nm)

    def test_invalid_cli_returns_failure_without_sudo(self):
        for args in (["mode", "4"], ["browser", "a", "b"]):
            with patch("sys.argv", ["securenet", *args]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(CLI["main"](), 2)


class ProfileTests(unittest.TestCase):
    def test_tailnet_endpoint_and_port(self):
        for endpoint, tailnet in (("100.64.0.1:12345", True), ("100.128.0.1:51821", False),
                                  ("[fd7a:115c:a1e0::1]:51820", True)):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(CONFIG["resolved_endpoint"](endpoint), (endpoint, tailnet))

    def test_invalid_endpoint(self):
        for endpoint in ("localhost", "host:65536", "host:53/path", "user@host:51820", "host:1\nbad"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                CONFIG["resolved_endpoint"](endpoint)

    def test_atomic_write_replaces_link_without_changing_target(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "original"
            target.write_text("old contents")
            link = Path(folder) / "profile"
            link.symlink_to(target)
            CONFIG["write_file"](link, "new contents", 0o600)
            self.assertEqual(target.read_text(), "old contents")
            self.assertEqual(link.read_text(), "new contents")
            self.assertFalse(link.is_symlink())
            self.assertEqual(link.stat().st_mode & 0o777, 0o600)
