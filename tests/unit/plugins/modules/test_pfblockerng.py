# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import json
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import (
    AnsibleExitJson,
    AnsibleFailJson,
    set_module_args,
)
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import (
    PFSenseModule,
)
from ansible_collections.pfsensible.pfblockerng.plugins.modules import (
    pfsense_pfblockerng_category_ipv4 as category,
    pfsense_pfblockerng_general as general,
    pfsense_pfblockerng_ip as ip,
    pfsense_pfblockerng_update as update,
)

GENERAL = "installedpackages/pfblockerng/config"
IP = "installedpackages/pfblockerngipsettings/config"
GROUPS = "installedpackages/pfblockernglistsv4"
EXISTING = GROUPS + "/config[aliasname='existing']"


@pytest.fixture
def firewall(tmp_path, monkeypatch):
    config = tmp_path / "config.xml"
    config.write_bytes((Path(__file__).parent / "fixtures" / "pfblockerng.xml").read_bytes())
    original_init = PFSenseModule.__init__
    native_writer = hasattr(PFSenseModule, "_validate_native_config")

    def init(self, module):
        if native_writer:
            original_init(
                self,
                module,
                config=str(config),
                config_lock=str(tmp_path / "config.lock"),
                config_cache=str(tmp_path / "config.cache"),
            )
        else:
            original_init(self, module, config=str(config))

    def format_config(self, path):
        tree = self._parse_config(Path(path).read_bytes(), self._legacy_html_entities)
        tree.write(path, encoding="utf-8", short_empty_elements=False)

    def write_legacy_fixture(self, descr):
        self.tree.write(config, encoding="utf-8", short_empty_elements=False)

    def exit_json(self, **kwargs):
        raise AnsibleExitJson(kwargs)

    def fail_json(self, **kwargs):
        raise AnsibleFailJson(kwargs)

    calls = []

    def run_command(self, argv, data=None, **kwargs):
        calls.append((argv, data))
        response = None
        if data:
            if "pfb_build_if_list" in data:
                response = {
                    "wan": "WAN",
                    "lan": "LAN",
                    "opt1": "Guest network",
                    "l2tp": "L2TP VPN",
                }
            elif "where_is_ipaddr_configured" in data:
                response = self.params["ip_placeholder"] != "192.0.2.1"
            elif "get_ipprotocols" in data:
                response = ["any", "tcp", "udp", "tcp/udp", "icmp", "sctp"]
            elif "PFB_FILTER_URL" in data:
                response = [1] if any(row["url"] == "invalid" for row in self.params["row"]) else []
        return 0, "" if response is None else json.dumps(response), ""

    monkeypatch.setattr(AnsibleModule, "exit_json", exit_json)
    monkeypatch.setattr(AnsibleModule, "fail_json", fail_json)
    monkeypatch.setattr(AnsibleModule, "run_command", run_command)
    monkeypatch.setattr(PFSenseModule, "__init__", init)
    monkeypatch.setattr(PFSenseModule, "get_username", staticmethod(lambda: "ansible-test"))
    if native_writer:
        monkeypatch.setattr(PFSenseModule, "_validate_native_config", format_config)
        monkeypatch.setattr(PFSenseModule, "DEBUG_FILE", str(tmp_path / "debug"))
    else:
        monkeypatch.setattr(PFSenseModule, "write_config", write_legacy_fixture)
        monkeypatch.setattr(
            "ansible_collections.pfsensible.core.plugins.module_utils.pfsense.open",
            lambda path, mode: open(tmp_path / "debug", mode),
            raising=False,
        )
    return config, calls


def invoke(module, params, failed=False, check=False):
    args = {**params, "_ansible_check_mode": check}
    exception = AnsibleFailJson if failed else AnsibleExitJson
    with set_module_args(args), pytest.raises(exception) as result:
        module.main()
    return result.value.args[0]


def read(config):
    return ET.parse(config).getroot()


def test_general_updates_only_requested_fields(firewall):
    config, calls = firewall
    args = {"enable_cb": False, "pfb_interval": 4, "log_max_dnslog": "1000"}
    assert invoke(general, args)["changed"]
    settings = read(config).find(GENERAL)
    assert settings.findtext("enable_cb") == ""
    assert settings.findtext("pfb_keep") == "on"
    assert settings.findtext("pfb_interval") == "4"
    assert settings.findtext("pfb_min") == "45"
    assert settings.findtext("log_max_log") == "nolimit"
    assert settings.findtext("log_max_dnslog") == "1000"
    assert len(calls) == 1
    assert "sync_package_pfblockerng" in calls[0][1]
    assert not invoke(general, args)["changed"]
    assert len(calls) == 1


def test_creates_sections_with_package_defaults(firewall):
    config, _calls = firewall
    root = read(config)
    installed = root.find("installedpackages")
    installed.find("package/name").text = "pfBlockerNG-devel"
    installed.remove(installed.find("pfblockerng"))
    installed.remove(installed.find("pfblockerngipsettings"))
    ET.ElementTree(root).write(config)
    assert invoke(general, {"pfb_keep": False})["changed"]
    assert invoke(ip, {})["changed"]
    root = read(config)
    assert root.findtext(GENERAL + "/pfb_keep") == ""
    assert root.findtext(GENERAL + "/log_max_log") == "20000"
    assert root.findtext(IP + "/suppression") == "on"
    assert root.findtext(IP + "/maxmind_key") is None
    assert not invoke(ip, {})["changed"]


@pytest.mark.parametrize(
    "key,value",
    [
        ("pfb_min", "13"),
        ("pfb_hour", "24"),
        ("pfb_interval", "5"),
        ("log_max_log", "99"),
        ("skipfeed", "7"),
    ],
)
def test_general_rejects_invalid_choices(firewall, key, value):
    config, calls = firewall
    before = config.read_bytes()
    assert key in invoke(general, {key: value}, failed=True)["msg"]
    assert config.read_bytes() == before
    assert not calls


def test_ip_serializes_interfaces_suppression_and_booleans(firewall):
    config, calls = firewall
    args = {
        "enable_dup": True,
        "suppression": False,
        "killstates": True,
        "inbound_interface": ["WAN", "opt1", "wan", "L2TP VPN"],
        "outbound_interface": [],
        "v4suppression": "# comment\n192.0.2.10/32 # host\n198.51.100.0/24\n",
        "maxmind_locale": "fr",
        "asn_token": "new_token",
        "ip_placeholder": "192.0.2.2",
    }
    result = invoke(ip, args)
    assert result["changed"]
    assert all(secret not in repr(result) for secret in ("fixture_license", "fixture_token", "new_token"))
    settings = read(config).find(IP)
    assert settings.findtext("enable_dup") == "on"
    assert settings.findtext("suppression") == ""
    assert settings.findtext("killstates") == "on"
    assert settings.findtext("inbound_interface") == "wan,opt1,l2tp"
    assert settings.findtext("outbound_interface") == ""
    assert settings.findtext("maxmind_key") == "fixture_license"
    assert settings.findtext("asn_token") == "new_token"
    assert settings.findtext("ip_placeholder") == "192.0.2.2"
    assert base64.b64decode(settings.findtext("v4suppression")).decode() == args["v4suppression"].replace("\n", "\r\n")
    assert calls[-2][0][-1] == "ugc"
    assert not invoke(ip, args)["changed"]
    assert sum(argv[-1] == "ugc" for argv, _data in calls) == 1


@pytest.mark.parametrize(
    "params,message",
    [
        ({"ip_placeholder": "::1"}, "single IPv4"),
        ({"ip_placeholder": "192.0.2.1"}, "outside the networks"),
        ({"v4suppression": "192.0.2.0/25"}, "IPv4 /24 or /32"),
        ({"v4suppression": "::1/32"}, "IPv4 /24 or /32"),
        ({"v4suppression": "192.0.2.1"}, "IPv4 /24 or /32"),
        ({"maxmind_key": "do-not-print-me!"}, "maxmind_key"),
        ({"inbound_interface": ["unconfigured"]}, "not an available"),
        ({"autorule_suffix": "ar"}, "Disable pfBlockerNG"),
    ],
)
def test_invalid_ip_settings(firewall, params, message):
    config, calls = firewall
    before = config.read_bytes()
    result = invoke(ip, params, failed=True)
    assert message in result["msg"]
    assert "do-not-print-me!" not in repr(result)
    assert config.read_bytes() == before
    assert not any("sync_package_pfblockerng" in (data or "") for _argv, data in calls)


def test_ipv4_creates_replaces_and_removes_feed_rows(firewall):
    config, _calls = firewall
    original = {
        "format": "auto",
        "header": "public",
        "url": "https://example.org/addresses?key=new_private_key",
    }
    second = {
        "format": "asn",
        "state": "Hold",
        "header": "networks",
        "url": "AS123 Example & Co",
    }
    args = dict(
        aliasname="new_group",
        action="Alias_Native",
        custom="192.0.2.3\n198.51.100.0/24 # a net",
        row=[original, second],
    )
    result = invoke(category, args)
    assert result["changed"]
    assert "new_private_key" not in repr(result)
    path = GROUPS + "/config[aliasname='new_group']"
    target = read(config).find(path)
    assert base64.b64decode(target.findtext("custom")).decode() == args["custom"].replace("\n", "\r\n")
    rows = target.findall("row")
    assert [row.findtext("header") for row in rows] == ["public", "networks"]
    assert rows[0].findtext("url") == original["url"]
    assert rows[1].findtext("url") == "AS123 Example & Co"
    assert not invoke(category, args)["changed"]
    assert invoke(category, {"aliasname": "new_group", "row": [second]})["changed"]
    assert [row.findtext("header") for row in read(config).findall(path + "/row")] == ["networks"]
    assert invoke(category, {"aliasname": "new_group", "row": []})["changed"]
    assert not read(config).findall(path + "/row")
    assert not invoke(category, {"aliasname": "new_group", "row": []})["changed"]
    assert invoke(category, {"aliasname": "new_group", "state": "absent"})["changed"]
    assert not invoke(category, {"aliasname": "new_group", "state": "absent"})["changed"]
    assert read(config).find(path) is None
    assert read(config).find(EXISTING) is not None


def test_ipv4_partial_update_uses_configured_names_and_preserves_feeds(firewall):
    config, _calls = firewall
    args = {
        "aliasname": "existing",
        "action": "Permit_Inbound",
        "autoports_in": True,
        "aliasports_in": "web_ports",
        "autoproto_in": "sctp",
        "agateway_in": "failover_group",
        "srcint": "Guest network",
    }
    result = invoke(category, args)
    assert result["changed"]
    assert "fixture_secret" not in repr(result)
    target = read(config).find(EXISTING)
    assert target.findtext("srcint") == "vtnet2"
    assert target.findtext("agateway_in") == "failover_group"
    assert target.findtext("description") == "Existing group"
    assert target.findtext("row/header") == "original"
    assert not invoke(category, args)["changed"]
    assert invoke(category, {"aliasname": "existing", "autoproto_in": "any"}, failed=True)["msg"].startswith("autoproto_in")


@pytest.mark.parametrize(
    "params,message",
    [
        ({"aliasname": "bad'name", "state": "absent"}, "aliasname"),
        ({"aliasname": "x" * 25}, "aliasname"),
        ({"srcint": "missing"}, "srcint"),
        ({"script_post": "../bad.py"}, "script_post"),
        ({"action": "Permit_Both"}, "autoproto_in"),
        ({"autoaddrnot_out": True}, "Alias_Native"),
        ({"agateway_out": "old_gateway"}, "agateway_out"),
        ({"aliasports_in": "web_network"}, "port alias"),
        ({"autoproto_out": "unsupported"}, "pfSense protocol"),
        ({"custom": "2001:db8::1"}, "custom line 1"),
        ({"custom": "AS123\nbad name", "whois_convert": True}, "custom line 2"),
        ({"row": [{"header": "bad header", "url": "https://example.org/"}]}, "header"),
        ({"row": [{"header": "sample"}]}, "valid source"),
        (
            {"row": [{"header": "sample", "url": "https://example.org/?key=_API_KEY_"}]},
            "required API key",
        ),
        ({"row": [{"header": "sample", "url": "invalid"}]}, "allowed local file"),
        (
            {"row": [{"header": "sample", "url": "AS123", "format": "asn"}]},
            "identifier followed by a label",
        ),
        (
            {"row": [{"header": "sample", "url": "bad domain", "format": "whois"}]},
            "domain name",
        ),
        (
            {"row": [{"header": "duplicate", "state": "Disabled"}] * 2},
            "duplicate feed header",
        ),
    ],
)
def test_invalid_ipv4_group(firewall, params, message):
    config, calls = firewall
    before = config.read_bytes()
    assert message in invoke(category, {"aliasname": "existing", **params}, failed=True)["msg"]
    assert config.read_bytes() == before
    assert not any("sync_package_pfblockerng" in (data or "") for _argv, data in calls)


@pytest.mark.parametrize(
    "params,argv_suffix,php",
    [
        ({}, "update", None),
        ({"force": "cron"}, "cron", None),
        ({"force": "reload"}, "php", "sync_package_pfblockerng('cron')"),
        (
            {"force": "reload", "reload_target": "ip"},
            "php",
            "sync_package_pfblockerng('updateip')",
        ),
        (
            {"force": "reload", "reload_target": "dnsbl"},
            "php",
            "sync_package_pfblockerng('updatednsbl')",
        ),
    ],
)
def test_force_operations(firewall, params, argv_suffix, php):
    config, calls = firewall
    before = config.read_bytes()
    assert invoke(update, params, check=True)["changed"]
    assert not calls
    assert invoke(update, params)["changed"]
    argv, data = calls[0]
    assert argv[-1].endswith(argv_suffix)
    if php:
        assert php in data
    else:
        assert data is None
    assert config.read_bytes() == before


def test_reload_target_requires_reload(firewall):
    assert "requires force=reload" in invoke(update, {"reload_target": "ip"}, failed=True)["msg"]


@pytest.mark.parametrize(
    "module,params",
    [
        (general, {"pfb_interval": "4"}),
        (ip, {"killstates": True}),
        (category, {"aliasname": "existing", "state": "absent"}),
    ],
)
def test_settings_check_mode_never_writes_or_applies(firewall, module, params):
    config, calls = firewall
    before = config.read_bytes()
    assert invoke(module, params, check=True)["changed"]
    assert config.read_bytes() == before
    assert not calls


def test_missing_package(firewall):
    config, calls = firewall
    root = read(config)
    installed = root.find("installedpackages")
    installed.remove(installed.find("package"))
    ET.ElementTree(root).write(config)
    assert "pfBlockerNG is not installed" in invoke(general, {}, failed=True)["msg"]
    assert not calls


def test_update_reports_command_failure(firewall, monkeypatch):
    config, calls = firewall
    before = config.read_bytes()

    def run_command(self, argv, data=None):
        calls.append((argv, data))
        return 23, "", "update failed"

    monkeypatch.setattr(AnsibleModule, "run_command", run_command)
    result = invoke(update, {"force": "cron"}, failed=True)
    assert result["rc"] == 23
    assert result["stderr"] == "update failed"
    assert config.read_bytes() == before
    assert len(calls) == 1


def test_general_reports_sync_failure_after_save(firewall, monkeypatch):
    config, calls = firewall

    def run_command(self, argv, data=None):
        calls.append((argv, data))
        return 23, "", "sync failed"

    monkeypatch.setattr(AnsibleModule, "run_command", run_command)
    result = invoke(general, {"pfb_min": "30"}, failed=True)
    assert result["rc"] == 23
    assert result["changed"]
    assert read(config).findtext(GENERAL + "/pfb_min") == "30"
    assert len(calls) == 1
