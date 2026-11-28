#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_pfblockerng_ip

short_description: Manage pfBlockerNG IP settings
version_added: "0.1.0"
description:
  - Manage pfBlockerNG IP settings on a pfSense firewall with the package installed.
  - Omitted options are preserved when editing existing configuration.

options:
  enable_dup:
    description: Deduplicate IPv4 deny lists.
    type: bool
  enable_agg:
    description: Aggregate contiguous CIDR blocks.
    type: bool
  suppression:
    description: Enable IPv4 suppression. Enabled on a new installation.
    type: bool
  enable_log:
    description: Force logging for all IP aliases.
    type: bool
  ip_placeholder:
    description: IPv4 address used to keep empty feeds and aliases from producing empty tables. Defaults to V(127.1.7.7) on creation.
    type: str
  asn_reporting:
    description: Time for which ASN lookups are cached. Defaults to V(disabled) on creation.
    type: str
    choices: ['disabled', 'week', '24hour', '12hour', '4hour', '1hour']
  asn_token:
    description: IPinfo token for ASN lookups. Use an empty string to clear it.
    type: str
  maxmind_account:
    description: MaxMind account ID. Use an empty string to clear it.
    type: str
  maxmind_key:
    description: MaxMind license key. Use an empty string to clear it.
    type: str
  maxmind_locale:
    description: Language for GeoIP country names. Defaults to V(en) on creation.
    type: str
    choices: ['en', 'fr', 'pt-BR', 'de', 'ja', 'zh-CN', 'es']
  database_cc:
    description: Disable scheduled MaxMind CSV database updates.
    type: bool
  v4suppression:
    description: Plain text IPv4 suppression list. Enter one /24 or /32 per line. Blank lines and C(#) comments are allowed.
    type: str
  inbound_interface:
    description: Interface identifiers or descriptions for inbound automatic rules. Use an empty list to clear the selection.
    type: list
    elements: str
  inbound_deny_action:
    description: Action for inbound deny rules. Defaults to V(block) on creation.
    type: str
    choices: ['block', 'reject']
  outbound_interface:
    description: Interface identifiers or descriptions for outbound automatic rules. Use an empty list to clear the selection.
    type: list
    elements: str
  outbound_deny_action:
    description: Action for outbound deny rules. Defaults to V(reject) on creation.
    type: str
    choices: ['block', 'reject']
  enable_float:
    description: Generate floating firewall rules.
    type: bool
  pass_order:
    description: Position of pfBlockerNG automatic rules relative to other rules. Defaults to V(order_0) on creation.
    type: str
    choices: ['order_0', 'order_1', 'order_2', 'order_3', 'order_4']
  autorule_suffix:
    description: Suffix for automatically generated rules. Disable pfBlockerNG before changing this option. Defaults to V(autorule) on creation.
    type: str
    choices: ['autorule', 'standard', 'ar']
  killstates:
    description: Remove existing firewall states for blocked addresses on updates.
    type: bool

author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Manage pfBlockerNG IP settings
  pfsensible.pfblockerng.pfsense_pfblockerng_ip:
    suppression: true
    v4suppression: |
      192.0.2.10/32 # Internal test host
    inbound_interface: [WAN]
    outbound_interface: [LAN]
"""

RETURN = r"""
commands:
  description: Pseudo-CLI commands describing the configuration changes.
  returned: always
  type: list
  elements: str
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.pfblockerng.plugins.module_utils.pfblockerng import (
    CLI,
    PHP,
    PfBlockerNGConfigModule,
    checked_sync,
    p2o_textarea,
    installed_package,
    php_data,
    query,
    text_entries,
)

PFBLOCKERNG_IP_ARGUMENT_SPEC = dict(
    enable_dup=dict(type="bool"),
    enable_agg=dict(type="bool"),
    suppression=dict(type="bool"),
    enable_log=dict(type="bool"),
    ip_placeholder=dict(type="str"),
    asn_reporting=dict(type="str", choices=["disabled", "week", "24hour", "12hour", "4hour", "1hour"]),
    asn_token=dict(type="str", no_log=True),
    maxmind_account=dict(type="str", no_log=True),
    maxmind_key=dict(type="str", no_log=True),
    maxmind_locale=dict(type="str", choices=["en", "fr", "pt-BR", "de", "ja", "zh-CN", "es"]),
    database_cc=dict(type="bool"),
    v4suppression=dict(type="str"),
    inbound_interface=dict(type="list", elements="str"),
    inbound_deny_action=dict(type="str", choices=["block", "reject"]),
    outbound_interface=dict(type="list", elements="str"),
    outbound_deny_action=dict(type="str", choices=["block", "reject"]),
    enable_float=dict(type="bool"),
    pass_order=dict(type="str", choices=["order_0", "order_1", "order_2", "order_3", "order_4"]),
    autorule_suffix=dict(type="str", choices=["autorule", "standard", "ar"]),
    killstates=dict(type="bool"),
)

CREDENTIALS = ("asn_token", "maxmind_account", "maxmind_key")


def p2o_interface_list(owner, name, params, obj):
    interfaces = params[name]
    if not interfaces:
        obj[name] = ""
        return

    available = query(owner.module, "echo json_encode((object) pfb_build_if_list(true, false));")
    descriptions = {label.casefold(): key for key, label in available.items()}
    selected = []
    for interface in interfaces:
        interface_id = interface if interface in available else descriptions.get(interface.casefold())
        if interface_id is None:
            owner.module.fail_json(msg=f"{name}: {interface!r} is not an available pfBlockerNG interface")
        selected.append(interface_id)
    obj[name] = ",".join(dict.fromkeys(selected))


class PFSensePfblockerngIpModule(PfBlockerNGConfigModule):
    """Manage the IP settings section."""

    @staticmethod
    def get_argument_spec():
        return PFBLOCKERNG_IP_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        pfsense, package = installed_package(module, pfsense)
        bool_values = {key: ("", "on") for key, spec in self.get_argument_spec().items() if spec["type"] == "bool"}
        super().__init__(
            module,
            pfsense,
            name="pfsense_pfblockerng_ip",
            package=package,
            root="pfblockerngipsettings",
            node="config",
            create_root=True,
            bool_values=bool_values,
            create_default=dict(
                suppression="on",
                ip_placeholder="127.1.7.7",
                asn_reporting="disabled",
                maxmind_locale="en",
                inbound_interface="",
                outbound_interface="",
                inbound_deny_action="block",
                outbound_deny_action="reject",
                pass_order="order_0",
                autorule_suffix="autorule",
            ),
            arg_route=dict(
                inbound_interface=dict(parse=p2o_interface_list),
                outbound_interface=dict(parse=p2o_interface_list),
                v4suppression=dict(parse=p2o_textarea),
            ),
        )

    def _validate_params(self):
        super()._validate_params()
        address = self.params.get("ip_placeholder")
        if address is not None:
            if not self.pfsense.is_ipv4_address(address):
                self.module.fail_json(msg="ip_placeholder must be a single IPv4 address")
            available = query(
                self.module,
                f"echo json_encode(!count(where_is_ipaddr_configured({php_data(address)}, '', true, true, '')));",
            )
            if not available:
                self.module.fail_json(msg="ip_placeholder must be outside the networks configured on pfSense")

        suffix = self.params.get("autorule_suffix")
        current_suffix = self.root_elt.findtext("config/autorule_suffix") or "autorule"
        enabled = self.pfsense.root.findtext("installedpackages/pfblockerng/config/enable_cb") == "on"
        if suffix is not None and suffix != current_suffix and enabled:
            self.module.fail_json(msg="Disable pfBlockerNG before changing autorule_suffix")

        for key in CREDENTIALS:
            value = self.params.get(key)
            if value not in (None, "") and (value == "0" or not re.fullmatch(r"[A-Za-z0-9_]+", value)):
                self.module.fail_json(msg=f"{key} must contain only ASCII letters, digits, or underscores")

        for number, entry in text_entries(self.params.get("v4suppression") or ""):
            if entry.rpartition("/")[2] not in (
                "24",
                "32",
            ) or not self.pfsense.is_ipv4_network(entry, strict=False):
                self.module.fail_json(msg=f"v4suppression line {number} must contain an IPv4 /24 or /32 subnet")

    def format_cli_field(self, after, field, *args, **kwargs):
        if field in CREDENTIALS and after.get(field):
            after = {field: "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"}
        return super().format_cli_field(after, field, *args, **kwargs)

    def _run_post(self):
        # The before value can be a credential never submitted to Ansible.
        for side in ("before", "after"):
            self.diff[side] = {key: "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER" if key in CREDENTIALS and value else value for key, value in self.diff[side].items()}

    def _update(self):
        before = self.diff["before"].get("maxmind_locale") or "en"
        after = self.diff["after"].get("maxmind_locale") or "en"
        if before != after:
            rc, _stdout, _stderr = self.module.run_command([PHP, CLI, "ugc"])
            if rc:
                self.module.fail_json(
                    msg="pfBlockerNG IP settings were saved but GeoIP conversion failed",
                    changed=True,
                    rc=rc,
                )
        return checked_sync(self)


def main():
    module = AnsibleModule(argument_spec=PFBLOCKERNG_IP_ARGUMENT_SPEC, supports_check_mode=True)
    pfmodule = PFSensePfblockerngIpModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
