#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_pfblockerng_category_ipv4

short_description: Manage pfBlockerNG IPv4 groups
version_added: "0.1.0"
description:
  - Manage pfBlockerNG IPv4 groups on a pfSense firewall with the package installed.
  - Omitted options are preserved when editing existing configuration.

options:
  aliasname:
    description: IPv4 group name using up to 24 ASCII letters, digits, or underscores.
    type: str
    required: true
  state:
    description: Whether the IPv4 group should exist.
    type: str
    choices: ['present', 'absent']
    default: present
  description:
    description: Description of the group.
    type: str
  action:
    description: Firewall action or alias type. Defaults to V(Disabled) on creation.
    type: str
    choices: ['Disabled', 'Deny_Inbound', 'Deny_Outbound', 'Deny_Both', 'Permit_Inbound', 'Permit_Outbound', 'Permit_Both', 'Match_Inbound',
              'Match_Outbound', 'Match_Both', 'Alias_Deny', 'Alias_Permit', 'Alias_Match', 'Alias_Native']
  cron:
    description: Feed update frequency. Defaults to V(Never) on creation.
    type: str
    choices: ['Never', '01hour', '02hours', '03hours', '04hours', '06hours', '08hours', '12hours', 'EveryDay', 'Weekly']
  dow:
    description: Day of week for weekly updates, from V(1) (Monday) to V(7) (Sunday). Defaults to V(1) on creation.
    type: str
    choices: ['1', '2', '3', '4', '5', '6', '7']
  sort:
    description: Whether the web interface sorts feed headers. Defaults to V(sort) on creation.
    type: str
    choices: ['sort', 'no-sort']
  aliaslog:
    description: Enable logging for this group. Defaults to V(enabled) on creation.
    type: str
    choices: ['enabled', 'disabled']
  stateremoval:
    description: Allow removal of matching states when global state removal is enabled. Defaults to V(enabled) on creation.
    type: str
    choices: ['enabled', 'disabled']
  autoaddrnot_in:
    description: Invert the feed match for inbound rules.
    type: bool
  autoports_in:
    description: Enable a custom destination port for inbound rules.
    type: bool
  aliasports_in:
    description: Existing port alias for inbound rules.
    type: str
  autoaddr_in:
    description: Enable a custom destination for inbound rules.
    type: bool
  autonot_in:
    description: Invert the custom destination match for inbound rules.
    type: bool
  aliasaddr_in:
    description: Existing network alias for the custom destination of inbound rules.
    type: str
  autoproto_in:
    description: pfSense protocol for inbound rules. Defaults to V(any) on creation.
    type: str
  agateway_in:
    description: Existing gateway or gateway group for inbound rules. Defaults to V(default) on creation.
    type: str
  autoaddrnot_out:
    description: Invert the feed match for outbound rules.
    type: bool
  autoports_out:
    description: Enable a custom destination port for outbound rules.
    type: bool
  aliasports_out:
    description: Existing port alias for outbound rules.
    type: str
  autoaddr_out:
    description: Enable a custom source for outbound rules.
    type: bool
  autonot_out:
    description: Invert the custom source match for outbound rules.
    type: bool
  aliasaddr_out:
    description: Existing network alias for the custom source of outbound rules.
    type: str
  autoproto_out:
    description: pfSense protocol for outbound rules. Defaults to V(any) on creation.
    type: str
  agateway_out:
    description: Existing gateway or gateway group for outbound rules. Defaults to V(default) on creation.
    type: str
  suppression_cidr:
    description: IPv4 suppression prefix limit. Defaults to V(Disabled) on creation.
    type: str
    choices: ['Disabled', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', '16', '17']
  srcint:
    description: Interface identifier, description, or device used as the source for feed downloads. Use V(lo0) for loopback or an empty string for the default.
    type: str
  script_pre:
    description: Installed C(ip_pre_*.sh) or C(ip_pre_*.py) script. Use an empty string to disable it.
    type: str
  script_post:
    description: Installed C(ip_post_*.sh) or C(ip_post_*.py) script. Use an empty string to disable it.
    type: str
  whois_convert:
    description: Interpret the custom list as domains and AS identifiers.
    type: bool
  custom:
    description:
      - Plain text custom list with one IPv4 address or CIDR per line.
      - Use domains and AS identifiers when O(whois_convert) is enabled. C(#) comments are allowed.
    type: str
  row:
    description: Ordered source definitions for this group. An empty list removes all feeds. Omit this option to preserve existing feeds.
    type: list
    elements: dict
    suboptions:
      format:
        description: Processing format for the feed.
        type: str
        default: 'auto'
        choices: ['auto', 'geoip', 'regex', 'whois', 'asn', 'rsync']
      state:
        description: Download policy for the feed.
        type: str
        default: 'Enabled'
        choices: ['Enabled', 'Disabled', 'Hold', 'Flex']
      url:
        description: Feed URL, permitted local file path, or format-specific source. Required for feeds that are not disabled.
        type: str
        default: ''
      header:
        description: Feed identifier using ASCII letters, digits, or underscores. Required for feeds that are not disabled.
        type: str
        default: ''

author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Manage pfBlockerNG IPv4 groups
  pfsensible.pfblockerng.pfsense_pfblockerng_category_ipv4:
    aliasname: example_group
    action: Alias_Native
    custom: |
      192.0.2.10
      198.51.100.0/24
    row:
      - format: auto
        header: example_feed
        url: https://feeds.example.org/ipv4.txt

- name: Remove an IPv4 group
  pfsensible.pfblockerng.pfsense_pfblockerng_category_ipv4:
    aliasname: example_group
    state: absent
"""

RETURN = r"""
commands:
  description: Pseudo-CLI commands describing the configuration changes.
  returned: always
  type: list
  elements: str
"""

import base64
import binascii
import re
import unicodedata
from pathlib import Path

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import (
    PFSenseModuleBase,
)
from ansible_collections.pfsensible.pfblockerng.plugins.module_utils.pfblockerng import (
    checked_sync,
    encode_textarea,
    installed_package,
    php_data,
    query,
    text_entries,
)

ROW_OPTIONS = dict(
    format=dict(
        type="str",
        choices=["auto", "geoip", "regex", "whois", "asn", "rsync"],
        default="auto",
    ),
    state=dict(type="str", choices=["Enabled", "Disabled", "Hold", "Flex"], default="Enabled"),
    url=dict(type="str", default="", no_log=True),
    header=dict(type="str", default=""),
)
WORD = re.compile(r"[A-Za-z0-9_]+")

PFBLOCKERNG_CATEGORY_IPV4_ARGUMENT_SPEC = dict(
    aliasname=dict(type="str", required=True),
    state=dict(type="str", choices=["present", "absent"], default="present"),
    description=dict(type="str"),
    action=dict(
        type="str",
        choices=[
            "Disabled",
            "Deny_Inbound",
            "Deny_Outbound",
            "Deny_Both",
            "Permit_Inbound",
            "Permit_Outbound",
            "Permit_Both",
            "Match_Inbound",
            "Match_Outbound",
            "Match_Both",
            "Alias_Deny",
            "Alias_Permit",
            "Alias_Match",
            "Alias_Native",
        ],
    ),
    cron=dict(
        type="str",
        choices=[
            "Never",
            "01hour",
            "02hours",
            "03hours",
            "04hours",
            "06hours",
            "08hours",
            "12hours",
            "EveryDay",
            "Weekly",
        ],
    ),
    dow=dict(type="str", choices=["1", "2", "3", "4", "5", "6", "7"]),
    sort=dict(type="str", choices=["sort", "no-sort"]),
    aliaslog=dict(type="str", choices=["enabled", "disabled"]),
    stateremoval=dict(type="str", choices=["enabled", "disabled"]),
    autoaddrnot_in=dict(type="bool"),
    autoports_in=dict(type="bool"),
    aliasports_in=dict(type="str"),
    autoaddr_in=dict(type="bool"),
    autonot_in=dict(type="bool"),
    aliasaddr_in=dict(type="str"),
    autoproto_in=dict(type="str"),
    agateway_in=dict(type="str"),
    autoaddrnot_out=dict(type="bool"),
    autoports_out=dict(type="bool"),
    aliasports_out=dict(type="str"),
    autoaddr_out=dict(type="bool"),
    autonot_out=dict(type="bool"),
    aliasaddr_out=dict(type="str"),
    autoproto_out=dict(type="str"),
    agateway_out=dict(type="str"),
    suppression_cidr=dict(
        type="str",
        choices=[
            "Disabled",
            "1",
            "2",
            "3",
            "4",
            "5",
            "6",
            "7",
            "8",
            "9",
            "10",
            "11",
            "12",
            "13",
            "14",
            "15",
            "16",
            "17",
        ],
    ),
    srcint=dict(type="str"),
    script_pre=dict(type="str"),
    script_post=dict(type="str"),
    whois_convert=dict(type="bool"),
    custom=dict(type="str"),
    row=dict(type="list", elements="dict", options=ROW_OPTIONS),
)


def has_control_characters(value):
    return any(unicodedata.category(char).startswith("C") for char in value)


def valid_domain(value):
    try:
        ascii_name = value.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return (
        "." in ascii_name
        and ".." not in ascii_name
        and len(ascii_name) < 255
        and re.fullmatch(r"[A-Za-z0-9_.-]+", ascii_name)
        and all(len(label) <= 63 for label in ascii_name.split("."))
    )


class PFSensePfblockerngCategoryIpv4Module(PFSenseModuleBase):
    """Manage a named IPv4 group and its feed sources."""

    @staticmethod
    def get_argument_spec():
        return PFBLOCKERNG_CATEGORY_IPV4_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        pfsense, package = installed_package(module, pfsense)
        bool_values = {key: ("", "on") for key, spec in self.get_argument_spec().items() if spec["type"] == "bool"}
        super().__init__(
            module,
            pfsense,
            name="pfsense_pfblockerng_category_ipv4",
            package=package,
            root="pfblockernglistsv4",
            node="config",
            key="aliasname",
            create_root=True,
            bool_values=bool_values,
            create_default=dict(
                description="",
                action="Disabled",
                cron="Never",
                dow="1",
                sort="sort",
                aliaslog="enabled",
                stateremoval="enabled",
                autoproto_in="any",
                autoproto_out="any",
                agateway_in="default",
                agateway_out="default",
                suppression_cidr="Disabled",
            ),
        )

    def _validate_params(self):
        super()._validate_params()
        name = self.params["aliasname"]
        if name == "0" or len(name) > 24 or not WORD.fullmatch(name):
            self.module.fail_json(msg="aliasname must be a valid pfBlockerNG name of up to 24 ASCII letters, digits, or underscores")

    def _add(self):
        obj = self.obj
        before = self.pfsense.element_to_dict(self.target_elt) if self.target_elt is not None else self.create_default
        for direction in ("in", "out"):
            protocol = f"autoproto_{direction}"
            if protocol in obj:
                obj[protocol] = obj[protocol] or "any"
            self._validate_rule(direction, before, obj)

        if obj.get("srcint") and obj["srcint"] != "lo0":
            interface = obj["srcint"]
            if self.pfsense.get_interface_by_port(interface) is None:
                interface_id = interface if self.pfsense.get_interface_elt(interface) is not None else self.pfsense.get_interface_by_display_name(interface)
                interface = self.pfsense.get_interface_port(interface_id) if interface_id else None
            if not interface:
                self.module.fail_json(msg="srcint must identify a configured interface or lo0")
            obj["srcint"] = interface

        for option, stage in (("script_pre", "pre"), ("script_post", "post")):
            script = obj.get(option)
            if script and (not re.fullmatch(rf"ip_{stage}_[A-Za-z0-9_.-]+\.(sh|py)", script) or not Path("/usr/local/pkg/pfblockerng", script).is_file()):
                self.module.fail_json(msg=f"{option} must be an installed pfBlockerNG {stage}-processing script")

        if "custom" in obj or "whois_convert" in obj:
            self._validate_custom(obj, before)
        if "row" in obj:
            self._validate_rows(obj["row"])
        if "description" in obj:
            obj["description"] = obj["description"].strip()
            if has_control_characters(obj["description"]):
                self.module.fail_json(msg="description must not contain control characters")
        if self.target_elt is None:
            self.obj = {**self.create_default, **obj}
        super()._add()

    def _validate_rule(self, direction, before, obj):
        ports, addr, protocol, gateway = (f"{key}_{direction}" for key in ("aliasports", "aliasaddr", "autoproto", "agateway"))
        for key, alias_type in ((ports, "port"), (addr, "network")):
            if obj.get(key) and self.pfsense.find_alias(obj[key], aliastype=alias_type) is None:
                self.module.fail_json(msg=f"{key} must name an existing pfSense {alias_type} alias")
        if obj.get(gateway, "default") != "default":
            gateways = self.pfsense.root.findall("gateways/gateway_item") + self.pfsense.root.findall("gateways/gateway_group")
            if not any(item.findtext("name") == obj[gateway] for item in gateways):
                self.module.fail_json(msg=f"{gateway} must name an existing gateway or gateway group")
        if obj.get(protocol, "any") != "any":
            supported = query(
                self.module,
                "echo json_encode(array_keys(get_ipprotocols()));",
            )
            if obj[protocol] not in supported:
                self.module.fail_json(msg=f"{protocol} must be a pfSense protocol")

        custom_ports, custom_addr, invert = (f"{key}_{direction}" for key in ("autoports", "autoaddr", "autoaddrnot"))
        if not set(obj).intersection(("action", ports, addr, protocol, custom_ports, custom_addr, invert)):
            return
        effective = {**before, **obj}
        action = effective.get("action", "Disabled")
        if effective.get(invert) == "on" and action not in ("Disabled", "Alias_Native"):
            self.module.fail_json(msg=f"{invert} requires action Alias_Native or Disabled")

        use_ports = effective.get(custom_ports) == "on"
        use_addr = effective.get(custom_addr) == "on"
        if use_ports and not effective.get(ports):
            self.module.fail_json(msg=f"{custom_ports} requires {ports}")
        if use_addr and not effective.get(addr):
            self.module.fail_json(msg=f"{custom_addr} requires {addr}")
        permit_inbound = direction == "in" and action in (
            "Permit_Inbound",
            "Permit_Both",
        )
        if (permit_inbound or use_ports or use_addr) and effective.get(protocol) in (
            None,
            "",
            "any",
        ):
            self.module.fail_json(msg=f"{protocol} must specify a protocol for custom rules or inbound permits")
        if permit_inbound and not (use_ports or use_addr):
            self.module.fail_json(msg="Inbound permit rules require an enabled custom destination port or address alias")

    def _validate_custom(self, obj, before):
        value = obj.get("custom")
        if value is None:
            try:
                value = base64.b64decode(before.get("custom", ""), validate=True).decode()
            except (binascii.Error, UnicodeError):
                self.module.fail_json(msg="Existing custom list cannot be decoded. Supply custom when changing whois_convert.")
        whois = obj.get("whois_convert", before.get("whois_convert")) == "on"
        for number, entry in text_entries(value):
            if whois:
                valid = valid_domain(entry) if "." in entry else re.fullmatch(r"[A-Za-z0-9]+", entry)
            else:
                valid = self.pfsense.is_ipv4_address(entry) or (re.fullmatch(r".+/[0-9]{1,3}", entry) and self.pfsense.is_ipv4_network(entry, strict=False))
            if not valid:
                expected = "a domain or AS identifier" if whois else "an IPv4 address or CIDR"
                self.module.fail_json(msg=f"custom line {number} must contain {expected}")
        if "custom" in obj:
            obj["custom"] = encode_textarea(value)

    def _validate_rows(self, rows):
        headers = set()
        urls = {}
        for number, row in enumerate(rows, 1):
            header, url, fmt = row["header"], row["url"], row["format"]
            active = row["state"] != "Disabled"
            if (active and not header) or (header and (header == "0" or not WORD.fullmatch(header))):
                self.module.fail_json(msg=f"row {number}: header must contain ASCII letters, digits, or underscores")
            if header and header in headers:
                self.module.fail_json(msg=f"row {number}: duplicate feed header")
            if header:
                headers.add(header)
            if has_control_characters(url):
                self.module.fail_json(msg=f"row {number}: source must not contain control characters")
            if active:
                if not url or "_API_KEY_" in url:
                    self.module.fail_json(msg=f"row {number}: supply a valid source with any required API key filled in")
                if fmt in ("auto", "regex", "rsync"):
                    urls[number] = url
                elif fmt == "whois" and not (url.isascii() and valid_domain(url)):
                    self.module.fail_json(msg=f"row {number}: whois requires a domain name")
                elif fmt in ("geoip", "asn"):
                    token, sep, label = url.partition(" ")
                    pattern = r"[A-Za-z0-9_]+" if fmt == "geoip" else r"[A-Za-z0-9]+"
                    if not sep or not label.strip() or not re.fullmatch(pattern, token):
                        self.module.fail_json(msg=f"row {number}: {fmt} requires an identifier followed by a label")
                    if fmt == "geoip" and not self.pfsense.root.findtext("installedpackages/pfblockerngipsettings/config/maxmind_key"):
                        self.module.fail_json(msg=f"row {number}: geoip requires a configured MaxMind license key")
        if urls:
            code = f"""
            $invalid = [];
            foreach ({php_data(urls)} as $row => $url) {{
                if (!pfb_filter($url, PFB_FILTER_URL, 'Ansible IPv4 source')) {{
                    $invalid[] = $row;
                }}
            }}
            echo json_encode($invalid);
            """
            invalid = query(self.module, code)
            if invalid:
                self.module.fail_json(msg=f"row {invalid[0]}: source is not a pfBlockerNG URL or allowed local file")

    def format_cli_field(self, after, field, *args, **kwargs):
        if field == "row" and after.get(field):
            after = {field: "configured"}
        return super().format_cli_field(after, field, *args, **kwargs)

    def _run_post(self):
        for side in ("before", "after"):
            rows = self.diff[side].get("row")
            if isinstance(rows, dict):
                self.diff[side]["row"] = self._redact_row(rows)
            elif isinstance(rows, list):
                self.diff[side]["row"] = [self._redact_row(row) for row in rows]

    @staticmethod
    def _redact_row(row):
        if isinstance(row, dict) and row.get("url"):
            return {**row, "url": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"}
        return row

    def _update(self):
        return checked_sync(self)


def main():
    module = AnsibleModule(argument_spec=PFBLOCKERNG_CATEGORY_IPV4_ARGUMENT_SPEC, supports_check_mode=True)
    pfmodule = PFSensePfblockerngCategoryIpv4Module(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
