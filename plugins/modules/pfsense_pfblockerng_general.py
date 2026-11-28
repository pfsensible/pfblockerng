#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_pfblockerng_general

short_description: Manage pfBlockerNG general settings
version_added: "0.1.0"
description:
  - Manage pfBlockerNG general settings on a pfSense firewall with the package installed.
  - Omitted options are preserved when editing existing configuration.

options:
  enable_cb:
    description: Enable pfBlockerNG.
    type: bool
  pfb_keep:
    description: Keep pfBlockerNG settings when the package is removed. Enabled on a new installation.
    type: bool
  pfb_interval:
    description: Scheduled update interval in hours. Use V(Disabled) to disable scheduled updates. Defaults to V(1) on creation.
    type: str
    choices: ['1', '2', '3', '4', '6', '8', '12', '24', 'Disabled']
  pfb_min:
    description: Minute of the hour at which updates start. Defaults to V(0) on creation.
    type: str
    choices: ['0', '15', '30', '45']
  pfb_hour:
    description: Start hour for intervals of two to twelve hours. Defaults to V(0) on creation.
    type: str
    choices: ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', '16', '17', '18', '19', '20', '21', '22', '23']
  pfb_dailystart:
    description: Hour at which the daily update starts. Defaults to V(0) on creation.
    type: str
    choices: ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', '16', '17', '18', '19', '20', '21', '22', '23']
  skipfeed:
    description: Consecutive download failures before a feed is skipped. Use V(0) for no limit. Defaults to V(0) on creation.
    type: str
    choices: ['0', '1', '2', '3', '4', '5', '6']
  log_max_log:
    description: Maximum lines in the main pfBlockerNG log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_unilog:
    description: Maximum lines in the unified log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_errlog:
    description: Maximum lines in the error log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_extraslog:
    description: Maximum lines in the extras log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_ip_blocklog:
    description: Maximum lines in the IP block log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_ip_permitlog:
    description: Maximum lines in the IP permit log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_ip_matchlog:
    description: Maximum lines in the IP match log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_dnslog:
    description: Maximum lines in the DNSBL log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_dnsbl_parse_err:
    description: Maximum lines in the DNSBL parsing errors log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']
  log_max_dnsreplylog:
    description: Maximum lines in the DNS reply log. Use V(nolimit) for no limit. Defaults to V(20000) on creation.
    type: str
    choices: ['100', '1000', '2000', '4000', '6000', '8000', '10000', '20000', '40000', '60000', '80000', '100000',
              '200000', '400000', '600000', '800000', '1000000', '1500000', '2000000', '2500000', '3000000', 'nolimit']

author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Manage pfBlockerNG general settings
  pfsensible.pfblockerng.pfsense_pfblockerng_general:
    enable_cb: true
    pfb_interval: '4'
    pfb_min: '15'
"""

RETURN = r"""
commands:
  description: Pseudo-CLI commands describing the configuration changes.
  returned: always
  type: list
  elements: str
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.pfblockerng.plugins.module_utils.pfblockerng import (
    INCLUDE,
    PfBlockerNGConfigModule,
    checked_sync,
    installed_package,
)

HOURS = [str(hour) for hour in range(24)]
LOG_LIMITS = (
    "100 1000 2000 4000 6000 8000 10000 20000 40000 60000 80000 100000 200000 400000 600000 800000 1000000 1500000 2000000 2500000 3000000 nolimit"
).split()
LOGS = (
    "log",
    "unilog",
    "errlog",
    "extraslog",
    "ip_blocklog",
    "ip_permitlog",
    "ip_matchlog",
    "dnslog",
    "dnsbl_parse_err",
    "dnsreplylog",
)

PFBLOCKERNG_GENERAL_ARGUMENT_SPEC = dict(
    enable_cb=dict(type="bool"),
    pfb_keep=dict(type="bool"),
    pfb_interval=dict(type="str", choices=["1", "2", "3", "4", "6", "8", "12", "24", "Disabled"]),
    pfb_min=dict(type="str", choices=["0", "15", "30", "45"]),
    pfb_hour=dict(type="str", choices=HOURS),
    pfb_dailystart=dict(type="str", choices=HOURS),
    skipfeed=dict(type="str", choices=["0", "1", "2", "3", "4", "5", "6"]),
    **{f"log_max_{name}": dict(type="str", choices=LOG_LIMITS) for name in LOGS},
)


class PFSenseGeneralModule(PfBlockerNGConfigModule):
    """Manage the general configuration section."""

    @staticmethod
    def get_argument_spec():
        return PFBLOCKERNG_GENERAL_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        pfsense, package = installed_package(module, pfsense)
        super().__init__(
            module,
            pfsense,
            name="pfsense_pfblockerng_general",
            package=package,
            root="pfblockerng",
            node="config",
            create_root=True,
            bool_values={"enable_cb": ("", "on"), "pfb_keep": ("", "on")},
            create_default=dict(
                enable_cb="",
                pfb_keep="on",
                pfb_interval="1",
                pfb_min="0",
                pfb_hour="0",
                pfb_dailystart="0",
                skipfeed="0",
                **{f"log_max_{name}": "20000" for name in LOGS},
            ),
        )

    def _update(self):
        return checked_sync(
            self,
            INCLUDE + "\nglobal $pfb;\n$pfb['save'] = true;\nsync_package_pfblockerng();",
        )


def main():
    module = AnsibleModule(argument_spec=PFBLOCKERNG_GENERAL_ARGUMENT_SPEC, supports_check_mode=True)
    pfmodule = PFSenseGeneralModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
