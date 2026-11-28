#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_pfblockerng_update

short_description: Run a pfBlockerNG update, cron check, or reload
version_added: "0.1.0"
description:
  - Run a pfBlockerNG maintenance task on pfSense.
  - Each invocation runs the selected operation and reports a change. Check mode only reports the operation.
options:
  force:
    description:
      - Use V(update) to run an update, V(cron) to check which feeds are due, or V(reload) to rebuild using existing downloads.
    type: str
    choices: [update, cron, reload]
    default: update
  reload_target:
    description: Scope of a reload. Only valid with O(force=reload). Defaults to V(all) for reloads.
    type: str
    choices: [all, ip, dnsbl]
author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Force a pfBlockerNG update
  pfsensible.pfblockerng.pfsense_pfblockerng_update:
    force: update

- name: Reload DNS blocklists
  pfsensible.pfblockerng.pfsense_pfblockerng_update:
    force: reload
    reload_target: dnsbl
"""

RETURN = r"""
commands:
  description: Pseudo-CLI command describing the selected task.
  returned: always
  type: list
  elements: str
stdout:
  description: Standard output from pfBlockerNG.
  returned: when the task runs
  type: str
stderr:
  description: Standard error from pfBlockerNG.
  returned: when the task runs
  type: str
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.pfblockerng.plugins.module_utils.pfblockerng import (
    CLI,
    INCLUDE,
    PHP,
    installed_package,
)

PFBLOCKERNG_UPDATE_ARGUMENT_SPEC = dict(
    force=dict(type="str", choices=["update", "cron", "reload"], default="update"),
    reload_target=dict(type="str", choices=["all", "ip", "dnsbl"]),
)

RELOAD_CHECK = r"""
global $pfb;
pfb_global();
if ($pfb['enable'] !== 'on' || is_platform_booting()) {
    fwrite(STDERR, "pfBlockerNG must be enabled and pfSense must have finished booting.\n");
    exit(1);
}
exec('/bin/ps -wx', $processes);
if (preg_grep('/pfblockerng[.]php\s+(cron|update)/', $processes)) {
    fwrite(STDERR, "A pfBlockerNG update is already running.\n");
    exit(1);
}
"""

RELOAD = {
    "all": """
$reuse_path = 'installedpackages/pfblockerng/config/0/pfb_reuse';
if (config_get_path($reuse_path) !== 'on') {
    register_shutdown_function(function () use ($reuse_path) {
        config_read_file(false, true);
        if (config_get_path($reuse_path) === 'on') {
            config_set_path($reuse_path, '');
            write_config('pfBlockerNG: clear reload flag');
        }
    });
    config_set_path($reuse_path, 'on');
    write_config('pfBlockerNG: reload all lists');
}
rmdir_recursive($pfb['dnsdir']);
sync_package_pfblockerng('cron');
""",
    "ip": "sync_package_pfblockerng('updateip');",
    "dnsbl": """
rmdir_recursive($pfb['dnsdir']);
sync_package_pfblockerng('updatednsbl');
""",
}


def main():
    module = AnsibleModule(argument_spec=PFBLOCKERNG_UPDATE_ARGUMENT_SPEC, supports_check_mode=True)
    force, target = module.params["force"], module.params["reload_target"]
    if target is not None and force != "reload":
        module.fail_json(msg="reload_target requires force=reload")

    installed_package(module)
    result = dict(changed=True, commands=[f"pfblockerng {force}"], stdout="", stderr="")
    if force == "reload":
        target = target or "all"
        result["commands"][0] += f" {target}"

    if not module.check_mode:
        if force == "reload":
            # The package reloads config.xml during synchronization and reads the reuse flag there.
            script = "<?php\n" + INCLUDE + RELOAD_CHECK + RELOAD[target]
            rc, result["stdout"], result["stderr"] = module.run_command([PHP], data=script)
        else:
            rc, result["stdout"], result["stderr"] = module.run_command([PHP, CLI, force])
        if rc:
            module.fail_json(msg=f"pfBlockerNG {force} failed", rc=rc, **result)

    module.exit_json(**result)


if __name__ == "__main__":
    main()
