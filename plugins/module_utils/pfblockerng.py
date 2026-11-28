# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import json

from ansible_collections.pfsensible.core.plugins.module_utils.module_base import (
    PFSenseModuleBase,
)
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import (
    PFSenseModuleConfigBase,
)
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import (
    PFSenseModule,
)

PHP = "/usr/local/bin/php"
CLI = "/usr/local/www/pfblockerng/pfblockerng.php"
INCLUDE = 'require_once("/usr/local/pkg/pfblockerng/pfblockerng.inc");'
SYNC = INCLUDE + "\nsync_package_pfblockerng();"


class PfBlockerNGConfigModule(PFSenseModuleConfigBase):
    """Create missing settings sections with defaults and preserve existing sections."""

    def _find_target(self):
        return self.root_elt.find(self.node)

    def _params_to_obj(self):
        if self._find_target() is None:
            return PFSenseModuleBase._params_to_obj(self, obj=self.create_default.copy())
        return super()._params_to_obj()


def installed_package(module, pfsense=None):
    """Resolve either package name used in pfSense's installed package list."""
    if pfsense is None:
        pfsense = PFSenseModule(module)
    for item in pfsense.root.findall("installedpackages/package"):
        name = item.findtext("name", "")
        if name.casefold() in ("pfblockerng", "pfblockerng-devel"):
            return pfsense, name
    module.fail_json(msg="pfBlockerNG is not installed")


def text_entries(value):
    """Yield the value on each nonempty line, without its optional comment."""
    for number, line in enumerate(value.splitlines(), 1):
        entry = line.partition("#")[0].strip()
        if entry:
            yield number, entry


def encode_textarea(value):
    # pfBlockerNG splits decoded text areas on CRLF.
    value = value.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def p2o_textarea(owner, name, params, obj):
    obj[name] = encode_textarea(params[name])


def php_data(value):
    """Embed data in inline PHP without interpreting it as source code."""
    encoded = base64.b64encode(json.dumps(value).encode("utf-8")).decode("ascii")
    return 'json_decode(base64_decode("' + encoded + '"), true)'


def query(module, code):
    """Read a PHP result while keeping input data and PHP diagnostics out of errors."""
    rc, stdout, _stderr = module.run_command([PHP], data="<?php\n" + INCLUDE + "\nconfig_read_file();\n" + code)
    if rc == 0:
        try:
            return json.loads(stdout.lstrip("."))
        except ValueError:
            pass
    module.fail_json(msg="Could not validate settings against the pfBlockerNG package")


def checked_sync(owner, code=SYNC):
    rc, stdout, stderr = owner.pfsense.phpshell(code)
    if rc:
        owner.module.fail_json(
            msg="pfBlockerNG configuration was saved but synchronization failed",
            changed=True,
            rc=rc,
        )
    return rc, stdout, stderr
