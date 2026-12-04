# Ansible Collection - pfsensible.pfblockerng

This is a set of modules to allow you to configure pfBlockerNG on pfSense firewalls with ansible.

## Installation using ansible galaxy

This collection requires ansible-core 2.14 or later.

To install:

```
ansible-galaxy collection install pfsensible.pfblockerng
```

Optionally, you can specify the path of the collection installation with the `-p` option.

```
ansible-galaxy collection install pfsensible.pfblockerng -p ./collections
```

Additionally, you can set the `collections_paths` option in your `ansible.cfg` file to automatically designate install locations.

```ini
# ansible.cfg
[defaults]
collections_paths=collections
```

## Configuration

Current versions of ansible should automatically detect the version of Python on the pfSense system.  If Python discovery fails, you can set
ansible_python_interpreter in your playbook or hosts vars, e.g.:

```
ansible_python_interpreter: /usr/local/bin/python3.11
```

Modules must run as root in order to make changes to the system.  By default pfSense does not have sudo capability so `become` will not work.  You can install it with:
```
  - name: "Install packages"
    package:
      name:
        - pfSense-pkg-sudo
      state: present
```
and then configure sudo so that your user has permission to use sudo.

This package assumes that the pfBlockerNG pfSense package has been installed.
```
  - name: Install pfBlockerNG
    package:
      name:
        - pfSense-pkg-pfBlockerNG
      state: present
```

## Modules
The following modules are currently available:

* [pfsense_pfblockerng_general](plugins/modules/pfsense_pfblockerng_general.py) manages enablement, scheduled updates, and log limits.
* [pfsense_pfblockerng_ip](plugins/modules/pfsense_pfblockerng_ip.py) manages IP settings, suppression, GeoIP, and automatic firewall rules.
* [pfsense_pfblockerng_category_ipv4](plugins/modules/pfsense_pfblockerng_category_ipv4.py) manages IPv4 groups, feed sources, and custom lists.
* [pfsense_pfblockerng_update](plugins/modules/pfsense_pfblockerng_update.py) runs an update, cron check, or reload.

The configuration modules preserve omitted options on existing configurations. To inspect
options and examples, run `ansible-doc pfsensible.pfblockerng.<module>`.

## License

GPLv3.0 or later
