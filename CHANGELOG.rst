====================================
Pfsensible.pfblockerng Release Notes
====================================

.. contents:: Topics

v0.1.0
======

Minor Changes
-------------

- Complete validation and partial updates for pfBlockerNG general and IP settings.
- Manage IPv4 group feeds and custom lists with validated pfSense aliases, interfaces, gateways, and protocols.
- Support forced updates, cron checks, and reloads for all lists, IP lists, or DNS blocklists.

New Modules
-----------

- pfsensible.pfblockerng.pfsense_pfblockerng_category_ipv4 - Manage pfBlockerNG IPv4 groups.
- pfsensible.pfblockerng.pfsense_pfblockerng_general - Manage pfBlockerNG general settings.
- pfsensible.pfblockerng.pfsense_pfblockerng_ip - Manage pfBlockerNG IP settings.
- pfsensible.pfblockerng.pfsense_pfblockerng_update - Run a pfBlockerNG update, cron check, or reload.
