# pfSense system tests

The starter playbook waits for pfSense to finish booting and verifies that
Ansible can execute a module over SSH. Add collection-specific tasks to
`playbook.yml` as the collection grows. If those tasks import `pfsensible.core`,
make it available on the Ansible collection search path used by `run.py`.

## Appliance image

Reuse a prepared `pfsensible.core` test image, or prepare a dedicated disposable
pfSense VM with a BIOS boot, a VirtIO disk, WAN on `vtnet0` using DHCP, and LAN on
`vtnet1` at `192.168.100.2/24`. Enable SSH with root public-key login. The guest
needs PF, `/usr/local/bin/php`, and Python 3.7–3.12 under `/usr/local/bin`.

Install `files/seed.sh` in the guest as `/usr/local/etc/rc.d/pfsensible-ci.sh`
with mode `0700`, and create `/root/pfsensible-ci-appliance`. At boot, the script
reads the run's generated SSH public key from the seed CD. Shut down the guest
and export a self-contained qcow2 image. Use synthetic configuration and keep
production credentials out of the image.

## Run locally

Install the host packages listed in `apt-packages.txt` and install the Python
requirements. Pass an uncompressed image to the runner.

```sh
python3 -m pip install -r tests/system/requirements.txt
python3 tests/system/run.py --image /path/to/pfsense-ci.qcow2
```

The runner boots a temporary overlay and writes logs to `tests/output/system`.
For another run, use `--output` to select a new or empty directory.

## Run in GitHub Actions

Set the repository Actions variables `PFSENSE_VM_IMAGE_URL` to an HTTPS URL
and `PFSENSE_VM_IMAGE_SHA256` to the SHA-256 of the downloaded file. The download
may be an uncompressed qcow2 image or one compressed with gzip or xz. The job
skips when the URL is unset and uploads its logs as `pfsense-system-evidence`.
