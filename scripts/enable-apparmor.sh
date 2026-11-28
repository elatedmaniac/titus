#!/usr/bin/env bash
# Enable AppArmor on the Omarchy host; a reboot is required.
set -euo pipefail

# Preserve the kernel LSM list when adding AppArmor.
CURRENT_LSM="landlock,lockdown,yama,integrity,bpf"
TARGET_LSM="landlock,lockdown,yama,integrity,apparmor,bpf"

echo "==> Confirming the kernel's built-in LSM list matches what this script assumes"
ACTUAL="$(zgrep -oP 'CONFIG_LSM="\K[^"]+' /proc/config.gz 2>/dev/null || echo '')"
if [ "$ACTUAL" != "$CURRENT_LSM" ]; then
  echo "    ABORT: expected CONFIG_LSM=\"$CURRENT_LSM\", found \"$ACTUAL\"."
  echo "    Re-derive TARGET_LSM from the actual list (add apparmor before bpf) and re-run."
  exit 1
fi
echo "    ok: $ACTUAL"

echo "==> Installing apparmor"
sudo pacman -S --needed --noconfirm apparmor

BAK="/etc/default/limine.bak-$(date +%Y%m%d%H%M%S)"
echo "==> Backing up /etc/default/limine -> $BAK"
sudo cp -a /etc/default/limine "$BAK"
sudo cp -a /boot/limine.conf "/boot/limine.conf.pre-apparmor"

if grep -q 'lsm=' /etc/default/limine; then
  echo "==> An lsm= entry already exists; leaving it alone:"
  grep -n 'lsm=' /etc/default/limine
else
  echo "==> Appending the LSM list to KERNEL_CMDLINE"
  printf 'KERNEL_CMDLINE[default]+=" lsm=%s"\n' "$TARGET_LSM" | sudo tee -a /etc/default/limine >/dev/null
fi

echo "==> Regenerating boot entries"
sudo limine-update

echo
echo "================= VERIFY BEFORE REBOOTING ================="
echo "New cmdline line(s) in /boot/limine.conf:"
grep -n '^\s*cmdline:' /boot/limine.conf | head -3
echo
echo "Diff against the pre-change config:"
diff /boot/limine.conf.pre-apparmor /boot/limine.conf || true
echo "==========================================================="
cat <<'NOTE'

Check ALL of the following before you reboot:

  1. The cmdline still contains cryptdevice=... and root=/dev/mapper/root.
     If either is missing, DO NOT REBOOT — restore with:
       sudo cp /boot/limine.conf.pre-apparmor /boot/limine.conf
       sudo cp /etc/default/limine.bak-* /etc/default/limine

  2. It now contains lsm=landlock,lockdown,yama,integrity,apparmor,bpf
     — all six, in that order. A shorter list disables the LSMs you had.

  3. Nothing else changed.

Then:
    sudo systemctl enable apparmor.service
    reboot

After the reboot, verify:
    aa-status | head -3                              # expect profiles loaded
    docker info --format '{{.SecurityOptions}}'      # expect apparmor listed
    cat /sys/kernel/security/lsm                     # expect apparmor present

Once AppArmor is live, Docker applies its `docker-default` profile automatically.
NOTE
