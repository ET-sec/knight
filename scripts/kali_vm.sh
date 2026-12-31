#!/usr/bin/env bash
# Starts Kali's own published cloud image as a virtual machine and runs one job of ci.yml in it (scripts/ci_job.py), with
# Kali's kernel, Python and Docker. It needs /dev/kvm, qemu, xorriso and an ssh client, and works in the folder $WORK.
#
#   WORK=/some/folder bash scripts/kali_vm.sh lab-6
#
# The image is Kali's quarterly release, held by the SHA-256 Kali publishes beside it. Inside, apt follows kali-rolling, as
# a Kali that is kept up to date does. To move it: take the newest release that is at least seven days old from
# https://kali.download/cloud-images/, and change the release and the hash below together. No program watches for a newer one.
set -euo pipefail

RELEASE=2026.4
SHA256=88b9117a6de9b9ec909a72284bbad96e3922cc6680d19226800c570639bb1cc6
job="$1"
work="${WORK:?a folder for the machine}"
clone="$(git rev-parse --show-toplevel)"
mkdir -p "$work"
cd "$work"

if [ ! -f kali.tar.xz ]; then
  curl -sSL --proto '=https' --retry 3 -o kali.tar.xz \
    "https://kali.download/cloud-images/kali-${RELEASE}/kali-linux-${RELEASE}-cloud-genericcloud-amd64.tar.xz"
fi
echo "${SHA256}  kali.tar.xz" | sha256sum --check --strict -
[ -f disk.raw ] || tar --sparse -xf kali.tar.xz disk.raw
qemu-img create -q -f qcow2 -b disk.raw -F raw disk.qcow2 "${DISK:-60G}"

ssh-keygen -q -t ed25519 -N '' -C kali-vm -f key <<<y >/dev/null
mkdir -p seed
printf 'instance-id: kali-vm\nlocal-hostname: kali-vm\n' >seed/meta-data
{
  echo '#cloud-config'
  echo 'users:'
  echo '  - name: setup'
  echo '    shell: /bin/bash'
  echo '    sudo: ALL=(ALL) NOPASSWD:ALL'
  echo "    ssh_authorized_keys: [\"$(cat key.pub)\"]"
} >seed/user-data
xorriso -as mkisofs -quiet -output seed.iso -volid cidata -joliet -rock seed/user-data seed/meta-data 2>/dev/null

qemu-system-x86_64 -name kali-vm -machine q35,accel=kvm -cpu host -smp "${CPUS:-$(nproc)}" -m "${MEMORY:-13G}" -display none \
  -drive file=disk.qcow2,if=virtio,cache=unsafe,discard=unmap -drive file=seed.iso,if=virtio,format=raw,readonly=on \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${PORT:-2222}-:22" -device virtio-net-pci,netdev=n0 \
  -device virtio-rng-pci -serial file:console.log -pidfile qemu.pid -daemonize
trap 'kill "$(cat "$work/qemu.pid")" 2>/dev/null || true' EXIT

vm() {
  ssh -q -i "$work/key" -p "${PORT:-2222}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
    -o ServerAliveInterval=30 setup@127.0.0.1 "$@"
}
for _ in $(seq 1 60); do vm true && break; sleep 3; done
vm true || { echo "Kali did not answer after 60 tries"; tail -n 40 console.log; exit 1; }
vm 'cloud-init status --wait >/dev/null || true
  echo "deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware" | sudo tee /etc/apt/sources.list >/dev/null
  sudo rm -f /etc/apt/sources.list.d/*'
tar -C "$clone" -cf - . | vm 'mkdir -p clone && tar -xf - -C clone'
vm 'sudo bash clone/scripts/system_setup.sh "$PWD/clone"'

# The event GitHub started this job for: Knight reads there whether a change comes from a fork, and refuses one.
event=""
if [ -n "${GITHUB_EVENT_PATH:-}" ]; then
  vm 'sudo tee /srv/knight/event.json >/dev/null' <"$GITHUB_EVENT_PATH"
  event="GITHUB_EVENT_NAME=$GITHUB_EVENT_NAME GITHUB_EVENT_PATH=/srv/knight/event.json"
fi

code=0
vm "sudo -iu knight bash -c 'cd clone && export PATH=/srv/knight/venv/bin:\$PATH REPORTS=/srv/knight/reports $event && python scripts/ci_job.py --this-machine-is-for-one-job --system kali $job'" || code=$?
mkdir -p reports
vm 'sudo tar -C /srv/knight/reports -cf - .' | tar -xf - -C reports || echo "no report came back"
exit "$code"
