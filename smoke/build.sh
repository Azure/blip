set -eu

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends gcc libc6-dev git python3
mkfs.ext4 -q /dev/disk/by-id/virtio-work
systemctl start work.mount
cat >/usr/local/bin/acp-agent <<'PY'
@AGENT@
PY
chmod +x /usr/local/bin/acp-agent
systemctl enable acp-work.socket
echo v1 >/version
cd /work
git init -q
printf '#include <stdio.h>\nint main(void) { puts("v1"); }\n' >main.c
python3 -c 'import random; open("data", "wb").write(random.Random(1).randbytes(4 << 20))'
git add main.c data
git -c user.name=Smoke -c user.email=smoke@example.org commit -qm initial
sync
