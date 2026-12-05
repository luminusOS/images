#!/bin/bash

check() {
    return 255
}

depends() {
    echo "systemd"
}

install() {
    inst_multiple bash realpath ostree jq mkdir rm rmdir sleep
    inst_simple "$moddir/resolve-deployment" /usr/libexec/luminusos/resolve-deployment
    inst_simple "$moddir/probe-gate" /usr/libexec/luminusos/probe-gate
    inst_dir /var/lib/dracut/hooks/pre-udev /var/lib/dracut/hooks/pre-pivot
    printf '%s\n' '/usr/libexec/luminusos/probe-gate hold || echo "NVIDIA probe hold failed" >&2' > "$initdir/var/lib/dracut/hooks/pre-udev/20-luminus-nvidia.sh"
    printf '%s\n' '/usr/libexec/luminusos/probe-gate release || { echo "NVIDIA probe release failed; residual state retained" >&2; false; }' > "$initdir/var/lib/dracut/hooks/pre-pivot/20-luminus-nvidia.sh"
    chmod 755 "$initdir/var/lib/dracut/hooks/pre-udev/20-luminus-nvidia.sh" "$initdir/var/lib/dracut/hooks/pre-pivot/20-luminus-nvidia.sh"
}
