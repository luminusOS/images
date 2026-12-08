#!/bin/bash

check() {
    return 0
}

depends() {
    echo "systemd"
}

installkernel() {
    instmods video drm_display_helper drm_ttm_helper
}

install() {
    local helper stdlib file
    inst_multiple bash env realpath ostree jq mkdir mktemp rm rmdir sleep python3 gpg gpgconf gpg-agent gpg-connect-agent insmod modprobe mount umount findmnt || return 1
    [[ ! -e /usr/bin/false ]] || inst_simple /usr/bin/false || return 1
    for helper in probe-gate resolve-deployment verify-pair load-pair nvidia-initramfs-run; do
        inst_simple "$moddir/$helper" "/usr/libexec/luminusos/$helper" || return 1
    done
    stdlib=$(env -u PYTHONHOME -u LD_LIBRARY_PATH python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))') || return 1
    while IFS= read -r -d '' file; do
        case "$file" in
            *.so) inst_multiple "$file" || return 1 ;;
            *) inst_simple "$file" || return 1 ;;
        esac
    done < <(find "$stdlib" \( -name site-packages -o -name __pycache__ -o -name test -o -name tests \) -prune -o -type f -print0)
    inst_simple /usr/share/luminusos/sysupdate/luminusos.pgp || return 1
    inst_dir /usr/lib/firmware || return 1
    inst_hook pre-udev 20 "$moddir/pre-udev.sh" || return 1
    inst_hook pre-pivot 20 "$moddir/pre-pivot.sh" || return 1
}
