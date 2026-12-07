#!/bin/bash

luminus_nvidia_pre_pivot() {
    local gate=${NVIDIA_GATE:-/usr/libexec/luminusos/probe-gate}
    local ready=${NVIDIA_GATE_READY:-/run/luminusos-nvidia-gate-ready}
    local sysroot=${NVIDIA_SYSROOT:-/sysroot}
    local handoff=${NVIDIA_RUN_DIR:-/run/luminusos-nvidia-handoff}
    local result
    [[ -f $ready && ! -L $ready ]] || return 0
    if [[ ! -f $sysroot/var/lib/luminusos/nvidia/enabled || -L $sysroot/var/lib/luminusos/nvidia/enabled ]]; then
        "$gate" release
        return
    fi
    "${NVIDIA_RUNNER:-/usr/libexec/luminusos/nvidia-initramfs-run}" \
        --sysroot "$sysroot" --run-dir "$handoff" \
        --keyring /usr/share/luminusos/sysupdate/luminusos.pgp
    result=$?
    case $result in
        0)
            if [[ -f $handoff/handoff.json && ! -e $handoff/partial-load-failed.json ]]; then
                "$gate" bind-nvidia
            else
                "$gate" release
            fi
            ;;
        *) echo "NVIDIA initramfs failed ($result); probe state retained" >&2; return "$result" ;;
    esac
}
luminus_nvidia_pre_pivot || echo "NVIDIA pre-pivot failed" >&2
