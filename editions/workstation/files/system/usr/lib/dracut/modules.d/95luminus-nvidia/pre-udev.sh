#!/bin/bash

luminus_nvidia_pre_udev() {
    local cmdline= token= char quoted=0 found=0 i
    IFS= read -r -d '' cmdline < "${NVIDIA_CMDLINE_PATH:-/proc/cmdline}" || [[ -n $cmdline ]] || return 0
    for ((i=0; i<=${#cmdline}; i++)); do
        char=${cmdline:i:1}
        if [[ $char == '"' ]]; then
            quoted=$((1 - quoted))
            token+=$char
        elif [[ -z $char || ( $quoted == 0 && $char == [[:space:]] ) ]]; then
            if [[ $token == luminusos.nvidia=1 ]]; then
                found=1
                break
            fi
            token=
        else
            token+=$char
        fi
    done
    ((found)) || return 0
    mkdir -m 700 "${NVIDIA_INERT_STORE:-/run/luminusos-nvidia-inert}" || return 1
    (umask 077; : > "${NVIDIA_OPT_IN:-/run/luminusos-nvidia-opt-in}") || return 1
    "${NVIDIA_GATE:-/usr/libexec/luminusos/probe-gate}" hold || return 1
    (umask 077; : > "${NVIDIA_GATE_READY:-/run/luminusos-nvidia-gate-ready}") || {
        "${NVIDIA_GATE:-/usr/libexec/luminusos/probe-gate}" release
        return 1
    }
}
luminus_nvidia_pre_udev || echo "NVIDIA probe hold failed" >&2
