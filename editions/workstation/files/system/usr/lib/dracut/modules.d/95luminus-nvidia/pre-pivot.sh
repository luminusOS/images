#!/bin/bash

luminus_nvidia_pre_pivot() (
    local gate=${NVIDIA_GATE:-/usr/libexec/luminusos/probe-gate}
    local ready=${NVIDIA_GATE_READY:-/run/luminusos-nvidia-gate-ready}
    local sysroot=${NVIDIA_SYSROOT:-/sysroot}
    local handoff=${NVIDIA_RUN_DIR:-/run/luminusos-nvidia-handoff}
    local result store source target fstype options rest entry option mountpoint line field mounted=
    local spec_re='^(UUID|LABEL|PARTUUID)=[a-zA-Z0-9._:+ -]+$'
    local device_re='^/dev/[a-zA-Z0-9._/+:-]+$'
    local options_re='^[a-zA-Z0-9._/,+:= -]+$'
    local subvol_re='^[a-zA-Z0-9._/+ :\-]+$'
    [[ -f $ready && ! -L $ready ]] || return 0
    store=$sysroot/var/lib/luminusos/nvidia
    if [[ ! -f $store/enabled || -L $store/enabled ]]; then
        entry=
        if [[ -f $sysroot/etc/fstab ]]; then
            while IFS= read -r line || [[ -n $line ]]; do
                read -r source target fstype options rest <<< "$line"
                [[ -z $source || $source == \#* ]] && continue
                for field in source target fstype options; do
                    local value=${!field}
                    value=${value//\\040/ }
                    value=${value//\\011/$'\t'}
                    value=${value//\\134/\\}
                    printf -v "$field" '%s' "$value"
                done
                [[ $target == /var ]] || continue
                [[ -z $entry ]] || { "$gate" release; return; }
                entry=1
                [[ $source =~ $spec_re || $source =~ $device_re ]] &&
                    [[ $target == /var && $fstype =~ ^[a-zA-Z0-9._+-]+$ && $options =~ $options_re ]] ||
                    { "$gate" release; return; }
                local mount_options=ro,nosuid,nodev,noexec
                local -a parts
                IFS=, read -r -a parts <<< "$options"
                for option in "${parts[@]}"; do
                    case $option in
                        subvol=*) [[ ${option#subvol=} =~ $subvol_re && $option != *..* ]] || { "$gate" release; return; }; mount_options+=,$option ;;
                        subvolid=*) [[ ${option#subvolid=} =~ ^[0-9]+$ ]] || { "$gate" release; return; }; mount_options+=,$option ;;
                    esac
                done
                local var_source=$source var_fstype=$fstype var_options=$mount_options
            done < "$sysroot/etc/fstab"
        fi
        [[ -n $entry ]] || { "$gate" release; return; }
        mountpoint=$(mktemp -d "${NVIDIA_VAR_TMPDIR:-/run}/luminusos-nvidia-var.XXXXXXXX") || { "$gate" release; return; }
        trap 'if [[ -n $mounted ]]; then umount "$mountpoint" || echo "NVIDIA var unmount failed" >&2; fi; rmdir "$mountpoint" || echo "NVIDIA var cleanup failed" >&2' EXIT
        mounted=1
        if ! mount -t "$var_fstype" -o "$var_options" -- "$var_source" "$mountpoint"; then
            if [[ $var_fstype != btrfs ]] || ! mount -t "$var_fstype" -o "$var_options,nologreplay" -- "$var_source" "$mountpoint"; then
                "$gate" release
                return
            fi
        fi
        store=$mountpoint/lib/luminusos/nvidia
        [[ -f $store/enabled && ! -L $store/enabled ]] || { "$gate" release; return; }
    fi
    for option in video drm_display_helper drm_ttm_helper; do
        modprobe -q "$option" || :
    done
    "${NVIDIA_RUNNER:-/usr/libexec/luminusos/nvidia-initramfs-run}" \
        --sysroot "$sysroot" --run-dir "$handoff" \
        --keyring /usr/share/luminusos/sysupdate/luminusos.pgp --store "$store"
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
)
luminus_nvidia_pre_pivot || echo "NVIDIA pre-pivot failed" >&2
