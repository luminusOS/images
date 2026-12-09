#!/bin/bash

check() {
    return 0
}

depends() {
    echo "systemd"
}

install() {
    inst_multiple bash mkdir mktemp chmod mv rm || return 1
    inst_simple /usr/lib/systemd/system-generators/luminusos-nvidia-generator || return 1
}
