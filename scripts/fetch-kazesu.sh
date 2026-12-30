#!/usr/bin/env bash
# KazeSU dipatok ke satu commit: patches/kazesu/*.patch hanya cocok untuk commit ini.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
KAZESU_COMMIT=6b9209f5d76b38c5f91ac28fa151c9736ec0da09
# Tanpa --depth: KazeSU menghitung commit untuk version code.
[ -e KazeSU/.git ] || git clone https://github.com/KazeSU/KazeSU KazeSU
git -C KazeSU fetch -q origin
git -C KazeSU checkout -q -f "$KAZESU_COMMIT"
git -C KazeSU clean -qfdx
for p in patches/kazesu/*.patch; do git -C KazeSU apply --whitespace=nowarn "../$p"; done

# NoMount, dipatok ke satu commit.
NOMOUNT_COMMIT=cd1cc931bafe07aafa42a5836fcaef0175a9d05a
[ -e NoMount/.git ] || git clone https://github.com/maxsteeel/nomount NoMount
git -C NoMount fetch -q origin
git -C NoMount checkout -q -f "$NOMOUNT_COMMIT"
test -d NoMount/kernel/src

# Baseband-guard, dipatok ke satu commit.
BBG_COMMIT=48d9fdea643bcb41d204541400e9d8656b97a54f
[ -e Baseband-guard/.git ] || git clone https://github.com/vc-teahouse/Baseband-guard Baseband-guard
git -C Baseband-guard fetch -q origin
git -C Baseband-guard checkout -q -f "$BBG_COMMIT"
