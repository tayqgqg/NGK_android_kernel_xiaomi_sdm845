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
