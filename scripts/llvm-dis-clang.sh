#!/bin/sh
# Pengganti llvm-dis: Neutron tidak menyertakannya, dan llvm-dis sistem terlalu
# lama untuk membaca bitcode-nya. Pakai: llvm-dis-clang.sh <clang> -o=- <berkas>
cc=$1
shift 2
exec "$cc" --target=aarch64-linux-gnu -Wno-override-module -x ir -S -emit-llvm "$1" -o -
