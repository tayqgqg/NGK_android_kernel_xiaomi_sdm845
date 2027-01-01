### AnyKernel3 Ramdisk Script
properties() { '
kernel.string=Ibuprofen 4.9.394 for beryllium
do.devicecheck=1
device.name1=beryllium
'; }

BLOCK=/dev/block/bootdevice/by-name/boot;
IS_SLOT_DEVICE=0;
. tools/ak3-core.sh;

ui_print "--------------------------------------------------------"
ui_print " Ibuprofen Kernel 4.9.394 (basis NGK)"
ui_print " by Ibuprofen __BUILD_DATE__"
ui_print " Device $(getprop ro.product.device)"
ui_print " Variant $(echo __VARIANT__ | tr a-z A-Z)"
ui_print "--------------------------------------------------------"
ui_print " SBalance       penyeimbang IRQ"
ui_print " Thermal        kapasitas CPU ikut throttle"
ui_print " MGLRU          reclaim memori multi-gen"
ui_print " ThinLTO        Neutron Clang"
ui_print " UClamp         boost dan limit CPU"
ui_print " Boost          input dan devfreq boost"
ui_print " BBR + FQ       default jaringan"
ui_print " WireGuard      VPN bawaan"
ui_print " PS5 HID        stik DualSense"
ui_print " KazeSU         root manager kernel"
ui_print " SUSFS          menyembunyikan root"
ui_print " NoMount        sembunyikan mount modul"
ui_print " VPNHide        sembunyikan VPN per app"
ui_print " BBG            baseband guard"
ui_print " ReKernel       netlink tombstone"
ui_print " Maple          penjadwal I/O"
ui_print " DynFsync       kontrol fsync"
ui_print " WL Blocker     blokir wakelock"
ui_print " Filesystem     F2FS, EROFS, exFAT, IncFS"
ui_print "--------------------------------------------------------"

dump_boot;
write_boot;
