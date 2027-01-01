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
ui_print "--------------------------------------------------------"
ui_print " BORE           latensi penjadwal"
ui_print " CASS           penempatan task"
ui_print " Reflex         governor CPU"
ui_print " GPU OC         865, 843, 835, 710 MHz"
ui_print " GPU Undervolt  710 MHz"
ui_print " LMK            low memory killer"
ui_print " ZRAM           swap terkompresi"
ui_print " Zen, Anxiety   penjadwal I/O"
ui_print " KLapse         warna layar malam"
ui_print " OverlayFS      overlay modul"
ui_print " PELT 8ms       respons beban lebih cepat"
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

# Varian wajib dikonfirmasi: salah pilih bisa bootloop.
variant=dynamic
ui_print " Varian ROM: VolUp = ganti, VolDown = OK"
ui_print " Samakan dengan zip yang biasa Anda flash."
ui_print " Tidak ditekan 30 detik = batal, tidak di-flash."
ui_print " > $variant"
var_t=0
while :; do
  [ "$var_t" -lt 30 ] || abort "Varian tidak dipilih, flash dibatalkan"
  var_ev=$(timeout 1 getevent -l 2>/dev/null | grep -m1 -E 'KEY_VOLUME(UP|DOWN) +DOWN' || true)
  case "$var_ev" in
    *KEY_VOLUMEUP*)
      case $variant in dynamic) variant=nse ;; nse) variant=se ;; *) variant=dynamic ;; esac
      ui_print " > $variant"; var_t=0 ;;
    *KEY_VOLUMEDOWN*) break ;;
    *) var_t=$((var_t + 1)) ;;
  esac
done
ui_print " Varian $variant dipilih"
ui_print "--------------------------------------------------------"
sleep 1

# GPU: VolUp = ganti, VolDown = OK. Tanpa tombol 10 detik = pilihan tampil.
gpu=835
ui_print " GPU max: VolUp = ganti, VolDown = OK"
ui_print " 835 = bawaan NGK"
ui_print " 843/865 = overclock, bisa flicker/freeze"
ui_print " 710 = paling dingin"
ui_print " > ${gpu}MHz"
gpu_t=0
while [ "$gpu_t" -lt 10 ]; do
  gpu_ev=$(timeout 1 getevent -l 2>/dev/null | grep -m1 -E 'KEY_VOLUME(UP|DOWN) +DOWN' || true)
  case "$gpu_ev" in
    *KEY_VOLUMEUP*)
      case $gpu in 835) gpu=843 ;; 843) gpu=865 ;; 865) gpu=710 ;; *) gpu=835 ;; esac
      ui_print " > ${gpu}MHz"; gpu_t=0 ;;
    *KEY_VOLUMEDOWN*) break ;;
    *) gpu_t=$((gpu_t + 1)) ;;
  esac
done
ui_print " GPU ${gpu}MHz dipilih"
ui_print "--------------------------------------------------------"
cat kernel/Image.gz "dtb/$variant-$gpu" > Image.gz-dtb || abort "Gagal menyusun kernel"

# PocoOS menaruh app /product di /cust. Labelnya harus system_file,
# kalau tidak keyboard dan app bawaan hilang saat enforcing.
fix_cust() {
  local dev=/dev/block/bootdevice/by-name/cust real mnt="" own=0 err
  [ -e $dev ] || { ui_print " /cust: partisi tidak ada, dilewati"; return; }
  real=$(readlink -f $dev)
  # Recovery bisa saja sudah me-mount cust; pakai mount itu.
  mnt=$(awk -v a="$dev" -v b="$real" '$1==a || $1==b {print $2; exit}' /proc/mounts)
  blockdev --setrw $real 2>/dev/null
  if [ "$mnt" ]; then
    err=$(mount -o rw,remount $mnt 2>&1)
  else
    mnt=/tmp/fixcust
    mkdir -p $mnt
    own=1
    err=$(mount -t ext4 -o rw $real $mnt 2>&1)
  fi
  if [ $? != 0 ]; then
    ui_print " /cust: GAGAL mount, perbaiki manual setelah boot"
    ui_print " $err"
  elif [ ! -d $mnt/product/app ]; then
    ui_print " /cust: bukan PocoOS, dilewati"
  elif err=$(chcon -R -h u:object_r:system_file:s0 $mnt 2>&1); then
    ui_print " /cust: label SELinux diperbaiki"
  else
    ui_print " /cust: GAGAL ganti label, perbaiki manual setelah boot"
    ui_print " $err"
  fi
  if [ $own = 1 ]; then
    umount $mnt 2>/dev/null
    rmdir $mnt 2>/dev/null
  fi
}
fix_cust

dump_boot;
write_boot;
