set -e
A=8cad244cc9ed62d78c44f372fffa23214670d468
git fetch -q --depth 1 https://github.com/Kyooyoukiee/kernel_419_xiaomi_beryllium $A
{ git ls-tree -r --name-only $A -- kernel/bpf include/linux net/bpf include/uapi/linux | grep -E '^(kernel/bpf|net/bpf)/|/(bpf|btf)[^/]*\.h$|^include/linux/(filter|skmsg)\.h$'
  printf '%s\n' net/core/filter.c include/linux/capability.h include/uapi/linux/capability.h security/selinux/include/classmap.h \
    include/linux/sockptr.h include/linux/rcupdate_trace.h include/linux/fs_context.h include/linux/fs_parser.h include/net/netns/bpf.h include/linux/tnum.h include/net/ipv6_stubs.h include/net/bpf_sk_storage.h include/linux/usermode_driver.h; } > /tmp/bpf-files
git checkout -q $A -- $(cat /tmp/bpf-files)
python3 - <<'PY'
def edit(p, old, new):
    s=open(p).read()
    assert old in s, p+': '+old
    open(p,'w').write(s.replace(old,new,1))
edit('include/net/net_namespace.h','struct net {\n','#include <net/netns/bpf.h>\nstruct bpf_prog;\nstruct net {\n\tstruct netns_bpf\tbpf;\n')
edit('include/linux/filter.h','#include <linux/cryptohash.h>\n','#include <linux/cryptohash.h>\n#include <linux/bpf-compat.h>\n')
open('include/linux/bpf-compat.h','w').write('''/* shim NGK untuk BPF AKEDORE */
#ifndef _LINUX_BPF_COMPAT_H
#define _LINUX_BPF_COMPAT_H
#include <linux/kernel.h>
#include <linux/preempt.h>
#include <crypto/sha.h>
#ifndef cant_migrate
#define cant_migrate() do { } while (0)
#endif
static inline void set_vm_flush_reset_perms(void *addr) { }
#endif
''')
PY
