set -e
bash "$(dirname "$0")/bpf-tahap1.sh"
mkdir -p include/trace/hooks
cat > include/linux/objtool.h <<'H'
#ifndef _LINUX_OBJTOOL_H
#define _LINUX_OBJTOOL_H
#include <linux/frame.h>
#endif
H
cat > include/linux/pgtable.h <<'H'
#ifndef _LINUX_PGTABLE_H
#define _LINUX_PGTABLE_H
#include <asm/pgtable.h>
#endif
H
python3 - <<'PY'
import re
def edit(p, old, new):
    s=open(p).read()
    assert old in s, p+': '+old
    open(p,'w').write(s.replace(old,new,1))
def before_end(p, text):
    s=open(p).read(); i=s.rindex('#endif')
    open(p,'w').write(s[:i]+text+s[i:])
# hook vendor GKI tidak ada di NGK: jadikan kosong
names=set()
for f in ('trampoline','bpf_struct_ops','core','syscall'):
    names|=set(re.findall(r'\btrace_android_\w+', open('kernel/bpf/%s.c'%f).read()))
open('include/trace/hooks/memory.h','w').write(''.join('#define %s(...) do { } while (0)\n'%n for n in sorted(names)))
before_end('include/linux/compiler_types.h','#ifndef fallthrough\n#define fallthrough __attribute__((__fallthrough__))\n#endif\n')
before_end('include/linux/kernel.h','#ifndef U32_MIN\n#define U32_MIN ((u32)0)\n#endif\n')
before_end('include/linux/list.h','static inline int hlist_unhashed_lockless(const struct hlist_node *h)\n{\n\treturn !READ_ONCE(h->pprev);\n}\n')
before_end('include/linux/cgroup.h','''#ifdef CONFIG_CGROUPS
static inline u64 cgroup_id(struct cgroup *cgrp) { return cgrp->kn->id.id; }
#else
static inline u64 cgroup_id(struct cgroup *cgrp) { return 1; }
#endif
#ifdef CONFIG_CGROUP_BPF
static inline void cgroup_bpf_get(struct cgroup *cgrp) { percpu_ref_get(&cgrp->bpf.refcnt); }
static inline void cgroup_bpf_put(struct cgroup *cgrp) { percpu_ref_put(&cgrp->bpf.refcnt); }
#endif
''')
before_end('include/linux/uaccess.h','#define copy_from_kernel_nofault(d, s, n) probe_kernel_read(d, s, n)\n')
before_end('include/linux/security.h','/* NGK tidak punya lockdown LSM */\n#define LOCKDOWN_BPF_READ 0\nstatic inline int security_locked_down(int what) { return 0; }\n')
before_end('include/linux/proc_ns.h','extern bool ns_match(const struct ns_common *ns, dev_t dev, ino_t ino);\n')
edit('fs/nsfs.c','static int nsfs_show_path(','''bool ns_match(const struct ns_common *ns, dev_t dev, ino_t ino)
{
	return (ns->inum == ino) && (nsfs_mnt->mnt_sb->s_dev == dev);
}

static int nsfs_show_path(''')
PY
grep -ho '\btrace_android_\w*' kernel/bpf/syscall.c | sort -u | sed 's/.*/#define &(...) do { } while (0)/' > include/trace/hooks/syscall_check.h
# SHA1: NGK masih memakai nama API lama
sed -i 's/\bsha1_init(/sha_init(/;s/\bsha1_transform(/sha_transform(/;s/\bSHA1_DIGEST_WORDS\b/SHA_DIGEST_WORDS/g;s/\bSHA1_WORKSPACE_WORDS\b/SHA_WORKSPACE_WORDS/g;/EXPORT_TRACEPOINT_SYMBOL_GPL(xdp_bulk_tx)/d' kernel/bpf/core.c
# __vmalloc NGK masih minta argumen pgprot
perl -0pi -e 's/__vmalloc\(([^,()]+),\s*(gfp_flags|GFP_KERNEL[^();]*)\)/__vmalloc($1, $2, PAGE_KERNEL)/g' kernel/bpf/core.c
python3 - <<'PY'
p='kernel/bpf/syscall.c'; s=open(p).read()
j=s.index("#define IS_FD_ARRAY")
s=s[:j]+'''/* shim NGK: audit dan perf untuk BPF belum ada; prog sleepable tidak didukung */
#ifndef AUDIT_BPF
#define AUDIT_BPF 1334
#endif
#define call_rcu_tasks_trace(head, fn) call_rcu(head, fn)
#define perf_event_bpf_event(prog, type, flags) do { } while (0)
#define ktime_get_boottime_ns() ktime_get_boot_ns()
#define bpf_get_raw_tracepoint(n) bpf_find_raw_tracepoint(n)
#define bpf_put_raw_tracepoint(b) do { } while (0)
'''+s[j:]
open(p,'w').write(s)
PY
