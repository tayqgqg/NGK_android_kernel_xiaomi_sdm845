set -e
bash "$(dirname "$0")/bpf-tahap2.sh"
# stackmap dan inode: pakai milik NGK (tanpa API tracing/mount baru)
git checkout -q HEAD -- kernel/bpf/stackmap.c kernel/bpf/inode.c
python3 - <<'PY'
def sub(p, old, new, n=1):
    s=open(p).read(); assert old in s, p+': '+old
    open(p,'w').write(s.replace(old,new,n))
def before_end(p, text):
    s=open(p).read(); i=s.rindex('#endif'); open(p,'w').write(s[:i]+text+s[i:])
def after_includes(p, marker, text):
    sub(p, marker, text+marker)
# XDP redirect tidak didukung: map-nya tetap bisa dibuat (array/hash biasa)
T='include/linux/bpf_types.h'
for old,new in (('dev_map_ops','array_map_ops'),('dev_map_hash_ops','htab_map_ops'),
                ('cpu_map_ops','array_map_ops'),('reuseport_array_ops','array_map_ops')):
    sub(T, ', %s)'%old, ', %s)'%new)
M='kernel/bpf/Makefile'
s=open(M).read()
for o in ('devmap.o','cpumap.o','reuseport_array.o'):
    s='\n'.join(l for l in s.split('\n') if not (l.startswith('obj-') and l.rstrip().endswith(o)))
open(M,'w').write(s)
before_end('include/linux/build_bug.h','#ifndef static_assert\n#define static_assert(expr, ...) _Static_assert(expr, #expr)\n#endif\n')
before_end('include/linux/bpf-compat.h','''struct bpf_flow_keys;
struct sk_buff;
struct bpf_flow_dissector {
	struct bpf_flow_keys *flow_keys;
	const struct sk_buff *skb;
	void *data;
	void *data_end;
};
''')
N='kernel/bpf/net_namespace.c'
sub(N,'static int link_index(','''/* flow dissector BPF tidak didukung */
#define flow_dissector_bpf_prog_attach_check(net, prog) (-EOPNOTSUPP)
static int link_index(''')
sub(N,'.pre_exit =','.exit =')
sub('kernel/bpf/syscall.c','#define IS_FD_ARRAY','#define bpf_xdp_link_attach(attr, prog) (-EOPNOTSUPP)\n#define IS_FD_ARRAY')
sub('kernel/bpf/trampoline.c','/* dummy _ops.','''/* shim NGK: fentry/fexit dan prog sleepable tidak didukung */
#define call_rcu_tasks_trace(head, fn) call_rcu(head, fn)
#define rcu_read_lock_trace() rcu_read_lock()
#define rcu_read_unlock_trace() rcu_read_unlock()
#define register_ftrace_direct(ip, addr) (-ENOTSUPP)
#define unregister_ftrace_direct(ip, addr) (-ENOTSUPP)
#define modify_ftrace_direct(ip, old, new) (-ENOTSUPP)
#define perf_event_ksymbol(type, addr, len, unreg, sym) do { } while (0)
#define PERF_RECORD_KSYMBOL_TYPE_BPF 1
/* dummy _ops.''')
S='kernel/bpf/stackmap.c'
sub(S,'\tsmap->map.pages = round_up(cost, PAGE_SIZE) >> PAGE_SHIFT;\n','')
sub(S,'bpf_map_precharge_memlock(smap->map.pages)','bpf_map_charge_init(&smap->map.memory, cost)')
I='kernel/bpf/inode.c'
sub(I,'raw = bpf_prog_inc(raw);','bpf_prog_inc(raw);')
sub(I,'raw = bpf_map_inc(raw, true);','bpf_map_inc_with_uref(raw);')
sub(I,'return bpf_prog_inc(prog);','bpf_prog_inc(prog);\n\treturn prog;')
PY
