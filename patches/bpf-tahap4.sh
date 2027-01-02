set -e
bash "$(dirname "$0")/bpf-tahap3.sh"
python3 - <<'PY'
import re, subprocess
def rd(p): return open(p).read()
def wr(p,s): open(p,'w').write(s)
def sub(p,old,new,n=1):
    s=rd(p); assert old in s, p+': '+old; wr(p,s.replace(old,new) if n==0 else s.replace(old,new,n))
def rsub(p,pat,new):
    s,c=re.subn(pat,lambda m:new,rd(p),count=1,flags=re.S); assert c, p+': '+pat; wr(p,s)
def before_end(p,t):
    s=rd(p); i=s.rindex('#endif'); wr(p,s[:i]+t+s[i:])
F='net/core/filter.c'
ngk=subprocess.check_output(['git','show','HEAD:'+F]).decode()

wr('include/net/ipv6_stubs.h','#ifndef _IPV6_STUBS_H\n#define _IPV6_STUBS_H\n#include <net/addrconf.h>\n#endif\n')
before_end('include/linux/skbuff.h','''static inline void __skb_reset_checksum_unnecessary(struct sk_buff *skb)
{
	if (skb->ip_summed == CHECKSUM_UNNECESSARY) {
		skb->ip_summed = CHECKSUM_NONE;
		skb->csum_level = 0;
	}
}
static inline void skb_unset_mac_header(struct sk_buff *skb)
{
	skb->mac_header = (typeof(skb->mac_header))~0U;
}
''')
# sk_protocol/sk_type bukan bitfield lagi (verifier BPF butuh offsetof)
rsub('include/net/sock.h',r'unsigned int\t\tsk_padding : 1,.*?sk_type      : 16;',
 'u8\t\t\tsk_padding : 1,\n\t\t\t\tsk_kern_sock : 1,\n\t\t\t\tsk_no_check_tx : 1,\n\t\t\t\tsk_no_check_rx : 1,\n\t\t\t\tsk_userlocks : 4;\n\tu8\t\t\tsk_protocol;\n\tu16\t\t\tsk_type;')
before_end('include/net/sock.h','''static inline bool sk_is_refcounted(struct sock *sk)
{
	return !sk_fullsock(sk) || !sock_flag(sk, SOCK_RCU_FREE);
}
''')

compat='''
#include <net/arp.h>
#include <net/ndisc.h>
#include <linux/sock_diag.h>
/* ===== compat NGK untuk filter.c AKEDORE ===== */
static struct neighbour *ip_neigh_gw4(struct net_device *dev, __be32 daddr)
{
	struct neighbour *n = __ipv4_neigh_lookup_noref(dev, (__force u32)daddr);

	return n ? n : __neigh_create(&arp_tbl, &daddr, dev, false);
}
#if IS_ENABLED(CONFIG_IPV6)
static struct neighbour *ip_neigh_gw6(struct net_device *dev, const void *addr)
{
	struct neighbour *n = __ipv6_neigh_lookup_noref(dev, addr);

	return n ? n : __neigh_create(&nd_tbl, addr, dev, false);
}
#else
#define ip_neigh_gw6(dev, addr) ERR_PTR(-EAFNOSUPPORT)
#endif
static void bpf_sock_pfree(struct sk_buff *skb)
{
	sock_gen_put(skb->sk);
}
#define sock_pfree bpf_sock_pfree
static void ngk_valbool_flag(struct sock *sk, int bit, int valbool)
{
	if (valbool)
		sock_set_flag(sk, bit);
	else
		sock_reset_flag(sk, bit);
}
#define sock_valbool_flag ngk_valbool_flag
static int sock_bindtoindex(struct sock *sk, int ifindex, bool lock)
{
	if (sk->sk_bound_dev_if && !ns_capable(sock_net(sk)->user_ns, CAP_NET_RAW))
		return -EPERM;
	if (ifindex < 0)
		return -EINVAL;
	sk->sk_bound_dev_if = ifindex;
	sk_dst_reset(sk);
	return 0;
}
static int tcp_sock_set_keepidle_locked(struct sock *sk, int val)
{
	struct tcp_sock *tp = tcp_sk(sk);

	if (val < 1 || val > MAX_TCP_KEEPIDLE)
		return -EINVAL;
	tp->keepalive_time = val * HZ;
	if (sock_flag(sk, SOCK_KEEPOPEN) &&
	    !((1 << sk->sk_state) & (TCPF_CLOSE | TCPF_LISTEN))) {
		u32 elapsed = keepalive_time_elapsed(tp);

		elapsed = tp->keepalive_time > elapsed ?
			  tp->keepalive_time - elapsed : 0;
		inet_csk_reset_keepalive_timer(sk, elapsed);
	}
	return 0;
}
/* tidak ada AF_XDP, kTLS RX, dan helper syncookie */
#define __xsk_map_redirect(fwd, xdp) (-EOPNOTSUPP)
#define __xsk_map_flush() do { } while (0)
#define __xsk_map_lookup_elem(map, key) NULL
#define tls_sw_has_ctx_rx(sk) false
#define tcp_v4_get_syncookie(sk, iph, th, cookie) 0
#define tcp_v6_get_syncookie(sk, iph, th, cookie) 0
struct sk_skb_cb {
	unsigned char data[20];
};
'''
s=rd(F); i=s.index('\n/**\n *\tsk_filter_trim_cap'); wr(F,s[:i]+compat+s[i:])

# VLAN present: pakai encoding NGK (bit 12 di vlan_tci)
for dst,src in (('dst_reg','src_reg'),('si->dst_reg','si->src_reg')):
    rsub(F,r'\t\t\*insn\+\+ = BPF_LDX_MEM\(BPF_B, '+re.escape(dst)+', '+re.escape(src)+r',\s*PKT_VLAN_PRESENT_OFFSET\(\)\);.*?BPF_AND, '+re.escape(dst)+r', 1\);\n',
     '\t\t*insn++ = BPF_LDX_MEM(BPF_H, %s, %s,\n\t\t\t\t      offsetof(struct sk_buff, vlan_tci));\n\t\t*insn++ = BPF_ALU32_IMM(BPF_RSH, %s, 12);\n\t\t*insn++ = BPF_ALU32_IMM(BPF_AND, %s, 1);\n'%(dst,src,dst,dst))
sub(F,'to, is_pseudo, is_ipv6);','to, is_pseudo);')
sub(F,'neigh_output(neigh, skb, false)','neigh_output(neigh, skb)')
sub(F,'neigh_output(neigh, skb, is_v6gw)','neigh_output(neigh, skb)')
sub(F,'neigh = ip_neigh_for_gw(rt, skb, &is_v6gw);','neigh = ip_neigh_gw4(dev, rt_nexthop(rt, ip_hdr(skb)->daddr));')
# redirect ke peer veth tidak ada
rsub(F,r'\tif \(flags & BPF_F_PEER\) \{\n\t\tconst struct net_device_ops.*?net_eq\(net, dev_net\(dev\)\)\)\)\n\t\t\tgoto out_drop;\n.*?\n\t\}\n',
 '\tif (flags & BPF_F_PEER)\n\t\tgoto out_drop;\n')
# XDP: tail hanya boleh diperkecil
sub(F,'void *data_hard_end = xdp_data_hard_end(xdp); /* use xdp->frame_sz */','void *data_hard_end = xdp->data_end; /* tanpa frame_sz */')
rsub(F,r'\t/\* ALL drivers MUST init xdp->frame_sz.*?return -EINVAL;\n\t\}\n\n','')
sub(F,'__sock_gen_cookie(','sock_gen_cookie(',0)
sub(F,'atomic64_read(&net->net_cookie)','atomic64_read(&((struct net *)net)->cookie_gen)')
sub(F,'tcp_set_congestion_control(sk, name, false, true);','tcp_set_congestion_control(sk, name, false, false, true);')
sub(F,'inet_csk(sk)->icsk_delack_max = timeout;','ret = -EINVAL;')
sub(F,'inet_csk(sk)->icsk_rto_min = timeout;','ret = -EINVAL;')
# saved_syn NGK: u32 panjang diikuti data
sub(F,'optlen > tcp_saved_syn_len(tp->saved_syn))','optlen > tp->saved_syn[0])')
sub(F,'memcpy(optval, tp->saved_syn->data, optlen);','memcpy(optval, tp->saved_syn + 1, optlen);')
rsub(F,r'\t\tstruct sock \*sk = bpf_sock->sk;\n\t\tstruct saved_syn \*saved_syn;\n.*?(?=\n\t\}\n\n\t\*start = hdr_start)','\t\treturn -ENOENT;')
# bind dan FIB lookup: pakai milik NGK
def block(s,a,b):
    i=s.index(a); return s[i:s.index(b,i)]
s=rd(F)
for a,b in (('BPF_CALL_3(bpf_bind,','static const struct bpf_func_proto bpf_bind_proto'),
            ('static int bpf_ipv4_fib_lookup(','#endif\n\n#if IS_ENABLED(CONFIG_IPV6)\nstatic int bpf_ipv6'),
            ('static int bpf_ipv6_fib_lookup(','#endif\n\nBPF_CALL_4(bpf_xdp_fib_lookup')):
    s=s.replace(block(s,a,b),block(ngk,a,b))
wr(F,s)
sub(F,'sk = ipv6_bpf_stub->udp6_lib_lookup(net,','sk = __udp6_lib_lookup(net,')
rsub(F,r'\t\t\*insn\+\+ = BPF_LDX_MEM\(BPF_FIELD_SIZEOF\(struct xdp_buff, txq\),.*?offsetof\(struct net_device, ifindex\)\);\n',
 '\t\t*insn++ = BPF_MOV32_IMM(si->dst_reg, 0);\n')
PY

# ---- cgroup, socket, dan pemanggil lain ----
git checkout -q 8cad244cc9ed62d78c44f372fffa23214670d468 -- include/trace/events/bpf_test_run.h
python3 - <<'PY'
import re
def rd(p): return open(p).read()
def wr(p,s): open(p,'w').write(s)
def sub(p,old,new,n=1):
    s=rd(p); assert old in s, p+': '+old; wr(p,s.replace(old,new) if n==0 else s.replace(old,new,n))
C='kernel/cgroup/cgroup.c'
s=rd(C); i=s.index('#ifdef CONFIG_CGROUP_BPF\nint cgroup_bpf_attach('); j=s.index('int cgroup_bpf_query(',i)
s=s[:i]+"""#ifdef CONFIG_CGROUP_BPF
int cgroup_bpf_attach(struct cgroup *cgrp,
		      struct bpf_prog *prog, struct bpf_prog *replace_prog,
		      struct bpf_cgroup_link *link,
		      enum bpf_attach_type type, u32 flags)
{
	int ret;

	mutex_lock(&cgroup_mutex);
	ret = __cgroup_bpf_attach(cgrp, prog, replace_prog, link, type, flags);
	mutex_unlock(&cgroup_mutex);
	return ret;
}
int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,
		      enum bpf_attach_type type)
{
	int ret;

	mutex_lock(&cgroup_mutex);
	ret = __cgroup_bpf_detach(cgrp, prog, NULL, type);
	mutex_unlock(&cgroup_mutex);
	return ret;
}
"""+s[j:]
wr(C,s)
# siklus hidup: offline saat rmdir, bukan put saat css dibebaskan
sub(C,'\t\tcgroup_bpf_put(cgrp);\n\t}\n\n\tmutex_unlock(&cgroup_mutex);','\t}\n\n\tmutex_unlock(&cgroup_mutex);')
sub(C,'\tcgroup1_check_for_release(parent);\n\n\t/* put the base reference */','\tcgroup1_check_for_release(parent);\n\n\tcgroup_bpf_offline(cgrp);\n\n\t/* put the base reference */')
# socket ikut memegang referensi BPF cgroup
sub(C,'\t\t\tskcd->val = (unsigned long)cset->dfl_cgrp;\n','\t\t\tskcd->val = (unsigned long)cset->dfl_cgrp;\n\t\t\tcgroup_bpf_get(cset->dfl_cgrp);\n')
sub(C,'\t\tcgroup_get(sock_cgroup_ptr(skcd));\n','\t\tcgroup_get(sock_cgroup_ptr(skcd));\n\t\tcgroup_bpf_get(sock_cgroup_ptr(skcd));\n')
sub(C,'\tcgroup_put(sock_cgroup_ptr(skcd));\n}','\tcgroup_bpf_put(sock_cgroup_ptr(skcd));\n\tcgroup_put(sock_cgroup_ptr(skcd));\n}')

sub('net/core/sock.c','sk_get_filter(sk, (struct sock_filter __user *)optval, len);','sk_get_filter(sk, USER_SOCKPTR(optval), len);')
for p,v in (('net/ipv4/af_inet.c','4'),('net/ipv6/af_inet6.c','6')):
    s=rd(p)
    pat=r'\terr = BPF_CGROUP_RUN_PROG_INET%s_BIND\(sk, (\w+)\);\n'%v
    m=re.search(pat,s); assert m,p
    new=('\t{\n\t\tu32 bind_flags = 0;\n\n\t\tlock_sock(sk);\n'
         '\t\terr = BPF_CGROUP_RUN_PROG_INET_BIND(sk, %s,\n\t\t\t\t\t\t    BPF_CGROUP_INET%s_BIND,\n\t\t\t\t\t\t    &bind_flags);\n'
         '\t\trelease_sock(sk);\n\t}\n')%(m.group(1),v)
    wr(p,s[:m.start()]+new+s[m.end():])
# label "fallthrough" bentrok dengan makro
p='net/sctp/sm_make_chunk.c'
wr(p,re.sub(r'\bfallthrough(?=:|;)','fall_through_label',rd(p)))
PY

# ---- sisa: offload, perf, test_run ----
python3 - <<'PY'
def sub(p,old,new,n=1):
    s=open(p).read(); assert old in s, p+': '+old; open(p,'w').write(s.replace(old,new) if n==0 else s.replace(old,new,n))
for f in ('prog','map'):
    sub('kernel/bpf/offload.c','res = ns_get_path_cb(&ns_path, bpf_%s_offload_info_fill_ns, &args);'%f,
        'res = PTR_ERR_OR_ZERO(ns_get_path_cb(&ns_path, bpf_%s_offload_info_fill_ns, &args));'%f)
sub('kernel/events/core.c','struct bpf_prog *prog = bpf_prog_inc(parent_event->prog);\n\n\t\t\tif (IS_ERR(prog)) {\n\t\t\t\terr = PTR_ERR(prog);\n\t\t\t\tgoto err_ns;\n\t\t\t}\n',
    'struct bpf_prog *prog = parent_event->prog;\n\n\t\t\tbpf_prog_inc(prog);\n')
T='net/bpf/test_run.c'
sub(T,'\txdp.frame_sz = headroom + max_data_sz + tailroom;\n','')
sub(T,'\tif (prog->type != BPF_PROG_TYPE_FLOW_DISSECTOR)\n\t\treturn -EINVAL;\n','\t/* flow dissector BPF tidak didukung */\n\tif (prog)\n\t\treturn -EOPNOTSUPP;\n')
sub(T,'retval = bpf_flow_dissect(prog, &ctx, eth->h_proto, ETH_HLEN,\n\t\t\t\t\t  size, flags);','retval = 0;')
p='include/linux/bpf-cgroup.h'
s=open(p).read(); i=s.index('#define BPF_CGROUP_RUN_PROG_INET_BIND(')
open(p,'w').write(s[:i]+'#ifndef BIND_NO_CAP_NET_BIND_SERVICE\n#define BIND_NO_CAP_NET_BIND_SERVICE (1 << 3)\n#endif\n'+s[i:])
PY

# ---- link: stackmap NGK pakai nama ops baru ----
sed -i 's/\bstack_map_ops\b/stack_trace_map_ops/g' kernel/bpf/stackmap.c

# ---- link: fitur yang objeknya tidak dibangun ----
cat > kernel/bpf/ngk_stubs.c <<'C'
// SPDX-License-Identifier: GPL-2.0
/* devmap, cpumap, reuseport array, dan sockmap tidak didukung di NGK */
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/skmsg.h>
#include <net/sock_reuseport.h>

void __dev_flush(void) { }
void __cpu_map_flush(void) { }
struct bpf_cpu_map_entry *__cpu_map_lookup_elem(struct bpf_map *map, u32 key) { return NULL; }
struct bpf_dtab_netdev *__dev_map_lookup_elem(struct bpf_map *map, u32 key) { return NULL; }
struct bpf_dtab_netdev *__dev_map_hash_lookup_elem(struct bpf_map *map, u32 key) { return NULL; }
int cpu_map_enqueue(struct bpf_cpu_map_entry *rcpu, struct xdp_buff *xdp,
		    struct net_device *dev_rx) { return -EOPNOTSUPP; }
int dev_map_enqueue(struct bpf_dtab_netdev *dst, struct xdp_buff *xdp,
		    struct net_device *dev_rx) { return -EOPNOTSUPP; }
int dev_xdp_enqueue(struct net_device *dev, struct xdp_buff *xdp,
		    struct net_device *dev_rx) { return -EOPNOTSUPP; }
int dev_map_generic_redirect(struct bpf_dtab_netdev *dst, struct sk_buff *skb,
			     struct bpf_prog *xdp_prog) { return -EOPNOTSUPP; }
int bpf_fd_reuseport_array_lookup_elem(struct bpf_map *map, void *key,
				       void *value) { return -EOPNOTSUPP; }
int bpf_fd_reuseport_array_update_elem(struct bpf_map *map, void *key,
				       void *value, u64 map_flags) { return -EOPNOTSUPP; }
void bpf_sk_reuseport_detach(struct sock *sk) { }
int sock_map_get_from_fd(const union bpf_attr *attr, struct bpf_prog *prog) { return -EOPNOTSUPP; }
int sock_map_prog_detach(const union bpf_attr *attr, enum bpf_prog_type ptype) { return -EOPNOTSUPP; }
int sock_map_update_elem_sys(struct bpf_map *map, void *key, void *value,
			     u64 flags) { return -EOPNOTSUPP; }
C
echo 'obj-$(CONFIG_BPF_SYSCALL) += ngk_stubs.o' >> kernel/bpf/Makefile
python3 - <<'PY'
import re
p='include/linux/bpf_types.h'; s=open(p).read()
for old,new in (('sk_storage_map_ops','htab_map_ops'),('sock_map_ops','array_map_ops'),('sock_hash_ops','htab_map_ops')):
    assert ', %s)'%old in s, old; s=s.replace(', %s)'%old, ', %s)'%new)
for t in ('RAW_TRACEPOINT_WRITABLE, raw_tracepoint_writable','TRACING, tracing'):
    n=t.split(',')[0]; s,c=re.subn(r'BPF_PROG_TYPE_%s,\s*\w+,'%n,'BPF_PROG_TYPE_%s, raw_tracepoint,'%n,s); assert c,n
open(p,'w').write(s)
p='kernel/bpf/bpf_struct_ops_types.h'; s=open(p).read()
s,c=re.subn(r'BPF_STRUCT_OPS_TYPE\(tcp_congestion_ops\)\n','',s); assert c
open(p,'w').write(s)
PY

# pencatat log aktif lebih awal
sed -i 's/^core_initcall(msm_register_ramoops_device);/pure_initcall(msm_register_ramoops_device);/; s/^postcore_initcall(ramoops_init);/pure_initcall(ramoops_init);/' fs/pstore/ram.c
grep -q '^pure_initcall(ramoops_init);' fs/pstore/ram.c

# JIT BPF harus aktif (tanpa ini crash -524)
cat >> init/Kconfig <<'K'

config BPF_JIT_DEFAULT_ON
	def_bool y
	depends on BPF_JIT_ALWAYS_ON && HAVE_EBPF_JIT && BPF_JIT
K

# debug: jangan potong log netbpfload
sed -i 's/if (!(devkmsg_log \& DEVKMSG_LOG_MASK_ON)) {$/if (0) {/' kernel/printk/printk.c
grep -q 'if (0) {' kernel/printk/printk.c

git checkout -q 8cad244cc9ed62d78c44f372fffa23214670d468 -- net/core/bpf_sk_storage.c
python3 - <<'PY'
def sub(p,old,new):
    s=open(p).read(); assert old in s, p+': '+old; open(p,'w').write(s.replace(old,new,1))
sub('kernel/bpf/syscall.c','\tmap = find_and_alloc_map(attr);\n','\tif (attr->map_type == BPF_MAP_TYPE_DEVMAP ||\n\t    attr->map_type == BPF_MAP_TYPE_DEVMAP_HASH)\n\t\tattr->map_flags |= BPF_F_RDONLY_PROG;\n\n\tmap = find_and_alloc_map(attr);\n')
sub('include/linux/bpf_types.h','BPF_MAP_TYPE(BPF_MAP_TYPE_SK_STORAGE, htab_map_ops)','BPF_MAP_TYPE(BPF_MAP_TYPE_SK_STORAGE, sk_storage_map_ops)')
sub('include/net/sock.h','\tstruct rcu_head\t\tsk_rcu;\n','#ifdef CONFIG_BPF_SYSCALL\n\tstruct bpf_local_storage __rcu\t*sk_bpf_storage;\n#endif\n\tstruct rcu_head\t\tsk_rcu;\n')
p='net/core/sock.c'
sub(p,'#include <net/sock_reuseport.h>\n','#include <net/sock_reuseport.h>\n#include <net/bpf_sk_storage.h>\n')
sub(p,'\tif (atomic_read(&sk->sk_omem_alloc))','#ifdef CONFIG_BPF_SYSCALL\n\tbpf_sk_storage_free(sk);\n#endif\n\n\tif (atomic_read(&sk->sk_omem_alloc))')
sub(p,'RCU_INIT_POINTER(newsk->sk_reuseport_cb, NULL);\n','RCU_INIT_POINTER(newsk->sk_reuseport_cb, NULL);\n#ifdef CONFIG_BPF_SYSCALL\n\t\tRCU_INIT_POINTER(newsk->sk_bpf_storage, NULL);\n\t\tif (bpf_sk_storage_clone(sk, newsk)) {\n\t\t\tsk_free_unlock_clone(newsk);\n\t\t\tnewsk = NULL;\n\t\t\tgoto out;\n\t\t}\n#endif\n')
p='net/core/bpf_sk_storage.c'; s=open(p).read()
open(p,'w').write(s[:s.index('struct bpf_sk_storage_diag {')])
PY
echo 'obj-$(CONFIG_BPF_SYSCALL) += bpf_sk_storage.o' >> net/core/Makefile

# panic video: entri menu v4l2 bisa NULL
python3 - <<'PY'
p='drivers/media/v4l2-core/v4l2-ctrls.c'; s=open(p).read()
old="ctrl->qmenu[ptr.p_s32[idx]][0] == '\\0')"
assert old in s
open(p,'w').write(s.replace(old,"(!ctrl->qmenu[ptr.p_s32[idx]] ||\n\t\t     !ctrl->qmenu[ptr.p_s32[idx]][0]))",1))
PY



# DTB NGK butuh 520 dan 675 MHz
sed -i 's/F(596000000, P_CRC_DIV,  1, 0, 0),/F(520000000, P_CRC_DIV,  1, 0, 0),\n\t&/; s/F(710000000, P_CRC_DIV,  1, 0, 0),/F(675000000, P_CRC_DIV,  1, 0, 0),\n\t&/' drivers/clk/qcom/gpucc-sdm845.c

# DEBUG sementara: panic setelah 120 detik
cat >> kernel/panic.c <<'C'

#include <linux/workqueue.h>
static void ngk_dbg_panic(struct work_struct *w)
{
	panic_timeout = 5;
	panic("NGK debug: panic paksa");
}
static DECLARE_DELAYED_WORK(ngk_dbg_work, ngk_dbg_panic);
static int __init ngk_dbg_init(void)
{
	schedule_delayed_work(&ngk_dbg_work, 120 * HZ);
	return 0;
}
late_initcall(ngk_dbg_init);
C
