import re, sys
P = 'arch/arm64/boot/dts/qcom/sdm845-xiaomi-common.dtsi'
v = sys.argv[1]
s = open(P).read()
m = re.search(r'\n\t\tfstab \{.*?\n\t\t\};', s, re.S)
assert m, 'fstab node not found'
block = m.group(0)
if v == 'dynamic':
    block = '\n\t\t/delete-node/ fstab;'
elif v == 'se':
    ext = ''.join('\n\t\t\t' + l for l in [
        'system_ext {',
        '\tcompatible = "android,system_ext";',
        '\tdev = "/dev/block/platform/soc/1d84000.ufshc/by-name/cust";',
        '\ttype = "ext4";',
        '\tmnt_flags = "ro,barrier=1,discard";',
        '\tfsmgr_flags = "wait";',
        '\tstatus = "ok";',
        '};'])
    block = block.replace('\n\t\t\tvendor {', ext + '\n\t\t\tvendor {', 1)
elif v != 'nse':
    sys.exit('unknown variant')
open(P, 'w').write(s[:m.start()] + block + s[m.end():])
