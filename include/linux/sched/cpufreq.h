#ifndef _LINUX_SCHED_CPUFREQ_SHIM_H
#define _LINUX_SCHED_CPUFREQ_SHIM_H
#include <linux/sched.h>

struct cpufreq_policy;

/* Exported helpers for external cpufreq governors (Reflex) */
unsigned long cpufreq_get_capacity_ref_freq(struct cpufreq_policy *policy);
void cpufreq_get_effective_util(int cpu, unsigned long boost,
				unsigned long *out_util,
				unsigned long *out_bw_min,
				unsigned long *out_bw_max);
bool cpufreq_cpu_dl_bw_exceeded(int cpu, unsigned long bw_min);
u64 cpufreq_pelt_decay(u64 val, u64 delta_ns);

/* Needed by the Energy Model (include/linux/energy_model.h). */
static inline unsigned long map_util_freq(unsigned long util,
					  unsigned long freq, unsigned long cap)
{
	return (freq + (freq >> 2)) * util / cap;
}

static inline unsigned long map_util_perf(unsigned long util)
{
	return util + (util >> 2);
}
#endif
