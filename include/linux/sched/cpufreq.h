#ifndef _LINUX_SCHED_CPUFREQ_SHIM_H
#define _LINUX_SCHED_CPUFREQ_SHIM_H
#include <linux/sched.h>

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
