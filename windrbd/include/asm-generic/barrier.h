#ifndef __ASM_GENERIC_BARRIER_H
#define __ASM_GENERIC_BARRIER_H

#include <linux/bitops.h>

extern void flush_all_cpu_caches(void);

#define smp_mb() flush_all_cpu_caches()
#define smp_rmb() flush_all_cpu_caches()
#define smp_wmb() flush_all_cpu_caches()
#define smp_mb__after_atomic() flush_all_cpu_caches()

#define smp_store_release(p, v)					\
do {									\
	barrier();							\
	WRITE_ONCE(*p, v);						\
} while (0)

#define smp_load_acquire(p)						\
({									\
	typeof(*p) ___p1 = READ_ONCE(*p);				\
	barrier();							\
	___p1;								\
})

#endif
