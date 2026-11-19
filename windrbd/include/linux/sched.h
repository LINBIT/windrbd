#ifndef __SCHED_H__
#define __SCHED_H__

#include <linux/types.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <asm/current.h>
#include <asm/signal.h>

#define TASK_COMM_LEN 32

struct task_struct {
	/* TODO: use this in schedule(), schedule_timeout(), ... */
	unsigned int __state;

	struct list_head list;

	pid_t pid;
	PKTHREAD windows_thread;

	int (*threadfn)(void*);
	void *data;

		/* Signal handling. TODO: the has_sig_event should
		 * go away one day.
		 */
	KEVENT sig_event;
	BOOLEAN has_sig_event;
	int sig; 
	KEVENT start_event;

		/* Set by prepare_to_wait: a followup call to
		 * schedule() will wait on that wait queue entry.
		 */
	struct wait_queue_head *wait_queue;
	struct wait_queue_entry *wait_queue_entry;

		/* Set to TASK_INTERRUPTIBLE if schedule should also
		 * wait for signals.
		 */
	int interruptible;

	int thread_started:1;
	int is_zombie:1;
	int is_root:1;
	int in_rcu:1;

	const char *rcu_file;
	int rcu_line;
	const char *rcu_func;

	atomic_t rcu_recursion_depth;

	spinlock_t thread_started_lock;

		/* TODO: needed? */
	struct blk_plug *plug;
	sigset_t blocked;

	char comm[TASK_COMM_LEN];
};

static inline pid_t task_pid_nr(struct task_struct *tsk)
{
	return tsk->pid;
}

static inline char *get_task_comm(char *buf, struct task_struct *task)
{
	/* Linux has here a build bug on sizeof(buf) != TASK_COMM_LEN .. */
	strncpy(buf, task->comm, TASK_COMM_LEN);
	return buf;
}

static inline bool need_resched(void)
{
    return false;
}

struct sched_param {
	int sched_priority;
};

#define SCHED_RR 42

static inline int sched_setscheduler(struct task_struct *p, int policy,
	                       const struct sched_param *param)
{
	/* TODO: at least test for SCHED_RR here ... */
    (void)policy;
    (void)param;

    KeSetPriorityThread(p->windows_thread, LOW_REALTIME_PRIORITY);
    return 0;
}

static inline int sched_set_fifo_low(struct task_struct *p)
{
    KeSetPriorityThread(p->windows_thread, LOW_REALTIME_PRIORITY);

    return 0;
}

#define MAX_SCHEDULE_TIMEOUT ((LONG_PTR)(~0UL>>1))

#define TASK_INTERRUPTIBLE	1
#define TASK_UNINTERRUPTIBLE	2

#define cond_resched() do { } while (0);

/*
 * set_current_state() includes a barrier so that the write of current->__state
 * is correctly serialised wrt the caller's subsequent test of whether to
 * actually sleep:
 *
 *   for (;;) {
 *	set_current_state(TASK_UNINTERRUPTIBLE);
 *	if (CONDITION)
 *	   break;
 *
 *	schedule();
 *   }
 *   __set_current_state(TASK_RUNNING);
 *
 * If the caller does not need such serialisation (because, for instance, the
 * CONDITION test and condition change and wakeup are under the same lock) then
 * use __set_current_state().
 *
 * The above is typically ordered against the wakeup, which does:
 *
 *   CONDITION = 1;
 *   wake_up_state(p, TASK_UNINTERRUPTIBLE);
 *
 * where wake_up_state()/try_to_wake_up() executes a full memory barrier before
 * accessing p->__state.
 *
 * Wakeup will do: if (@state & p->__state) p->__state = TASK_RUNNING, that is,
 * once it observes the TASK_UNINTERRUPTIBLE store the waking CPU can issue a
 * TASK_RUNNING store which can collide with __set_current_state(TASK_RUNNING).
 *
 * However, with slightly different timing the wakeup TASK_RUNNING store can
 * also collide with the TASK_UNINTERRUPTIBLE store. Losing that store is not
 * a problem either because that will result in one extra go around the loop
 * and our @cond test will save the day.
 *
 * Also see the comments of try_to_wake_up().
 */
#define __set_current_state(state_value)				\
	do {								\
		WRITE_ONCE(current->__state, (state_value));		\
	} while (0)

#define set_current_state(state_value)					\
	do {								\
		smp_store_mb(current->__state, (state_value));		\
	} while (0)


#endif
