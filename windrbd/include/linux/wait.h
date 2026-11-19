#ifndef __WAIT_H__
#define __WAIT_H__

#include <linux/types.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/sched.h>

struct wait_queue_entry
{
	struct list_head entry;
	KEVENT windows_event;
};

struct wait_queue_head
{
	spinlock_t lock;
	struct list_head head;
};

typedef struct wait_queue_head wait_queue_head_t;

static inline void init_waitqueue_head(wait_queue_head_t *q)
{
	spin_lock_init(&q->lock);
	INIT_LIST_HEAD(&q->head);
};

#define DEFINE_WAIT(name) struct wait_queue_entry (name) = {	\
		.entry = LIST_HEAD_INIT((name).entry),		\
	};							\
	KeInitializeEvent(&(name).windows_event, SynchronizationEvent, FALSE);

void prepare_to_wait_debug(struct wait_queue_head *w, struct wait_queue_entry *e, int interruptible, const char *file, int line, const char *func);
void finish_wait_debug(struct wait_queue_head *w, struct wait_queue_entry *e, const char *file, int line, const char *func);

#define prepare_to_wait(w, e, i) prepare_to_wait_debug(w, e, i, __FILE__, __LINE__, __func__)
#define finish_wait(w, e) finish_wait_debug(w, e, __FILE__, __LINE__, __func__)

void schedule_debug(const char *file, int line, const char *func);
/* Returns -EINTR on signal else remaining time. */
LONG_PTR schedule_timeout_debug(LONG_PTR timeout, const char *file, int line, const char *func);
/* Returns -EINTR on signal else remaining time. Use only internally. */
/* TODO: better name for function */
LONG_PTR schedule_timeout_maybe_interrupted_debug(LONG_PTR timeout, const char *file, int line, const char *func);
LONG_PTR schedule_timeout_uninterruptible_debug(LONG_PTR timeout, const char *file, int line, const char *func);

LONG_PTR ll_schedule_debug(LONG_PTR timeout, int return_error, int interruptible, const char *file, int line, const char *func);

#define schedule() schedule_debug(__FILE__, __LINE__, __func__)
#define schedule_timeout_interruptible(timeout) schedule_timeout_debug((timeout), __FILE__, __LINE__, __func__)
/* TODO: honor the current->state field */
#define schedule_timeout(timeout) schedule_timeout_debug((timeout), __FILE__, __LINE__, __func__)
#define schedule_timeout_uninterruptible(timeout) schedule_timeout_uninterruptible_debug((timeout), __FILE__, __LINE__, __func__)

/* One macro for all cases of wait_event: if there is a bug it is
 * most likely in here ...
 */

#define ll_wait_event_macro(ret, wait_queue, condition, timeout, interruptible) \
do {									\
	LONG_PTR __timeout = timeout;					\
	DEFINE_WAIT(__wait);						\
	while (1) {							\
		prepare_to_wait(&wait_queue, &__wait, interruptible);	\
		if (condition) {					\
			if (__timeout == 0)				\
				__timeout = 1;				\
			break;						\
		}							\
									\
		__timeout = ll_schedule_debug(				\
			__timeout, 1, interruptible,			\
			__FILE__, __LINE__, __func__);			\
									\
		if (__timeout <= 0) 					\
			break;						\
									\
	}								\
	finish_wait(&wait_queue, &__wait);				\
	ret = __timeout;						\
} while (0);

/* TODO: those two should honor current->state */
#define wait_event(wait_queue, condition)				\
({									\
	int unused;							\
	ll_wait_event_macro(unused, wait_queue, condition,		\
		MAX_SCHEDULE_TIMEOUT, TASK_UNINTERRUPTIBLE);		\
	(void) unused;							\
})

#define wait_event_timeout(wait_queue, condition, timeout)		\
({									\
	int ret;							\
	ll_wait_event_macro(ret, wait_queue, condition,			\
		timeout, TASK_UNINTERRUPTIBLE);				\
	if (ret == -ETIMEDOUT) 						\
		ret = 0;						\
	ret;								\
})

#define wait_event_interruptible(wait_queue, condition)		\
({									\
	int ret;							\
	ll_wait_event_macro(ret, wait_queue, condition,			\
		MAX_SCHEDULE_TIMEOUT, TASK_INTERRUPTIBLE);		\
	if (ret > 0)							\
		ret = 0;						\
	ret;								\
})

#define wait_event_interruptible_timeout(wait_queue, condition, timeout) ({ \
	int ret;							\
	ll_wait_event_macro(ret, wait_queue, condition,			\
		timeout, TASK_INTERRUPTIBLE);				\
	if (ret == -ETIMEDOUT)						\
		ret = 0;						\
	ret;								\
})

void wake_up_debug(wait_queue_head_t *q, const char *file, int line, const char *func);
void wake_up_all_debug(wait_queue_head_t *q, const char *file, int line, const char *func);

#define wake_up(q) wake_up_debug(q, __FILE__, __LINE__, __func__)
#define wake_up_all(q) wake_up_all_debug(q, __FILE__, __LINE__, __func__)

void init_waitqueue(void);

/**
 * waitqueue_active -- locklessly test for waiters on the queue
 * @wq_head: the waitqueue to test for waiters
 *
 * returns true if the wait list is not empty
 *
 * NOTE: this function is lockless and requires care, incorrect usage _will_
 * lead to sporadic and non-obvious failure.
 *
 * Use either while holding wait_queue_head::lock or when used for wakeups
 * with an extra smp_mb() like::
 *
 *      CPU0 - waker                    CPU1 - waiter
 *
 *                                      for (;;) {
 *      @cond = true;                     prepare_to_wait(&wq_head, &wait, state);
 *      smp_mb();                         // smp_mb() from set_current_state()
 *      if (waitqueue_active(wq_head))         if (@cond)
 *        wake_up(wq_head);                      break;
 *                                        schedule();
 *                                      }
 *                                      finish_wait(&wq_head, &wait);
 *
 * Because without the explicit smp_mb() it's possible for the
 * waitqueue_active() load to get hoisted over the @cond store such that we'll
 * observe an empty wait list while the waiter might not observe @cond.
 *
 * Also note that this 'optimization' trades a spin_lock() for an smp_mb(),
 * which (when the lock is uncontended) are of roughly equal cost.
 */
static inline int waitqueue_active(struct wait_queue_head *wq_head)
{
	return !list_empty(&wq_head->head);
}

/**
 * wq_has_sleeper - check if there are any waiting processes
 * @wq_head: wait queue head
 *
 * Returns true if wq_head has waiting processes
 *
 * Please refer to the comment for waitqueue_active.
 */
static inline bool wq_has_sleeper(struct wait_queue_head *wq_head)
{
	/*
	 * We need to be sure we are in sync with the
	 * add_wait_queue modifications to the wait queue.
	 *
	 * This memory barrier should be paired with one on the
	 * waiting side.
	 */
	smp_mb();
	return waitqueue_active(wq_head);
}

#endif
