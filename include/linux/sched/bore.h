/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SCHED_BORE_H
#define _LINUX_SCHED_BORE_H

#include <linux/sched.h>
#include <linux/sched/cputime.h>

#define SCHED_BORE_VERSION "5.9.6"

#ifdef CONFIG_SCHED_BORE
extern u8   __read_mostly sched_bore;
extern u8   __read_mostly sched_burst_exclude_kthreads;
extern u8   __read_mostly sched_burst_smoothness_long;
extern u8   __read_mostly sched_burst_smoothness_short;
extern u8   __read_mostly sched_burst_fork_atavistic;
extern u8   __read_mostly sched_burst_parity_threshold;
extern u8   __read_mostly sched_burst_penalty_offset;
extern uint __read_mostly sched_burst_penalty_scale;
extern uint __read_mostly sched_burst_cache_stop_count;
extern uint __read_mostly sched_burst_cache_lifetime;
extern uint __read_mostly sched_deadline_boost_mask;
extern uint __read_mostly sched_credit_cap_us;

/* Sleep credit (from BORE 7.0.0): wake sleepers with an earlier deadline */
extern void bore_note_sleep(struct sched_entity *se, u64 now);
extern u64  bore_credit_ns(struct sched_entity *se, u64 now);

extern void update_burst_score(struct sched_entity *se);
extern void update_burst_penalty(struct sched_entity *se);

extern void restart_burst(struct sched_entity *se);
extern void restart_burst_rescale_deadline(struct sched_entity *se);

extern int sched_bore_update_handler(struct ctl_table *table, int write,
	void __user *buffer, size_t *lenp, loff_t *ppos);

extern void sched_clone_bore(
	struct task_struct *p, struct task_struct *parent, u64 clone_flags, u64 now);

extern int sched_bore_alloc_cache(struct task_struct *p);
extern void sched_bore_free_cache(struct task_struct *p);

extern void reset_task_bore(struct task_struct *p);
extern void sched_bore_init(void);
#endif // CONFIG_SCHED_BORE

/*
 * fair.c defines reweight_entity() non-static for BORE; declare it for
 * BORE-off builds too, so it always has a prototype (-Wmissing-prototypes).
 */
extern void reweight_entity(
	struct cfs_rq *cfs_rq, struct sched_entity *se, unsigned long weight);
#endif // _LINUX_SCHED_BORE_H
