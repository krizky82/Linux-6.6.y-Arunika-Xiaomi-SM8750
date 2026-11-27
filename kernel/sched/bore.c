/*
 *  Burst-Oriented Response Enhancer (BORE) CPU Scheduler
 *  Copyright (C) 2021-2024 Masahito Suzuki <firelzrd@gmail.com>
 */
#include <linux/cpuset.h>
#include <linux/sched/task.h>
#include <linux/sched/bore.h>
#include "sched.h"

#ifdef CONFIG_SCHED_BORE
/*
 * code002 BORE-kABI
 * -----------------
 * The child/group burst caches do not fit in sched_entity's kABI reserved
 * slots, so each task owns a separately allocated pair, pointed to by
 * se->burst_cache (android_kabi_reserved3).
 *   - dup_task_struct() clears the pointer copied from the parent,
 *   - copy_process() allocates a fresh pair via sched_bore_alloc_cache(),
 *   - free_task() releases it via sched_bore_free_cache() (after RCU, so
 *     lockless group_leader readers stay safe).
 * init_task uses a static pair.
 */
static struct sched_burst_cache init_task_burst_cache[2];

static inline struct sched_burst_cache *se_child_burst(struct sched_entity *se)
{return &((struct sched_burst_cache *)se->burst_cache)[0];}

static inline struct sched_burst_cache *se_group_burst(struct sched_entity *se)
{return &((struct sched_burst_cache *)se->burst_cache)[1];}

u8   __read_mostly sched_bore                   = 0;
u8   __read_mostly sched_burst_exclude_kthreads = 1;
u8   __read_mostly sched_burst_smoothness_long  = 1;
u8   __read_mostly sched_burst_smoothness_short = 0;
u8   __read_mostly sched_burst_fork_atavistic   = 2;
u8   __read_mostly sched_burst_parity_threshold = 2;
u8   __read_mostly sched_burst_penalty_offset   = 24;
uint __read_mostly sched_burst_penalty_scale    = 1280;
uint __read_mostly sched_burst_cache_stop_count = 64;
uint __read_mostly sched_burst_cache_lifetime   = 75000000;
uint __read_mostly sched_deadline_boost_mask    = ENQUEUE_INITIAL
                                                | ENQUEUE_WAKEUP;
uint __read_mostly sched_credit_cap_us          = 16000;	/* 0 = off */
static int __maybe_unused sixty_four     = 64;
static int __maybe_unused maxval_u8      = 255;
static int __maybe_unused maxval_12_bits = 4095;
static uint __maybe_unused credit_cap_max_us = 1000000;	/* 1 s */

#define MAX_BURST_PENALTY (39U <<2)

static inline u32 log2plus1_u64_u32f8(u64 v) {
	u32 integral = fls64(v);
	u8  fractional = v << (64 - integral) >> 55;
	return integral << 8 | fractional;
}

static inline u32 calc_burst_penalty(u64 burst_time) {
	u32 greed, tolerance, penalty, scaled_penalty;
	
	greed = log2plus1_u64_u32f8(burst_time);
	tolerance = sched_burst_penalty_offset << 8;
	penalty = max(0, (s32)(greed - tolerance));
	scaled_penalty = penalty * sched_burst_penalty_scale >> 16;

	return min(MAX_BURST_PENALTY, scaled_penalty);
}

static inline u64 __scale_slice(u64 delta, u8 score)
{return mul_u64_u32_shr(delta, sched_prio_to_wmult[score], 22);}

static inline u64 __unscale_slice(u64 delta, u8 score)
{return mul_u64_u32_shr(delta, sched_prio_to_weight[score], 10);}

static void reweight_task_by_prio(struct task_struct *p, int prio) {
	struct sched_entity *se = &p->se;
	unsigned long weight = scale_load(sched_prio_to_weight[prio]);

	reweight_entity(cfs_rq_of(se), se, weight);
	se->load.inv_weight = sched_prio_to_wmult[prio];
}

static inline u8 effective_prio(struct task_struct *p) {
	u8 prio = p->static_prio - MAX_RT_PRIO;
	if (likely(sched_bore))
		prio += p->se.burst.burst_score;
	return min(39, prio);
}

void update_burst_score(struct sched_entity *se) {
	if (!entity_is_task(se)) return;
	struct task_struct *p = task_of(se);
	u8 prev_prio = effective_prio(p);

	u8 burst_score = 0;
	if (!((p->flags & PF_KTHREAD) && likely(sched_burst_exclude_kthreads)))
		burst_score = se->burst.burst_penalty >> 2;
	se->burst.burst_score = burst_score;

	u8 new_prio = effective_prio(p);
	if (new_prio != prev_prio)
		reweight_task_by_prio(p, new_prio);
}

void update_burst_penalty(struct sched_entity *se) {
	se->burst.curr_burst_penalty = calc_burst_penalty(se->burst_time);
	se->burst.burst_penalty = max(se->burst.prev_burst_penalty, se->burst.curr_burst_penalty);
	update_burst_score(se);
}

static inline u32 binary_smooth(u32 new, u32 old) {
	int increment = new - old;
	return (0 <= increment)?
		old + ( increment >> (int)sched_burst_smoothness_long):
		old - (-increment >> (int)sched_burst_smoothness_short);
}

static void revolve_burst_penalty(struct sched_entity *se) {
	se->burst.prev_burst_penalty =
		binary_smooth(se->burst.curr_burst_penalty, se->burst.prev_burst_penalty);
	se->burst_time = 0;
	se->burst.curr_burst_penalty = 0;
}

inline void restart_burst(struct sched_entity *se) {
	revolve_burst_penalty(se);
	se->burst.burst_penalty = se->burst.prev_burst_penalty;
	update_burst_score(se);
}

void restart_burst_rescale_deadline(struct sched_entity *se) {
	s64 vscaled, wremain, vremain = se->deadline - se->vruntime;
	struct task_struct *p = task_of(se);
	u8 prev_prio = effective_prio(p);
	restart_burst(se);
	u8 new_prio = effective_prio(p);
	if (prev_prio > new_prio) {
		wremain = __unscale_slice(abs(vremain), prev_prio);
		vscaled = __scale_slice(wremain, new_prio);
		if (unlikely(vremain < 0))
			vscaled = -vscaled;
		se->deadline = se->vruntime + vscaled;
	}
}

static inline bool task_is_bore_eligible(struct task_struct *p)
{return p && p->sched_class == &fair_sched_class && !p->exit_state;}

/*
 * Re-weight every fair task after sched_bore is toggled.
 *
 * task_rq_lock() holds p->pi_lock and re-checks task_rq() until the rq lock
 * taken is the one of the rq the task is on; reading task_rq() and then
 * locking that rq lets the task migrate in between, and reweight_entity()
 * would then rework another CPU's cfs_rq under the wrong lock. The class is
 * re-checked under the lock, since it can change before the lock is taken.
 * Same pattern as normalize_rt_tasks(): tasklist_lock read-held, every
 * thread (not only group leaders), and interrupts enabled between tasks.
 */
static void reset_task_weights_bore(void) {
	struct task_struct *g, *task;
	struct rq *rq;
	struct rq_flags rf;

	read_lock(&tasklist_lock);
	for_each_process_thread(g, task) {
		if (!task_is_bore_eligible(task)) continue;
		rq = task_rq_lock(task, &rf);
		if (task_is_bore_eligible(task)) {
			update_rq_clock(rq);
			reweight_task_by_prio(task, effective_prio(task));
		}
		task_rq_unlock(rq, task, &rf);
	}
	read_unlock(&tasklist_lock);
}

int sched_bore_update_handler(struct ctl_table *table, int write,
	void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_dou8vec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	reset_task_weights_bore();

	return 0;
}

#define for_each_child(p, t) \
	list_for_each_entry(t, &(p)->children, sibling)

static u32 count_entries_upto2(struct list_head *head) {
	struct list_head *next = head->next;
	return (next != head) + (next->next != head);
}

static void init_burst_cache_pair(struct sched_burst_cache *bc) {
	memset(bc, 0, 2 * sizeof(*bc));
	spin_lock_init(&bc[0].lock);
	spin_lock_init(&bc[1].lock);
}

int sched_bore_alloc_cache(struct task_struct *p) {
	struct sched_burst_cache *bc = kmalloc(2 * sizeof(*bc), GFP_KERNEL);

	if (!bc)
		return -ENOMEM;
	init_burst_cache_pair(bc);
	p->se.burst_cache = bc;
	p->se.credit_sleep = 0;		/* not the parent's sleep */
	return 0;
}

/*
 * Sleep credit (backported from BORE 7.0.0).
 * A task that slept gets its EEVDF deadline pulled earlier on wakeup by the
 * time it slept, capped at sched_credit_cap_us, so it runs sooner than
 * CPU-bound tasks that did not sleep. Both clocks are rq_clock() values.
 */
void bore_note_sleep(struct sched_entity *se, u64 now) {
	se->credit_sleep = now;
}

u64 bore_credit_ns(struct sched_entity *se, u64 now) {
	u64 cap = (u64)READ_ONCE(sched_credit_cap_us) * NSEC_PER_USEC;
	u64 slept;

	if (!se->credit_sleep)
		return 0;

	slept = now - se->credit_sleep;
	if ((s64)slept <= 0)
		return 0;		/* clocks of different rqs: be safe */

	se->credit_sleep = 0;		/* consume once per sleep */
	return min(slept, cap);
}

void sched_bore_free_cache(struct task_struct *p) {
	if (p->se.burst_cache != init_task_burst_cache)
		kfree(p->se.burst_cache);
	p->se.burst_cache = NULL;
}

static inline bool burst_cache_expired(struct sched_burst_cache *bc, u64 now)
{return (s64)(bc->timestamp + sched_burst_cache_lifetime - now) < 0;}

static void update_burst_cache(struct sched_burst_cache *bc,
	struct task_struct *p, u32 cnt, u32 sum, u64 now) {
	u8 avg = cnt ? sum / cnt : 0;
	bc->score = max(avg, p->se.burst.burst_penalty);
	bc->count = cnt;
	bc->timestamp = now;
}

static inline void update_child_burst_direct(struct task_struct *p, u64 now) {
	u32 cnt = 0, sum = 0;
	struct task_struct *child;

	for_each_child(p, child) {
		if (!task_is_bore_eligible(child)) continue;
		cnt++;
		sum += child->se.burst.burst_penalty;
	}

	update_burst_cache(se_child_burst(&p->se), p, cnt, sum, now);
}

static inline u8 inherit_burst_direct(
	struct task_struct *p, u64 now, u64 clone_flags) {
	struct task_struct *parent = p;
	struct sched_burst_cache *bc;

	if (clone_flags & CLONE_PARENT)
		parent = parent->real_parent;

	bc = se_child_burst(&parent->se);
	guard(spinlock)(&bc->lock);
	if (burst_cache_expired(bc, now))
		update_child_burst_direct(parent, now);

	return bc->score;
}

static void update_child_burst_topological(
	struct task_struct *p, u64 now, u32 depth, u32 *acnt, u32 *asum) {
	u32 cnt = 0, dcnt = 0, sum = 0;
	struct task_struct *child, *dec;
	struct sched_burst_cache *bc __maybe_unused;

	for_each_child(p, child) {
		dec = child;
		while ((dcnt = count_entries_upto2(&dec->children)) == 1)
			dec = list_first_entry(&dec->children, struct task_struct, sibling);
		
		if (!dcnt || !depth) {
			if (!task_is_bore_eligible(dec)) continue;
			cnt++;
			sum += dec->se.burst.burst_penalty;
			continue;
		}
		bc = se_child_burst(&dec->se);
		spin_lock(&bc->lock);
		if (!burst_cache_expired(bc, now)) {
			cnt += bc->count;
			sum += (u32)bc->score * bc->count;
			if (sched_burst_cache_stop_count <= cnt) {
				spin_unlock(&bc->lock);
				break;
			}
			spin_unlock(&bc->lock);
			continue;
		}
		update_child_burst_topological(dec, now, depth - 1, &cnt, &sum);
		spin_unlock(&bc->lock);
	}

	update_burst_cache(se_child_burst(&p->se), p, cnt, sum, now);
	*acnt += cnt;
	*asum += sum;
}

static inline u8 inherit_burst_topological(
	struct task_struct *p, u64 now, u64 clone_flags) {
	struct task_struct *anc = p;
	struct sched_burst_cache *bc;
	u32 cnt = 0, sum = 0;
	u32 base_child_cnt = 0;

	if (clone_flags & CLONE_PARENT) {
		anc = anc->real_parent;
		base_child_cnt = 1;
	}

	for (struct task_struct *next;
		 anc != (next = anc->real_parent) &&
		 	count_entries_upto2(&anc->children) <= base_child_cnt;) {
		anc = next;
		base_child_cnt = 1;
	}

	bc = se_child_burst(&anc->se);
	guard(spinlock)(&bc->lock);
	if (burst_cache_expired(bc, now))
		update_child_burst_topological(
			anc, now, sched_burst_fork_atavistic - 1, &cnt, &sum);

	return bc->score;
}

static inline void update_tg_burst(struct task_struct *p, u64 now) {
	struct task_struct *task;
	u32 cnt = 0, sum = 0;

	for_each_thread(p, task) {
		if (!task_is_bore_eligible(task)) continue;
		cnt++;
		sum += task->se.burst.burst_penalty;
	}

	update_burst_cache(se_group_burst(&p->se), p, cnt, sum, now);
}

static inline u8 inherit_burst_tg(struct task_struct *p, u64 now) {
	struct task_struct *parent = rcu_dereference(p->group_leader);
	struct sched_burst_cache *bc = se_group_burst(&parent->se);
	guard(spinlock)(&bc->lock);
	if (burst_cache_expired(bc, now))
		update_tg_burst(parent, now);

	return bc->score;
}

void sched_clone_bore(struct task_struct *p,
	struct task_struct *parent, u64 clone_flags, u64 now) {
	struct sched_entity *se = &p->se;
	u8 penalty;

	if (!task_is_bore_eligible(p)) return;

	if (clone_flags & CLONE_THREAD) {
		rcu_read_lock();
		penalty = inherit_burst_tg(parent, now);
		rcu_read_unlock();
	} else {
		read_lock(&tasklist_lock);
		penalty = likely(sched_burst_fork_atavistic) ?
			inherit_burst_topological(parent, now, clone_flags):
			inherit_burst_direct(parent, now, clone_flags);
		read_unlock(&tasklist_lock);
	}

	revolve_burst_penalty(se);
	se->burst.burst_penalty = se->burst.prev_burst_penalty =
		max(se->burst.prev_burst_penalty, penalty);
	se_child_burst(se)->timestamp = 0;
	se_group_burst(se)->timestamp = 0;
}

void reset_task_bore(struct task_struct *p) {
	p->se.burst_time = 0;
	p->se.burst.prev_burst_penalty = 0;
	p->se.burst.curr_burst_penalty = 0;
	p->se.burst.burst_penalty = 0;
	p->se.burst.burst_score = 0;
	p->se.credit_sleep = 0;
	for (int i = 0; i < 2; i++) {
		struct sched_burst_cache *bc = &se_child_burst(&p->se)[i];
		guard(spinlock)(&bc->lock);
		bc->score = 0;
		bc->count = 0;
		bc->timestamp = 0;
	}
}

void __init sched_bore_init(void) {
	printk(KERN_INFO "BORE (Burst-Oriented Response Enhancer) CPU Scheduler modification %s by Masahito Suzuki", SCHED_BORE_VERSION);
	init_burst_cache_pair(init_task_burst_cache);
	init_task.se.burst_cache = init_task_burst_cache;
	reset_task_bore(&init_task);
}

#ifdef CONFIG_SYSCTL
static struct ctl_table sched_bore_sysctls[] = {
	{
		.procname	= "sched_bore",
		.data		= &sched_bore,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = sched_bore_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
	{
		.procname	= "sched_burst_exclude_kthreads",
		.data		= &sched_burst_exclude_kthreads,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
	{
		.procname	= "sched_burst_smoothness_long",
		.data		= &sched_burst_smoothness_long,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
	{
		.procname	= "sched_burst_smoothness_short",
		.data		= &sched_burst_smoothness_short,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
	{
		.procname	= "sched_burst_fork_atavistic",
		.data		= &sched_burst_fork_atavistic,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_THREE,
	},
	{
		.procname	= "sched_burst_parity_threshold",
		.data		= &sched_burst_parity_threshold,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &maxval_u8,
	},
	{
		.procname	= "sched_burst_penalty_offset",
		.data		= &sched_burst_penalty_offset,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &sixty_four,
	},
	{
		.procname	= "sched_burst_penalty_scale",
		.data		= &sched_burst_penalty_scale,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &maxval_12_bits,
	},
	{
		.procname	= "sched_burst_cache_stop_count",
		.data		= &sched_burst_cache_stop_count,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec,
	},
	{
		.procname	= "sched_burst_cache_lifetime",
		.data		= &sched_burst_cache_lifetime,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec,
	},
	{
		.procname	= "sched_deadline_boost_mask",
		.data		= &sched_deadline_boost_mask,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec,
	},
	{
		.procname	= "sched_credit_cap_us",
		.data		= &sched_credit_cap_us,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &credit_cap_max_us,
	},
};

static int __init sched_bore_sysctl_init(void) {
	register_sysctl_init("kernel", sched_bore_sysctls);
	return 0;
}
late_initcall(sched_bore_sysctl_init);
#endif // CONFIG_SYSCTL
#endif // CONFIG_SCHED_BORE
