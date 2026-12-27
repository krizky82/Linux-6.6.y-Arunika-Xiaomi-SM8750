/*
 *  Burst-Oriented Response Enhancer (BORE) CPU Scheduler
 *  Copyright (C) 2021-2025 Masahito Suzuki <firelzrd@gmail.com>
 */
#include <linux/cpuset.h>
#include <linux/sched/task.h>
#include <linux/sched/bore.h>
#include "sched.h"

#ifdef CONFIG_SCHED_BORE
/*
 * code002 BORE-kABI port of BORE 7.0.0
 * ------------------------------------
 * Upstream keeps a struct bore_ctx in task_struct. Here the same state is
 * spread over sched_entity's kABI reserved slots (include/linux/sched.h):
 *   burst_time   -> se.burst_time             (reserved1)
 *   penalties, stop_update, futex_waiting
 *                -> se.bore                   (reserved2)
 *   subtree/group caches
 *                -> *se.bore_caches           (reserved3, allocated per task)
 *   credit_sleep -> se.credit_sleep           (reserved4)
 *
 *   - dup_task_struct() clears the bore_caches pointer copied from the parent,
 *   - copy_process() allocates a fresh one via sched_bore_alloc_cache(),
 *   - free_task() releases it via sched_bore_free_cache() (after RCU, so
 *     lockless group_leader readers stay safe).
 * init_task uses a static one.
 *
 * Other differences from upstream 7.0.0, kept from the 5.9.6 port:
 *   - sched_bore can be switched off at runtime (kernel.sched_bore=0), and
 *     the update_curr/dequeue hooks are skipped while it is 0; Arunika
 *     enables it by default;
 *   - parent/ancestor inheritance walks ->children under tasklist_lock
 *     rather than RCU (6.6 does not add/remove ->sibling with RCU list ops);
 *   - the toggle re-weights every thread, each under its own rq lock.
 */
static struct bore_caches init_task_bore_caches;

DEFINE_STATIC_KEY_FALSE(sched_bore_key);
u8   __read_mostly sched_bore                   = 1;
u8   __read_mostly sched_burst_inherit_type     = 2;
u8   __read_mostly sched_burst_protect_slice_lv = 1;
u8   __read_mostly sched_burst_smoothness       = 1;
u8   __read_mostly sched_burst_penalty_offset   = 24;
uint __read_mostly sched_burst_penalty_scale    = 1536;
uint __read_mostly sched_burst_cache_lifetime   = 75000000;

uint __read_mostly sched_credit_cap_us = 16000;

static int __maybe_unused maxval_6_bits  =   63;
static int __maybe_unused maxval_8_bits  =  255;
static int __maybe_unused maxval_12_bits = 4095;
static int __maybe_unused maxval_16_bits = 65535;
static int __maybe_unused maxval_1_million = 1000000;

#define MAX_BURST_PENALTY ((40U << 8) - 1)
#define BURST_CACHE_SAMPLE_LIMIT 63
#define BURST_CACHE_SCAN_LIMIT (BURST_CACHE_SAMPLE_LIMIT * 2)
#define BURST_CACHE_THREAD_LIMIT 126

static u32 bore_reciprocal_lut[BURST_CACHE_SAMPLE_LIMIT + 1];

/*
 * BORE 7.0.6: on 64-bit, burst penalties may push a task up to 7 levels
 * below nice 19. Weights are kept in 2^-10 fixed point so the extra levels
 * (each ~1.25x lighter, like the nice table) fit; sched_prio_to_weight[]
 * and sched_prio_to_wmult[] themselves (GKI ABI) are unchanged.
 */
#ifdef CONFIG_64BIT
#define BORE_PRIO_EXT 7
#else
#define BORE_PRIO_EXT 0
#endif
#define BORE_MAX_PRIO (NICE_WIDTH - 1 + BORE_PRIO_EXT)

static const u32 bore_ext_weight_fp[] = {
	12288, 9830, 7864, 6291, 5033, 4027, 3221,
};

static const u32 bore_ext_wmult[] = {
	357913941, 447410632, 559263290, 699101337,
	873841945, 1092139685, 1365428908,
};

static inline u32 prio_weight_fp(int prio) {
	if (prio < NICE_WIDTH)
		return (u32)sched_prio_to_weight[prio] << 10;
	return bore_ext_weight_fp[prio - NICE_WIDTH];
}

static inline u32 prio_wmult(int prio) {
	if (prio < NICE_WIDTH)
		return sched_prio_to_wmult[prio];
	return bore_ext_wmult[prio - NICE_WIDTH];
}

void load_weight_of_prio_bore(int prio, struct load_weight *lw) {
	lw->weight     = prio_weight_fp(prio) >> (20 - NICE_0_LOAD_SHIFT);
	lw->inv_weight = prio_wmult(prio);
}

DEFINE_STATIC_KEY_TRUE(sched_burst_inherit_key);
DEFINE_STATIC_KEY_TRUE(sched_burst_ancestor_key);
DEFINE_STATIC_KEY_TRUE (sched_burst_protect_slice_cond_key);
DEFINE_STATIC_KEY_FALSE(sched_burst_protect_slice_prefer_key);
DEFINE_STATIC_KEY_FALSE(sched_credit_key);

static inline struct bore_bc *bore_subtree(struct task_struct *p)
{ return &p->se.bore_caches->subtree; }

static inline struct bore_bc *bore_group(struct task_struct *p)
{ return &p->se.bore_caches->group; }

static inline u32 log2p1_u64_u32fp(u64 v, u8 fp) {
	if (unlikely(!v)) return 0;
	int clz = __builtin_clzll(v);
	int exponent = 64 - clz;
	u32 mantissa = (u32)((v << clz) << 1 >> (64 - fp));
	return exponent << fp | mantissa;
}

void bore_note_sleep(struct task_struct *p, u64 now)
{
	p->se.credit_sleep = now;
}

u64 bore_credit_ns(struct task_struct *p)
{
	u64 cap = (u64)sched_credit_cap_us * 1000ULL;
	u64 slept = 0, credit = 0;

	if (p->se.credit_sleep) {
		slept = rq_clock(task_rq(p)) - p->se.credit_sleep;
		/* used once: a stale stamp (clock of another rq seen behind it)
		 * would otherwise turn a later short sleep into the full cap */
		p->se.credit_sleep = 0;
		if ((s64)slept > 0)
			credit = slept < cap ? slept : cap;
	}

	return credit;
}

static inline u32 calc_burst_penalty(u64 burst_time) {
	u32 greed = log2p1_u64_u32fp(burst_time, 8),
		tolerance = sched_burst_penalty_offset << 8;
	s32 diff = (s32)(greed - tolerance);
	u32 penalty = diff & ~(diff >> 31);
	u32 scaled_penalty = penalty * sched_burst_penalty_scale >> 10;
	s32 overflow = scaled_penalty - MAX_BURST_PENALTY;
	return scaled_penalty - (overflow & ~(overflow >> 31));
}

static inline u64 rescale_slice(u64 delta, u8 old_prio, u8 new_prio) {
	u64 unscaled, rescaled;
	unscaled = mul_u64_u32_shr(delta   , prio_weight_fp(old_prio), 20);
	rescaled = mul_u64_u32_shr(unscaled, prio_wmult    (new_prio), 22);
	return rescaled;
}

static inline u32 binary_smooth(u32 new, u32 old) {
	u32 is_growing = (new > old);
	u32 increment = (new - old) * is_growing;
	u32 shift = sched_burst_smoothness;
	u32 smoothed = old + ((increment + (1U << shift) - 1) >> shift);
	return (new & ~(-is_growing)) | (smoothed & (-is_growing));
}

/*
 * A queued task is re-weighted through reweight_entity(), with its rq lock
 * held; that may call update_curr() for the running task, which would come
 * back here through update_curr_bore(): stop_update breaks the recursion.
 * A task that is not queued only gets its weight set, as upstream - right
 * for a new child in task_fork_bore() (no rq lock, not attached to a cfs_rq
 * yet). @attached: the caller holds the task's rq lock and the task is
 * attached (a sleeper on toggle, or a class switch): re-weight it through
 * reweight_entity() like set_user_nice() does, so its saved lag and its
 * blocked load are rescaled too (setting only the weight left a sleeper
 * with a lag sized for the old weight).
 */
static void reweight_task_by_prio(struct task_struct *p, int prio, bool attached) {
	if (task_has_idle_policy(p)) return;

	struct sched_entity *se = &p->se;
	struct load_weight lw;

	load_weight_of_prio_bore(prio, &lw);
	if (se->on_rq || attached) {
		se->bore.stop_update = true;
		reweight_entity(cfs_rq_of(se), se, lw.weight);
		se->bore.stop_update = false;
	} else
		se->load.weight = lw.weight;
	se->load.inv_weight = lw.inv_weight;
}

u8 effective_prio_bore(struct task_struct *p) {
	int prio = p->static_prio - MAX_RT_PRIO;
	if (static_branch_likely(&sched_bore_key))
		prio += bore_score(p);
	prio &= ~(prio >> 31);
	s32 diff = prio - BORE_MAX_PRIO;
	prio -= (diff & ~(diff >> 31));
	return (u8)prio;
}

static void update_penalty(struct task_struct *p) {
	struct sched_entity *se = &p->se;

	u8  prev_prio = effective_prio_bore(p);

	s32 diff = (s32)se->bore.curr_penalty - (s32)se->bore.prev_penalty;
	u16 max_val = se->bore.curr_penalty - (diff & (diff >> 31));
	u32 is_kthread = !!(p->flags & PF_KTHREAD);
	se->bore.penalty = max_val & -(s32)(!is_kthread);

	u8 new_prio = effective_prio_bore(p);
	if (new_prio != prev_prio)
		reweight_task_by_prio(p, new_prio, false);
}

void update_curr_bore(struct task_struct *p, u64 delta_exec) {
	struct sched_entity *se = &p->se;
	if (se->bore.stop_update) return;

	se->burst_time += delta_exec;
	u32 curr_penalty = se->bore.curr_penalty = calc_burst_penalty(se->burst_time);

	if (curr_penalty <= se->bore.prev_penalty) return;
	update_penalty(p);
}

void restart_burst_bore(struct task_struct *p) {
	struct sched_entity *se = &p->se;
	u32 new_penalty = binary_smooth(se->bore.curr_penalty, se->bore.prev_penalty);
	se->bore.prev_penalty = new_penalty;
	se->bore.curr_penalty = 0;
	se->burst_time = 0;
	update_penalty(p);
}

void restart_burst_rescale_deadline_bore(struct task_struct *p) {
	struct sched_entity *se = &p->se;
	s64 vscaled, vremain = se->deadline - se->vruntime;

	u8 old_prio = effective_prio_bore(p);
	restart_burst_bore(p);
	u8 new_prio = effective_prio_bore(p);

	if (old_prio > new_prio) {
		vscaled = rescale_slice(abs(vremain), old_prio, new_prio);
		if (unlikely(vremain < 0))
			vscaled = -vscaled;
		se->deadline = se->vruntime + vscaled;
	}
}

static inline bool task_is_bore_eligible(struct task_struct *p)
{return p && p->sched_class == &fair_sched_class && !p->exit_state;}

/* Walked under tasklist_lock (see the header comment) */
#define for_each_child_task(p, t) \
	list_for_each_entry(t, &(p)->children, sibling)

/*
 * BORE 7.0.6: children are counted and sampled over the whole thread group
 * (fork() from any thread lands in that thread's ->children), at most
 * BURST_CACHE_THREAD_LIMIT threads. The real_parent check skips a child
 * that is being reparented; under tasklist_lock it cannot be, but it is
 * kept as upstream has it.
 */
static bool has_more_children(struct task_struct *p, u32 limit)
{
	struct task_struct *thread = p, *child;
	u32 count = 0, thread_count = 0;

	do {
		for_each_child_task(thread, child) {
			if (child->real_parent != thread) break;
			if (++count > limit) return true;
		}
		thread = next_thread(thread);
	} while (thread != p && ++thread_count < BURST_CACHE_THREAD_LIMIT);

	return false;
}

static inline bool burst_cache_expired(struct bore_bc *bc, u64 now) {
	struct bore_bc bc_val = { .value = READ_ONCE(bc->value) };
	u64 timestamp = (u64)bc_val.timestamp << BORE_BC_TIMESTAMP_SHIFT;
	/* signed: a fork with a slightly older start_time than the stamp
	 * must not see an underflowed age and rescan */
	return (s64)(now - timestamp) > (s64)sched_burst_cache_lifetime;
}

static void update_burst_cache(struct bore_bc *bc,
		struct task_struct *p, u32 count, u32 total, u64 now) {
	u32 average = (count == 1) ? total :
		(u32)(((u64)total * bore_reciprocal_lut[count]) >> 32);

	struct bore_bc new_bc = {
		.penalty = max(average, (u32)p->se.bore.penalty),
		.timestamp = now >> BORE_BC_TIMESTAMP_SHIFT
	};
	WRITE_ONCE(bc->value, new_bc.value);
}

/*
 * The subtree cache lives in the thread group leader (BORE 7.0.6), so all
 * threads of a process share one sample of its children. @use_leaves:
 * sample each child's chain of first children down to a leaf (the hub
 * walk), as 7.0.6 does.
 */
static void update_subtree_cache(struct task_struct *p, bool use_leaves, u64 now) {
	struct task_struct *leader = p->group_leader, *thread = p, *child;
	u32 count = 0, total = 0, scan_count = 0, thread_count = 0;

	do {
		for_each_child_task(thread, child) {
			if (child->real_parent != thread) break;
			if (count >= BURST_CACHE_SAMPLE_LIMIT) goto done;
			if (scan_count++ >= BURST_CACHE_SCAN_LIMIT) goto done;

			struct task_struct *sample = child;
			if (use_leaves)
				for (struct task_struct *next;
						(next = list_first_entry_or_null(&sample->children,
							struct task_struct, sibling));
						sample = next) {}

			if (!task_is_bore_eligible(sample)) continue;
			count++;
			total += sample->se.bore.penalty;
		}
		thread = next_thread(thread);
	} while (thread != p && ++thread_count < BURST_CACHE_THREAD_LIMIT);
done:
	update_burst_cache(bore_subtree(leader), leader, count, total, now);
}

static u32 inherit_from_parent(struct task_struct *parent,
				u64 clone_flags, u64 now) {
	struct bore_bc bc_val;

	if (clone_flags & CLONE_PARENT)
		parent = parent->real_parent;

	struct bore_bc *bc = bore_subtree(parent->group_leader);

	if (burst_cache_expired(bc, now))
		update_subtree_cache(parent, false, now);

	bc_val.value = READ_ONCE(bc->value);
	return (u32)bc_val.penalty;
}

static u32 inherit_from_ancestor_hub(struct task_struct *parent,
				      u64 clone_flags, u64 now) {
	struct bore_bc bc_val;
	struct task_struct *ancestor = parent;
	u32 known_children = 0;

	if (clone_flags & CLONE_PARENT) {
		ancestor = ancestor->real_parent;
		known_children = 1;
	}

	for (struct task_struct *next;
			(next = ancestor->real_parent) != ancestor &&
			burst_cache_expired(bore_subtree(ancestor->group_leader), now) &&
			!has_more_children(ancestor, known_children);
			ancestor = next, known_children = 1) {}

	struct bore_bc *bc = bore_subtree(ancestor->group_leader);

	if (burst_cache_expired(bc, now))
		update_subtree_cache(ancestor, true, now);

	bc_val.value = READ_ONCE(bc->value);
	return (u32)bc_val.penalty;
}

/* Called under rcu_read_lock() */
static u32 inherit_from_thread_group(struct task_struct *p, u64 now) {
	struct bore_bc bc_val;
	struct task_struct *leader = rcu_dereference(p->group_leader);
	struct bore_bc *bc = bore_group(leader);

	if (burst_cache_expired(bc, now)) {
		struct task_struct *sibling;
		u32 count = 0, total = 0, scan_count = 0;

		for_each_thread(leader, sibling) {
			if (count >= BURST_CACHE_SAMPLE_LIMIT) break;
			if (scan_count++ >= BURST_CACHE_SCAN_LIMIT) break;

			if (!task_is_bore_eligible(sibling)) continue;
			count++;
			total += sibling->se.bore.penalty;
		}

		update_burst_cache(bc, leader, count, total, now);
	}

	bc_val.value = READ_ONCE(bc->value);
	return (u32)bc_val.penalty;
}

/*
 * From copy_process(), after p->start_time is set and before tasklist_lock
 * is taken for writing (so read-locking it here is fine).
 */
void task_fork_bore(struct task_struct *p,
		    struct task_struct *parent, u64 clone_flags, u64 now) {
	struct sched_entity *se = &p->se;
	u32 inherited_penalty;

	if (!static_branch_likely(&sched_bore_key)) {
		/* dup_task_struct() copied the parent's state: drop it, or it
		 * comes back as a stale penalty when BORE is turned on */
		se->bore.prev_penalty = 0;
		se->bore.curr_penalty = 0;
		se->bore.penalty = 0;
		se->burst_time = 0;
		return;
	}
	if (!task_is_bore_eligible(p)) return;

	if (clone_flags & CLONE_THREAD) {
		rcu_read_lock();
		inherited_penalty = inherit_from_thread_group(parent, now);
		rcu_read_unlock();
	} else if (static_branch_likely(&sched_burst_inherit_key)) {
		read_lock(&tasklist_lock);
		inherited_penalty = static_branch_likely(&sched_burst_ancestor_key)?
			inherit_from_ancestor_hub(parent, clone_flags, now):
			inherit_from_parent(parent, clone_flags, now);
		read_unlock(&tasklist_lock);
	} else {
		inherited_penalty = 0;
		se->bore.prev_penalty = 0;	/* type 0: not the parent's either */
	}

	if (se->bore.prev_penalty < inherited_penalty)
		se->bore.prev_penalty = inherited_penalty;
	se->bore.curr_penalty  = 0;
	se->burst_time         = 0;
	se->bore.stop_update   = false;
	se->bore.futex_waiting = false;
	/* p is not on a runqueue yet: no rq lock needed to set its weight */
	update_penalty(p);
}

/* switched_to_fair(): rq lock held, task attached (see fair.c) */
void bore_sync_weight(struct task_struct *p)
{
	reweight_task_by_prio(p, effective_prio_bore(p), true);
}

void reset_task_bore(struct task_struct *p)
{
	struct sched_entity *se = &p->se;

	se->burst_time = 0;
	se->credit_sleep = 0;
	se->bore.prev_penalty = 0;
	se->bore.curr_penalty = 0;
	se->bore.penalty = 0;
	se->bore.stop_update = 0;
	se->bore.rel_deadline = 0;
	se->bore.futex_waiting = 0;
	if (se->bore_caches) {
		WRITE_ONCE(se->bore_caches->subtree.value, 0);
		WRITE_ONCE(se->bore_caches->group.value, 0);
	}
}

int sched_bore_alloc_cache(struct task_struct *p) {
	struct bore_caches *bc = kzalloc(sizeof(*bc), GFP_KERNEL);

	if (!bc)
		return -ENOMEM;
	p->se.bore_caches = bc;
	p->se.credit_sleep = 0;		/* not the parent's sleep */
	return 0;
}

void sched_bore_free_cache(struct task_struct *p) {
	if (p->se.bore_caches != &init_task_bore_caches)
		kfree(p->se.bore_caches);
	p->se.bore_caches = NULL;
}

static void update_inherit_type(void) {
	switch(sched_burst_inherit_type) {
	case 1:
		static_branch_enable(&sched_burst_inherit_key);
		static_branch_disable(&sched_burst_ancestor_key);
		break;
	case 2:
		static_branch_enable(&sched_burst_inherit_key);
		static_branch_enable(&sched_burst_ancestor_key);
		break;
	default:
		static_branch_disable(&sched_burst_inherit_key);
		break;
	}
}

void __init sched_init_bore(void) {
	/* each BORE field must stay within its 8-byte kABI reserved slot */
	BUILD_BUG_ON(sizeof(((struct sched_entity *)0)->bore) != sizeof(u64));
	BUILD_BUG_ON(sizeof(((struct sched_entity *)0)->bore_caches) != sizeof(u64));
	BUILD_BUG_ON(sizeof(((struct sched_entity *)0)->credit_sleep) != sizeof(u64));
	BUILD_BUG_ON(sizeof(struct bore_bc) != sizeof(u64));

	printk(KERN_INFO "%s %s by %s\n",
		SCHED_BORE_PROGNAME, SCHED_BORE_VERSION, SCHED_BORE_AUTHOR);

	for (int i = 1; i <= BURST_CACHE_SAMPLE_LIMIT; i++)
		bore_reciprocal_lut[i] = (u32)div64_u64(0xffffffffULL + i, i);

	init_task.se.bore_caches = &init_task_bore_caches;
	reset_task_bore(&init_task);
	update_inherit_type();

	if (sched_credit_cap_us)
		static_branch_enable(&sched_credit_key);
	if (sched_bore)
		static_branch_enable(&sched_bore_key);
}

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
static void readjust_all_task_weights(void) {
	struct task_struct *g, *task;
	struct rq *rq;
	struct rq_flags rf;
	bool on = static_branch_likely(&sched_bore_key);

	read_lock(&tasklist_lock);
	for_each_process_thread(g, task) {
		if (!task_is_bore_eligible(task)) continue;
		rq = task_rq_lock(task, &rf);
		if (task_is_bore_eligible(task)) {
			struct sched_entity *se = &task->se;

			update_rq_clock(rq);
			/* off: forget the penalties, so turning BORE on again
			 * starts clean instead of from stale scores */
			if (!on) {
				se->bore.prev_penalty = 0;
				se->bore.curr_penalty = 0;
				se->bore.penalty = 0;
				se->burst_time = 0;
				se->credit_sleep = 0;
			}
			/* a TASK_NEW child is not attached to a cfs_rq yet */
			reweight_task_by_prio(task, effective_prio_bore(task),
					      READ_ONCE(task->__state) != TASK_NEW);
		}
		task_rq_unlock(rq, task, &rf);
	}
	read_unlock(&tasklist_lock);
}

/* concurrent writers would leave sched_bore and its static key apart */
static DEFINE_MUTEX(sched_bore_mutex);

int sched_bore_update_handler(struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret;

	if (write)
		mutex_lock(&sched_bore_mutex);
	ret = proc_dou8vec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		goto out;

	if (sched_bore)
		static_branch_enable(&sched_bore_key);
	else
		static_branch_disable(&sched_bore_key);

	readjust_all_task_weights();
	ret = 0;
out:
	if (write)
		mutex_unlock(&sched_bore_mutex);
	return ret;
}

int sched_burst_inherit_type_update_handler(struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_dou8vec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	update_inherit_type();

	return 0;
}

int sched_burst_protect_slice_lv_update_handler(struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_dou8vec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	if (sched_burst_protect_slice_lv == 1 ||
	    sched_burst_protect_slice_lv == 2)
		static_branch_enable(&sched_burst_protect_slice_cond_key);
	else
		static_branch_disable(&sched_burst_protect_slice_cond_key);

	if (sched_burst_protect_slice_lv >= 2)
		static_branch_enable(&sched_burst_protect_slice_prefer_key);
	else
		static_branch_disable(&sched_burst_protect_slice_prefer_key);

	return 0;
}

int sched_credit_cap_us_update_handler(struct ctl_table *table,
		int write, void __user *buffer, size_t *lenp, loff_t *ppos) {
	int ret = proc_douintvec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	if (sched_credit_cap_us)
		static_branch_enable(&sched_credit_key);
	else
		static_branch_disable(&sched_credit_key);

	return 0;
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
		.procname	= "sched_burst_inherit_type",
		.data		= &sched_burst_inherit_type,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = sched_burst_inherit_type_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_TWO,
	},
	{
		.procname	= "sched_burst_smoothness",
		.data		= &sched_burst_smoothness,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_THREE,
	},
	{
		.procname	= "sched_burst_penalty_offset",
		.data		= &sched_burst_penalty_offset,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = proc_dou8vec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &maxval_6_bits,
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
		.procname	= "sched_burst_cache_lifetime",
		.data		= &sched_burst_cache_lifetime,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = proc_douintvec,
	},
	{
		.procname	= "sched_burst_protect_slice_lv",
		.data		= &sched_burst_protect_slice_lv,
		.maxlen		= sizeof(u8),
		.mode		= 0644,
		.proc_handler = sched_burst_protect_slice_lv_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_THREE,
	},
	{
		.procname	= "sched_credit_cap_us",
		.data		= &sched_credit_cap_us,
		.maxlen		= sizeof(uint),
		.mode		= 0644,
		.proc_handler = sched_credit_cap_us_update_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= &maxval_1_million,
	},
};

static int __init sched_bore_sysctl_init(void) {
	register_sysctl_init("kernel", sched_bore_sysctls);
	return 0;
}
late_initcall(sched_bore_sysctl_init);

#endif // CONFIG_SYSCTL
#endif /* CONFIG_SCHED_BORE */
