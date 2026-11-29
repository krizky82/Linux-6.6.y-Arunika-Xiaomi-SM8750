// SPDX-License-Identifier: GPL-2.0
/*
 * StrelitziaApus-scheduling  v6-mod2（基于 code002-2 的 v6）
 *
 * 内核态线程亲和性调度器 —— 规则、类别、场景全部内建，不依赖任何用户态模块。
 *
 * ┌─ 完全自足的默认行为 ─────────────────────────────────────┐
 * │ 编译进内核一张默认规则表（sa_default_rules），init 时装载，      │
 * │ 开机的每个进程/线程都由钩子自动纳入管理，无需 Magisk 模块。      │
 * └──────────────────────────────────────────────────────┘
 *
 * 钩子
 *   android_rvh_set_task_comm     exec / prctl / pthread_setname_np 触发，
 *                                 登记后由工作队列应用（避免持锁重入）；
 *                                 改名后不再命中规则时自动还原
 *   android_vh_cpuset_attach_task 进出 cpuset（切前后台）时立即重新判断
 *   android_vh_dup_task_struct    记下被接管线程新建的子线程（会继承亲和性），
 *                                 改名或下次扫描时放回 cpuset（见 sa_inherit）
 *   android_vh_free_task          清理上面的登记
 *   追溯扫描                      启动后延时扫一次 + 定时重扫 + 写 apply 手动触发
 *
 * 接管目标是"规则掩码 ∩ 线程所在 cpuset"：后台 cpuset（0-3）里的线程不会
 * 被钉到大核；交集为空就不接管。HyperOS 临时提到 RT 的线程保持现状。
 *
 * 不挂 android_rvh_sched_fork_init：fork 时新线程的 comm 还是父线程的名字，
 * 按它匹配会把子线程误钉到大核（改名后也不会放回）；而且该 restricted hook
 * 只有 2 个槽，高通 WALT 已占一个。命名线程由改名钩子和定时扫描接管。
 *
 * 接管登记：被我们改过的线程按 pid 记在 sa_marks 里（带 start_time 防 pid
 * 复用、带接管前的 uclamp_min）。规则不再命中（改名/换场景/换规则）或
 * 写 clear 时，亲和性还原为所在 cpuset 的掩码，uclamp_min 写回原值。
 *
 * 只用 GKI 已导出的接口，不新增导出符号，module_layout 与所有符号 CRC 不变。
 *
 * ── 规则语法（内建默认表与 debugfs 覆盖用同一套）──
 *   class <名字> <掩码>
 *   <uid|*> <comm> <类别|掩码> [exact|prefix] [场景[,场景...]]
 *
 *   场景: idle / touch / boost，省略=全部
 *   掩码: 0x0f 或 0-3
 *   comm 写 "." 表示该 uid 的兜底
 *   class fg <掩码>（可选，mod2）：只接管所在 cpuset 含其中某个核的线程
 *   （内建表 fg = 0xc0：只有前台 cpuset 含 CPU6-7，后台应用不被接管）
 *
 * ── 用户态开关（sysfs，root 可写）──
 *   /sys/module/strelitzia_scheduling/parameters/enabled   1 开 / 0 关（还原全部）
 *   /sys/module/strelitzia_scheduling/parameters/uclamp    1 设 uclamp_min / 0 只设亲和性
 *   开机参数 strelitzia_scheduling.enabled=0 / strelitzia_scheduling.uclamp=0
 *
 * ── debugfs 覆盖 ──
 *   rules   写入新的规则表（整体替换内建默认表）；
 *           写 "reset" 回到内建默认表，写 "clear" 停用并还原所有线程
 *   scene   切场景 idle/touch/boost（自动重扫）
 *   apply   手动触发追溯扫描
 *   dump    列出命中规则的线程、亲和性和 uclamp
 *   user 版系统默认不挂 debugfs：mount -t debugfs none /sys/kernel/debug。
 *   开关和 uclamp 已移到上面的 sysfs 参数（mod）。
 */

#define pr_fmt(fmt) "sa-sched: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/cpumask.h>
#include <linux/spinlock.h>
#include <linux/jump_label.h>
#include <linux/debugfs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <linux/sched/signal.h>
#include <linux/kstrtox.h>
#include <linux/xarray.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/cpuset.h>
#include <linux/pid_namespace.h>
#include <uapi/linux/sched/types.h>
#include <linux/sched/types.h>

#include <linux/moduleparam.h>
#include <linux/sysfs.h>

#include <trace/hooks/sched.h>
#include <trace/hooks/cgroup.h>


/*
 * uclamp_eff_value() 是导出符号（0xe355c9a3），但原型只在 kernel/sched/sched.h
 * 里，模块拿不到 —— 这里自己声明一份。
 */
#ifdef CONFIG_UCLAMP_TASK
extern unsigned long uclamp_eff_value(struct task_struct *p,
				      enum uclamp_id clamp_id);	/* mod2: 与 core.c 一致 */
#else
static inline unsigned long uclamp_eff_value(struct task_struct *p,
					    enum uclamp_id clamp_id)
{
	return 0;
}
#endif

#define SA_MAX_RULES	512
#define SA_MAX_CLASSES	16
#define SA_MAX_SWEEP	1024
#define SA_COMM_LEN	TASK_COMM_LEN
#define SA_MASK_BUF	96
#define SA_WQ_MAX	1024
#define SA_ARM_MS 8000			/* 开机后多久开始接管 */
#define SA_RESWEEP_MS 15000		/* 定时重扫间隔 */

/* 场景位 */
enum sa_scene {
	SA_SCENE_IDLE	= 0,
	SA_SCENE_TOUCH	= 1,
	SA_SCENE_BOOST	= 2,
	SA_SCENE_NR,
};

#define SA_SCENE_ALL	((1u << SA_SCENE_NR) - 1)

enum sa_match {
	SA_MATCH_EXACT = 0,
	SA_MATCH_PREFIX,
};

struct sa_class {
	char			name[16];
	cpumask_var_t		mask;
};

struct sa_rule {
	kuid_t			uid;
	bool			any_uid;	/* "*"：不区分 uid */
	char			comm[SA_COMM_LEN];	/* "." = 兜底 */
	enum sa_match		match;
	unsigned int		scenes;
	u32			uclamp_min;	/* 0 = 不设置 */
	cpumask_var_t		mask;
};

struct sa_table {
	struct sa_rule		*rules;
	unsigned int		nr;
	struct sa_class		classes[SA_MAX_CLASSES];
	unsigned int		nr_classes;
};

struct sa_pending {
	struct work_struct	work;
	struct task_struct	*task;
	cpumask_var_t		mask;
	u32			uclamp_min;
	bool			revert;		/* true = 还原，mask 不使用 */
};

/* ---------------------------------------------------------------- 内建默认规则
 *
 * SM8750P 实测拓扑：policy0 = CPU0-5（max 3.53 GHz），policy6 = CPU6-7（max 4.32 GHz）
 *
 * 默认规则没有写场景，所以在所有场景（包括 idle）都生效；系统里也没有
 * 任何东西会去写 scene，它一直是 idle。只想在触摸/加速时生效，就给规则
 * 加上 "touch,boost" 并由用户态切换 scene。（v6 的注释说默认 idle 不动，
 * 与规则表不符。）
 *
 * mod2：big 改为全部 8 核（原来 0xc0 = 只有 CPU6-7）。SM8750 的 8 个核都是
 * Oryon 大核，0-5 本身就有 3.53 GHz；只钉 6-7 时，前台的十几个渲染线程挤在
 * 两个核上，而 HyperOS 的功耗策略还会把 6-7 限到比 0-5 更低的频率（实测
 * 1.69 vs 2.0 GHz）。同一次开机交替 A/B（YouTube/文件管理滚动、有无 8 线程
 * 负载）：8 核的 p90 帧时间相同或好 1-3 ms，卡顿帧相同，没有更差的情况。
 * 加速靠 uclamp_min：WALT 仍会在 6-7 更快时把线程放过去，只是不再限死。
 *
 * fg 类（mod2）：只接管所在 cpuset 含有 fg 里某个核的线程。以前"规则掩码
 * ∩ cpuset 为空就不接管"顺带把后台（background = 0-3）排除在外；big 改成
 * 全部核以后交集不再为空，后台应用的渲染线程也会被拉满 uclamp。Android 只有
 * 前台的 cpuset（top-app、foreground）含 CPU6-7，所以 fg = 0xc0。
 */
static const char sa_default_rules[] =
	"class fg    0xc0\n"
	"class big   0xff\n"
	"class mid   0x3f\n"
	"class all   0xff\n"
	"\n"
	"# ── 渲染路径：uclamp 拉满（big = 全部核，见上） ──\n"
	"* RenderThread     big prefix u=1024\n"
	"* hwui             big prefix u=1024\n"
	"* GLThread         big prefix u=1024\n"
	"* RHIThread        big prefix u=768\n"
	"* RHIGpu           big prefix u=768\n"
	"* VulkanRHI        big prefix u=768\n"
	"* Compositor       big exact\n"
	"* SurfaceSwapChain big prefix\n"
	"\n"
	"# ── 游戏主线程/引擎线程 ──\n"
	"* UnityMain        big exact  u=1024\n"
	"* UnityGfxDevice   big prefix u=768\n"
	"* GameThread       big prefix u=1024\n"
	"* NativeThread     big prefix\n"
	"* dotnet           big prefix\n"
	"\n"
	"# ── Flutter 引擎（小米桌面等）──\n"
	"* 1.ui             big prefix u=1024\n"
	"* 1.raster         big prefix u=1024\n"
	"* DartWorker       big prefix u=512\n";

static DEFINE_SPINLOCK(sa_lock);
static struct sa_table	 sa_tab;
static DEFINE_STATIC_KEY_FALSE(sa_active);
static struct workqueue_struct *sa_wq;
static atomic_t		 sa_pending_cnt = ATOMIC_INIT(0);
static unsigned int	 sa_scene_cur = SA_SCENE_IDLE;
static bool		 sa_uclamp_on = true;
static bool		 sa_armed;		/* 延时武装，避开开机早期 */
static bool		 sa_enabled = true;	/* mod：用户态总开关（见 enabled 参数） */
static bool		 sa_inited;
static DEFINE_MUTEX(sa_enable_mutex);

static void sa_periodic_work(struct work_struct *w);
/*
 * mod2：可延迟的定时器 —— CPU 空闲（息屏）时不为它单独唤醒，下次醒来再跑。
 * 由 sa_update_active() 随钩子一起启停：关闭、清空规则表时不再空转。
 */
static DECLARE_DEFERRABLE_WORK(sa_periodic, sa_periodic_work);

/*
 * 钩子是否工作：用户开着、已武装、规则表非空。可能睡眠；调用者持有
 * sa_enable_mutex。mod2：定时重扫也在这里启停（enable、clear、换表、武装
 * 都经过这里）；同步取消，返回后它不会再跑一轮（它不拿 sa_enable_mutex）。
 */
static void sa_update_active(void)
{
	if (READ_ONCE(sa_enabled) && READ_ONCE(sa_armed) && sa_tab.nr) {
		static_branch_enable(&sa_active);
		mod_delayed_work(system_wq, &sa_periodic,
				 msecs_to_jiffies(SA_RESWEEP_MS));
	} else {
		static_branch_disable(&sa_active);
		cancel_delayed_work_sync(&sa_periodic);
	}
}

static struct dentry	*sa_debugfs;

/* ---------------------------------------------------------------- 工具 */

/* mod：凭据在 RCU 下读（/proc/<tid>/comm 可改别的线程的名字，它的凭据可能同时被替换） */
static unsigned long sa_uid_of(struct task_struct *p)
{
	unsigned long uid;

	rcu_read_lock();
	uid = __kuid_val(__task_cred(p)->uid) % 100000;
	rcu_read_unlock();
	return uid;
}

static bool sa_comm_match(const struct sa_rule *r, const char *comm)
{
	if (r->comm[0] == '.' && r->comm[1] == '\0')
		return true;
	if (r->match == SA_MATCH_EXACT)
		return !strncmp(r->comm, comm, SA_COMM_LEN);

	return !strncmp(r->comm, comm, strlen(r->comm));
}

/* 调用者需持有 sa_lock。优先级：精确 > 名前缀更长 > 兜底 */
static const struct sa_rule *sa_lookup(unsigned long uid, const char *comm)
{
	const struct sa_rule *best = NULL;
	unsigned int i;

	for (i = 0; i < sa_tab.nr; i++) {
		const struct sa_rule *r = &sa_tab.rules[i];

		if (!r->any_uid && __kuid_val(r->uid) != uid)
			continue;
		if (!(r->scenes & (1u << sa_scene_cur)))
			continue;
		if (!sa_comm_match(r, comm))
			continue;

		if (!best) {
			best = r;
			continue;
		}
		if (best->comm[0] == '.' && best->comm[1] == '\0') {
			best = r;
		} else if (r->comm[0] == '.' && r->comm[1] == '\0') {
			continue;
		} else if (r->match < best->match) {
			best = r;
		} else if (r->match == best->match &&
			   strlen(r->comm) > strlen(best->comm)) {
			best = r;
		}
	}

	return best;
}

static inline bool sa_skip(struct task_struct *p)
{
	if (!p || (p->flags & PF_KTHREAD))
		return true;
	/* mod2：DEADLINE 也不碰（改亲和性会绕过它的带宽检查） */
	if (p->policy == SCHED_FIFO || p->policy == SCHED_RR ||
	    p->policy == SCHED_DEADLINE)
		return true;
	return false;
}

static void sa_mask_to_str(const struct cpumask *m, char *buf, size_t len)
{
	int cpu, n = 0;

	buf[0] = '\0';
	for_each_cpu(cpu, m) {
		n += scnprintf(buf + n, len - n, "%s%d", n ? "," : "", cpu);
		if (n >= len)
			break;
	}
	if (!n)
		scnprintf(buf, len, "-");
}

static int sa_parse_mask(const char *str, struct cpumask *mask)
{
	if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
		unsigned long long v;
		int cpu;

		if (kstrtoull(str + 2, 16, &v))
			return -EINVAL;
		cpumask_clear(mask);
		for_each_set_bit(cpu, (unsigned long *)&v, 64) {
			if (cpu >= nr_cpu_ids)
				break;
			cpumask_set_cpu(cpu, mask);
		}
		return 0;
	}
	/* mod：文档写的是 "0-3" 这种列表格式；cpumask_parse() 只认十六进制 */
	return cpulist_parse(str, mask);
}

static int sa_resolve_mask(struct sa_table *t, const char *tok,
			   struct cpumask *out)
{
	unsigned int i;

	for (i = 0; i < t->nr_classes; i++) {
		if (!strcmp(t->classes[i].name, tok)) {
			cpumask_copy(out, t->classes[i].mask);
			return 0;
		}
	}
	return sa_parse_mask(tok, out);
}

/* 支持 "touch"、"touch,boost"、"all" */
static unsigned int sa_parse_scenes(const char *tok)
{
	unsigned int mask = 0;
	char buf[32];
	char *p, *one;

	if (!tok || !*tok || !strcmp(tok, "all"))
		return SA_SCENE_ALL;

	strscpy(buf, tok, sizeof(buf));
	p = buf;
	while ((one = strsep(&p, ","))) {
		if (!strcmp(one, "idle"))
			mask |= 1u << SA_SCENE_IDLE;
		else if (!strcmp(one, "touch"))
			mask |= 1u << SA_SCENE_TOUCH;
		else if (!strcmp(one, "boost"))
			mask |= 1u << SA_SCENE_BOOST;
		else if (!strcmp(one, "all"))
			mask = SA_SCENE_ALL;
	}
	return mask ? mask : SA_SCENE_ALL;
}

/* ------------------------------------------------------- 工作队列应用 */

/*
 * 用 sched_setattr_nocheck 设 uclamp_min：让 WALT/schedutil 立刻把线程
 * 当成"需要满算力"来对待 —— 比 Uperf 直接给 RT 98 温和，出错最坏是费电。
 */
/*
 * 只改 uclamp_min，调度策略和优先级保持原样。不受 sa_uclamp_on 控制；
 * 还原时也用它。返回是否真的写入。
 *
 * mod：SCHED_FLAG_KEEP_POLICY / KEEP_PARAMS 的"保持"语义只在系统调用入口
 * 里实现，sched_setattr_nocheck() 直接用 attr->sched_policy —— 以前传
 * SCHED_NORMAL，会把 SCHED_BATCH / SCHED_IDLE 线程改成 SCHED_NORMAL。
 * 现在传线程自己的策略和参数（KEEP_PARAMS 仍让内核不改参数）。
 * allow_rt：还原时 RT 线程也要写回原值（HyperOS xr_qs 会把渲染线程临时
 * 提到 RT），接管时则不碰 RT。
 */
static bool __sa_set_uclamp_once(struct task_struct *p, u32 min, bool allow_rt,
				 int *err)
{
	struct sched_attr attr = {
		.size		= sizeof(attr),
		.sched_flags	= SCHED_FLAG_UTIL_CLAMP_MIN |
				  SCHED_FLAG_KEEP_PARAMS,
		.sched_util_min	= min_t(u32, min, 1024),
	};
	int policy;

	*err = 0;
	if (!p || (p->flags & PF_KTHREAD))
		return false;

	/*
	 * mod2：传了策略，__sched_setscheduler() 就按 attr 的标志重设
	 * sched_reset_on_fork（core.c 里在 KEEP_PARAMS 判断之前），不带上
	 * 这个标志会把线程原有的 SCHED_RESET_ON_FORK 清掉。
	 */
	if (p->sched_reset_on_fork)	/* 位域：不能 READ_ONCE */
		attr.sched_flags |= SCHED_FLAG_RESET_ON_FORK;

	policy = READ_ONCE(p->policy);
	switch (policy) {
	case SCHED_NORMAL:
	case SCHED_BATCH:
	case SCHED_IDLE:
		attr.sched_nice = task_nice(p);
		break;
	case SCHED_FIFO:
	case SCHED_RR:
		if (!allow_rt)
			return false;
		attr.sched_priority = READ_ONCE(p->rt_priority);
		break;
	default:			/* DEADLINE 等一律不碰 */
		return false;
	}
	attr.sched_policy = policy;

	*err = sched_setattr_nocheck(p, &attr);
	return *err == 0;
}

/*
 * mod2：读策略和写入之间线程可能刚好在 RT 与普通之间切换（HyperOS 临时
 * 提 RT），参数对不上会返回 -EINVAL；重读一次再写。还原失败的话 uclamp_min
 * 就会一直停在 1024。
 */
static bool __sa_set_uclamp(struct task_struct *p, u32 min, bool allow_rt)
{
	int err;

	if (__sa_set_uclamp_once(p, min, allow_rt, &err))
		return true;
	return err == -EINVAL && __sa_set_uclamp_once(p, min, allow_rt, &err);
}

static inline bool sa_is_rt(struct task_struct *p)
{
	return p->policy == SCHED_FIFO || p->policy == SCHED_RR;
}

/*
 * mod2：前台资格。规则表定义了 "fg" 类时，线程所在 cpuset（@allowed）必须含有
 * fg 中的某个核才接管；没定义 fg 就不限制（旧规则表的行为不变）。
 */
static bool sa_fg_ok(const struct cpumask *allowed)
{
	bool ok = true;
	unsigned int i;

	spin_lock(&sa_lock);
	for (i = 0; i < sa_tab.nr_classes; i++) {
		if (!strcmp(sa_tab.classes[i].name, "fg")) {
			ok = cpumask_intersects(allowed, sa_tab.classes[i].mask);
			break;
		}
	}
	spin_unlock(&sa_lock);
	return ok;
}

/* ---------------------------------------------------------- 接管登记 */

/*
 * 被我们改过亲和性/uclamp 的线程，按 pid 登记。
 *   start_time  防 pid 复用后把新线程误认成旧线程
 *   orig_umin   接管前的 uclamp_min，还原时写回
 * 写入只在 sa_wq（有序）和 debugfs 写路径，由 sa_mark_mutex 串行；
 * 钩子里只在 RCU 下 xa_load() 读取。
 */
struct sa_mark {
	u64		start_time;
	u32		orig_umin;
	bool		uclamp_set;
	struct rcu_head	rcu;
};

static DEFINE_XARRAY(sa_marks);
static DEFINE_MUTEX(sa_mark_mutex);

/* 调用者需在 RCU 读侧，或持有 sa_mark_mutex */
static struct sa_mark *sa_mark_find(struct task_struct *p)
{
	struct sa_mark *m = xa_load(&sa_marks, p->pid);

	return (m && m->start_time == p->start_time) ? m : NULL;
}

static bool sa_is_marked(struct task_struct *p)
{
	bool ret;

	rcu_read_lock();
	ret = sa_mark_find(p) != NULL;
	rcu_read_unlock();
	return ret;
}

static inline u32 sa_cur_umin(struct task_struct *p)
{
#ifdef CONFIG_UCLAMP_TASK
	return p->uclamp_req[UCLAMP_MIN].value;
#else
	return 0;
#endif
}

/*
 * mod：被接管线程新建的线程会继承亲和性（cpuset_fork() 把父线程的
 * cpus_ptr 原样设给子线程）和 uclamp_min。以前没人管这些子线程：实测桌面
 * 100 个线程里 43 个被 1.ui 带到了 6-7 核上，永远不会放回。
 *
 * android_vh_dup_task_struct（普通 hook，不占 restricted 槽）里按子线程的
 * task_struct 指针登记到 sa_inherit；这时子线程还没有 pid，cpuset_fork()
 * 也还没跑，所以真正的处理放在它改名时或下次扫描时（工作队列里）：命中
 * 规则就正常接管，否则放回 cpuset 掩码、uclamp_min 写回。
 * 线程释放时（android_vh_free_task，可能在软中断里）删除登记，所以锁用
 * XA_FLAGS_LOCK_IRQ。值编码：bit 0-10 父线程接管前的 uclamp_min，bit 11-21
 * 子线程继承到的 uclamp_min。
 */
static DEFINE_XARRAY_FLAGS(sa_inherit, XA_FLAGS_LOCK_IRQ);

#define SA_INH_ORIG(v)		((u32)((v) & 0x7ff))
#define SA_INH_GOT(v)		((u32)(((v) >> 11) & 0x7ff))
#define SA_INH_VAL(orig, got)	((unsigned long)(orig) | ((unsigned long)(got) << 11))

static inline bool sa_is_inherited(struct task_struct *p)
{
	return !xa_empty(&sa_inherit) && xa_load(&sa_inherit, (unsigned long)p);
}

/* 取出并删除 p 的继承登记；有则返回 true */
static bool sa_take_inherit(struct task_struct *p, u32 *orig, u32 *got)
{
	void *e;

	if (xa_empty(&sa_inherit))
		return false;
	e = xa_erase_irq(&sa_inherit, (unsigned long)p);
	if (!e || !xa_is_value(e))
		return false;
	*orig = SA_INH_ORIG(xa_to_value(e));
	*got = SA_INH_GOT(xa_to_value(e));
	return true;
}

/* 亲和性放回所在 cpuset 的掩码 */
static void sa_restore_mask(struct task_struct *p)
{
	cpumask_var_t mask;

	if (!alloc_cpumask_var(&mask, GFP_KERNEL))
		return;
	cpuset_cpus_allowed(p, mask);
	if (!cpumask_equal(&p->cpus_mask, mask))
		set_cpus_allowed_ptr(p, mask);
	free_cpumask_var(mask);
}

/* 继承来的接管还原：uclamp_min 还是继承到的值才写回（别人改过就不动） */
static void sa_restore_inherited(struct task_struct *p, u32 orig, u32 got)
{
	sa_restore_mask(p);
	if (got != orig && sa_cur_umin(p) == got)
		__sa_set_uclamp(p, orig, true);
}

/* 还原单个线程：亲和性回到所在 cpuset，uclamp_min 写回原值。持有 sa_mark_mutex。 */
static void sa_restore(struct task_struct *p, const struct sa_mark *m)
{
	sa_restore_mask(p);
	if (m->uclamp_set)
		__sa_set_uclamp(p, m->orig_umin, true);
}

/* 注销 p 的登记并还原（调用者持有 sa_mark_mutex） */
static void sa_drop_mark(struct task_struct *p, struct sa_mark *m)
{
	xa_erase(&sa_marks, p->pid);
	sa_restore(p, m);
	kfree_rcu(m, rcu);
}

/*
 * 接管：设亲和性 + uclamp，并登记（已登记的保留最初的 orig_umin）。
 * 可能睡眠，只在工作队列里调用。hit 非空时，亲和性有变化则 +1。
 *
 * mod：
 * - 目标 = 规则掩码 ∩ 线程所在 cpuset。set_cpus_allowed_ptr() 不检查
 *   cpuset，以前后台应用（background = 0-3）的渲染线程也被钉到 6-7 并
 *   拉满 uclamp，应用切到后台后 cpuset 放回 0-3，15 秒后的重扫又钉回去。
 *   交集为空（后台）就不接管，已接管的还原。
 * - 期望的 uclamp_min 为 0（规则没写 u=，或 uclamp 开关关闭）而之前设过
 *   时写回原值；以前关掉 uclamp 开关不会撤销已设的值。
 */
static void sa_pin(struct task_struct *p, const struct cpumask *mask,
		   u32 umin, unsigned int *hit)
{
	struct sa_mark *m, *old;
	cpumask_var_t target;
	u32 orig, got = 0;
	bool inherited, uset = false, had_uclamp, changed = false;

	if (!alloc_cpumask_var(&target, GFP_KERNEL))
		return;

	mutex_lock(&sa_mark_mutex);
	old = sa_mark_find(p);
	inherited = sa_take_inherit(p, &orig, &got);
	if (old)
		orig = old->orig_umin;
	else if (!inherited)
		orig = sa_cur_umin(p);

	cpuset_cpus_allowed(p, target);
	/* mod2：不在前台 cpuset（见 fg 类）或交集为空：不接管，已接管的还原 */
	if (!sa_fg_ok(target) || !cpumask_and(target, target, mask)) {
		if (old)
			sa_drop_mark(p, old);
		else if (inherited)
			sa_restore_inherited(p, orig, got);
		goto out;
	}

	/*
	 * mod：先登记、再改亲和性。以前顺序相反：线程刚被钉到大核、登记还没
	 * 写入时新建的子线程，dup 钩子找不到父线程的登记，继承来的接管就
	 * 永远不会被放回（QEMU 测试里复现过）。uclamp_set 按"这次是否要设"
	 * 预先记下：写入失败时它为真也无害（还原时写回的就是当前值）。
	 */
	uset = umin && READ_ONCE(sa_uclamp_on);
	/*
	 * mod2：下面替换登记时 old 会交给 kfree_rcu()，而之后的
	 * set_cpus_allowed_ptr() 可能睡眠，宽限期一过 old 就被释放 ——
	 * 先把还要用的字段记下来（以前之后再读 old->uclamp_set，释放后使用）。
	 */
	had_uclamp = old && old->uclamp_set;
	if (!old || old->uclamp_set != uset) {
		struct sa_mark *prev;

		m = kmalloc(sizeof(*m), GFP_KERNEL);
		if (!m)
			goto out;		/* 记不下就不接管，免得以后还原不了 */
		m->start_time = p->start_time;
		m->orig_umin = orig;
		m->uclamp_set = uset;
		prev = xa_store(&sa_marks, p->pid, m, GFP_KERNEL);
		if (xa_is_err(prev)) {
			kfree(m);
			goto out;
		}
		if (prev)
			kfree_rcu(prev, rcu);	/* 旧登记或 pid 复用留下的陈旧项 */
		old = NULL;			/* mod2：可能已交给 kfree_rcu() */
	}

	/* mod2：hit 按线程计（亲和性或 uclamp 有变化各算一次） */
	if (!cpumask_equal(&p->cpus_mask, target) &&
	    !set_cpus_allowed_ptr(p, target) && hit) {
		(*hit)++;
		changed = true;
	}

	/*
	 * mod2：值没变就不写。sched_setattr 设 uclamp 每次都走 change 路径：
	 * 拿 rq 锁、把线程出队再入队；以前每 15 秒的重扫对每个接管的线程都来一遍。
	 */
	if (uset) {
		if (sa_cur_umin(p) != min_t(u32, umin, 1024) &&
		    __sa_set_uclamp(p, umin, false) && hit && !changed)
			(*hit)++;
	} else if (had_uclamp ||
		   (inherited && got != orig && sa_cur_umin(p) == got)) {
		/* 不再需要：写回原值 */
		if (__sa_set_uclamp(p, orig, true) && hit && !changed)
			(*hit)++;
	}
out:
	mutex_unlock(&sa_mark_mutex);
	free_cpumask_var(target);
}

/* 若 p 已登记（或继承了接管）则还原并注销 */
static void sa_unpin(struct task_struct *p)
{
	struct sa_mark *m;
	u32 orig, got;

	mutex_lock(&sa_mark_mutex);
	m = sa_mark_find(p);
	if (m)
		sa_drop_mark(p, m);
	if (sa_take_inherit(p, &orig, &got) && !m)
		sa_restore_inherited(p, orig, got);
	mutex_unlock(&sa_mark_mutex);
}

/* 按登记项找回线程（带引用）；线程已退出或 pid 被复用则返回 NULL */
static struct task_struct *sa_mark_task(unsigned long pid,
					const struct sa_mark *m)
{
	struct task_struct *t;

	rcu_read_lock();
	t = find_task_by_pid_ns(pid, &init_pid_ns);
	if (t && t->start_time == m->start_time && pid_alive(t))
		get_task_struct(t);
	else
		t = NULL;
	rcu_read_unlock();
	return t;
}

static void sa_apply_work(struct work_struct *w)
{
	struct sa_pending *pd = container_of(w, struct sa_pending, work);
	struct task_struct *p = pd->task;

	if (p && pid_alive(p)) {
		if (pd->revert)
			sa_unpin(p);
		/* mod2：钩子判断"开着"之后、排队之前可能刚好被关掉并已全部还原；
		 * 这里再看一次，别在还原之后又钉上去 */
		else if (static_branch_unlikely(&sa_active))
			sa_pin(p, pd->mask, pd->uclamp_min, NULL);
	}

	if (p)
		put_task_struct(p);
	free_cpumask_var(pd->mask);
	kfree(pd);
	atomic_dec(&sa_pending_cnt);
}

/* mask == NULL 表示排队一次还原 */
static void sa_queue_apply(struct task_struct *p, const struct cpumask *mask,
			   u32 uclamp_min)
{
	struct sa_pending *pd;

	if (!p)
		return;
	/* mod：不再按"掩码已相同"跳过：目标还取决于 cpuset，sa_pin() 自己判断 */
	if (atomic_read(&sa_pending_cnt) >= SA_WQ_MAX)
		return;

	pd = kzalloc(sizeof(*pd), GFP_ATOMIC);
	if (!pd)
		return;
	if (mask) {
		if (!alloc_cpumask_var(&pd->mask, GFP_ATOMIC)) {
			kfree(pd);
			return;
		}
		cpumask_copy(pd->mask, mask);
	} else {
		pd->revert = true;
	}

	pd->uclamp_min = uclamp_min;
	pd->task = p;
	get_task_struct(p);
	atomic_inc(&sa_pending_cnt);

	INIT_WORK(&pd->work, sa_apply_work);
	queue_work(sa_wq, &pd->work);
}

/*
 * 扫一遍登记表：线程已退出 / pid 被复用 → 删登记；
 * 还活着但不再命中当前规则与场景（改名、换场景、换规则）→ 还原并删登记。
 */
static unsigned int sa_sweep_marks(void)
{
	struct sa_mark *m;
	unsigned long pid;
	unsigned int restored = 0;

	mutex_lock(&sa_mark_mutex);
	xa_for_each(&sa_marks, pid, m) {
		struct task_struct *t = sa_mark_task(pid, m);
		bool keep = false;

		/*
		 * mod：HyperOS xr_qs 会把 UI/渲染线程临时提到 RT 98。RT 期间保持
		 * 现状、保留登记：以前这里当成"不再命中"，还原亲和性却跳过了
		 * uclamp（RT 不让写）再删掉登记，uclamp_min 1024 就留在线程上，
		 * 下次接管时还被当成"原值"记下，再也回不到 0。
		 */
		if (t) {
			unsigned long uid = sa_uid_of(t);

			spin_lock(&sa_lock);
			keep = (sa_is_rt(t) && !(t->flags & PF_KTHREAD)) ||
			       (!sa_skip(t) && sa_lookup(uid, t->comm));
			spin_unlock(&sa_lock);
		}
		if (keep) {
			put_task_struct(t);
			continue;
		}

		xa_erase(&sa_marks, pid);
		if (t) {
			sa_restore(t, m);
			put_task_struct(t);
			restored++;
		}
		kfree_rcu(m, rcu);
	}
	mutex_unlock(&sa_mark_mutex);
	return restored;
}

/* ------------------------------------------------------- 追溯扫描 */

/* 扫描时的掩码暂存（cpumask_var_t 形态随配置而变，动态分配更稳） */
static cpumask_var_t	*sa_batch_mask;

/*
 * 遍历现有全部线程，命中规则的重绑一次。
 * 两趟：RCU 下只做匹配并取引用，解锁后再动亲和性（后者可能睡眠）。
 */
static void sa_sweep_work(struct work_struct *w)
{
	static struct task_struct *batch[SA_MAX_SWEEP];
	static u32 batch_uclamp[SA_MAX_SWEEP];
	static bool batch_revert[SA_MAX_SWEEP];
	unsigned int n = 0, i, hit = 0, inh = 0, restored;
	struct task_struct *g, *t;

	/* mod：关闭（enable 0）后定时重扫照样在跑，以前会把线程又钉回去 */
	if (!static_branch_unlikely(&sa_active))
		return;

	rcu_read_lock();
	for_each_process_thread(g, t) {
		const struct sa_rule *r;
		unsigned long uid;

		if (n >= SA_MAX_SWEEP)
			break;
		if (sa_skip(t))
			continue;
		if (!alloc_cpumask_var(&sa_batch_mask[n], GFP_ATOMIC))
			break;

		/* 规则掩码在锁内拷贝：解锁后规则表可能被 debugfs 整体替换 */
		uid = sa_uid_of(t);
		spin_lock(&sa_lock);
		r = sa_lookup(uid, t->comm);
		if (r) {
			cpumask_copy(sa_batch_mask[n], r->mask);
			batch_uclamp[n] = r->uclamp_min;
		}
		spin_unlock(&sa_lock);
		batch_revert[n] = !r;
		/* 不命中规则的只处理继承了接管的（见 sa_inherit） */
		if (!r && !sa_is_inherited(t)) {
			free_cpumask_var(sa_batch_mask[n]);
			continue;
		}

		get_task_struct(t);
		batch[n++] = t;
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++) {
		if (pid_alive(batch[i])) {
			if (batch_revert[i]) {
				sa_unpin(batch[i]);
				inh++;
			} else {
				sa_pin(batch[i], sa_batch_mask[i],
				       batch_uclamp[i], &hit);
			}
		}
		put_task_struct(batch[i]);
		free_cpumask_var(sa_batch_mask[i]);
	}

	/* 不再命中的已接管线程放回去，顺带清理已退出线程的登记 */
	restored = sa_sweep_marks();

	/* mod2：每 15 秒一行会刷满内核日志；只在真的改了什么时打印 */
	if (hit || restored || inh)
		pr_info("sweep: %u matched, %u re-applied, %u restored, %u inherited released (scene=%u)\n",
			n - inh, hit, restored, inh, sa_scene_cur);
	else
		pr_debug("sweep: %u matched, nothing changed (scene=%u)\n",
			 n, sa_scene_cur);
}


static DECLARE_WORK(sa_sweep, sa_sweep_work);

/*
 * 定时重扫：替代原来挂在调度器临界区的两个纠偏钩子。
 * cpuset / 厂商调度可能在我们之后放宽掩码，这里每隔一段时间把命中规则的
 * 线程重新对齐一次。全程只走工作队列，不碰 rq 锁。
 */
static void sa_periodic_work(struct work_struct *w)
{
	/* mod2：钩子停着（关闭、清空规则表）就不再重排，由 sa_update_active() 重启 */
	if (!static_branch_unlikely(&sa_active))
		return;
	queue_work(sa_wq, &sa_sweep);
	schedule_delayed_work(&sa_periodic, msecs_to_jiffies(SA_RESWEEP_MS));
}

/*
 * 开机早期（init、zygote、system_server 起来之前）系统非常敏感，
 * 那时候去改亲和性/uclamp 容易出问题。延时到 T+8s 再开始工作，
 * 期间新建的线程由随后的全量扫描补齐。
 */
static void sa_arm_work(struct work_struct *w)
{
	mutex_lock(&sa_enable_mutex);
	WRITE_ONCE(sa_armed, true);
	sa_update_active();
	mutex_unlock(&sa_enable_mutex);
	pr_info("armed at T+%ums (%u rules, %s)\n", SA_ARM_MS, sa_tab.nr,
		READ_ONCE(sa_enabled) ? "enabled" : "disabled");
	/* mod2：定时重扫已由 sa_update_active() 按需启动 */
	if (static_branch_unlikely(&sa_active))
		queue_work(sa_wq, &sa_sweep);
}

static DECLARE_DELAYED_WORK(sa_arm, sa_arm_work);





/*
 * 还原：把登记过的线程全部放回各自 cpuset 的掩码，uclamp_min 写回原值。
 * clear / reset / enable 0 之前调用，否则线程会停在我们上次设置的簇上。
 */
static void sa_revert_work(struct work_struct *w)
{
	static struct task_struct *batch[SA_MAX_SWEEP];
	struct task_struct *g, *t;
	struct sa_mark *m;
	unsigned long pid;
	unsigned int n = 0, k = 0, i;

	mutex_lock(&sa_mark_mutex);
	xa_for_each(&sa_marks, pid, m) {
		t = sa_mark_task(pid, m);

		xa_erase(&sa_marks, pid);
		if (t) {
			sa_restore(t, m);
			put_task_struct(t);
			n++;
		}
		kfree_rcu(m, rcu);
	}
	mutex_unlock(&sa_mark_mutex);

	/* mod：继承了接管的线程也放回去（登记按指针，要从线程表里找） */
	if (!xa_empty(&sa_inherit)) {
		rcu_read_lock();
		for_each_process_thread(g, t) {
			if (k >= SA_MAX_SWEEP)
				break;
			if (sa_is_inherited(t)) {
				get_task_struct(t);
				batch[k++] = t;
			}
		}
		rcu_read_unlock();
		for (i = 0; i < k; i++) {
			if (pid_alive(batch[i]))
				sa_unpin(batch[i]);
			put_task_struct(batch[i]);
		}
	}

	pr_info("revert: %u task(s) restored, %u inherited\n", n, k);
}

static DECLARE_WORK(sa_revert, sa_revert_work);

/*
 * 还原全部。mod：放到有序工作队列里执行并等它完成，排在前面的接管先跑完，
 * 不会在还原之后又把线程钉上去；也和扫描共用的静态数组互斥。
 */
static void sa_revert_all(void)
{
	queue_work(sa_wq, &sa_revert);
	flush_work(&sa_revert);
}

/* mod：总开关（sysfs 参数 enabled） */
static void sa_set_enabled(bool on)
{
	mutex_lock(&sa_enable_mutex);
	WRITE_ONCE(sa_enabled, on);
	sa_update_active();
	mutex_unlock(&sa_enable_mutex);

	/* 钩子已停；还原排在已入队的接管之后，不会被它们盖掉 */
	if (on)
		queue_work(sa_wq, &sa_sweep);
	else
		sa_revert_all();	/* 定时重扫已在 sa_update_active() 里停掉 */
	pr_info("%s\n", on ? "enabled" : "disabled (all tasks restored)");
}

/* ------------------------------------------------------------- 钩子 */

/*
 * 按当前名字重新判断一个线程：命中规则就（重新）接管，否则若被我们接管过
 * 或继承了接管就还原。改名钩子和 cpuset 迁移钩子共用。
 */
static void sa_evaluate(struct task_struct *p)
{
	const struct sa_rule *r = NULL;
	cpumask_var_t mask;
	unsigned long uid;
	u32 uclamp = 0;

	if (!static_branch_unlikely(&sa_active))
		return;
	if (sa_skip(p))
		return;

	if (!alloc_cpumask_var(&mask, GFP_ATOMIC))
		return;

	uid = sa_uid_of(p);
	spin_lock(&sa_lock);
	r = sa_lookup(uid, p->comm);
	if (r) {
		cpumask_copy(mask, r->mask);
		uclamp = r->uclamp_min;
	}
	spin_unlock(&sa_lock);

	if (r)
		sa_queue_apply(p, mask, uclamp);
	else if (sa_is_marked(p) || sa_is_inherited(p))
		sa_queue_apply(p, NULL, 0);	/* 不再命中：还原 */
	free_cpumask_var(mask);
}

static void sa_on_set_task_comm(void *data, struct task_struct *p, bool exec)
{
	sa_evaluate(p);
}

/*
 * mod：进出 cpuset（应用切前台/后台）时立即重新判断：cpuset_attach 已把
 * 亲和性设成新 cpuset 的掩码，sa_pin() 再按"规则 ∩ cpuset"接管或还原。
 * 以前要等最多 15 秒的定时重扫。普通 hook，cpuset_mutex 下调用，这里只排队。
 */
static void sa_on_cpuset_attach(void *data, struct cgroup_subsys_state *css,
				struct task_struct *p)
{
	sa_evaluate(p);
}

/* mod：记下被接管线程（或已继承接管的线程）新建的子线程，见 sa_inherit */
static void sa_on_dup_task(void *data, struct task_struct *tsk,
			   struct task_struct *orig)
{
	unsigned long v = 0;
	struct sa_mark *m;
	bool found = false;
	void *e;

	if (!static_branch_unlikely(&sa_active))
		return;
	if (!orig || (orig->flags & PF_KTHREAD))
		return;

	rcu_read_lock();
	m = sa_mark_find(orig);
	if (m) {
		v = SA_INH_VAL(m->uclamp_set ? m->orig_umin : sa_cur_umin(orig),
			       sa_cur_umin(orig));
		found = true;
	} else if (!xa_empty(&sa_inherit)) {
		e = xa_load(&sa_inherit, (unsigned long)orig);
		if (e && xa_is_value(e)) {	/* 孙线程：沿用父线程的原值 */
			v = SA_INH_VAL(SA_INH_ORIG(xa_to_value(e)),
				       sa_cur_umin(orig));
			found = true;
		}
	}
	rcu_read_unlock();

	/* dup_task_struct() 在进程上下文、未持锁，可以睡眠分配 */
	if (found)
		xa_store_irq(&sa_inherit, (unsigned long)tsk, xa_mk_value(v),
			     GFP_KERNEL);
}

/* 线程释放（可能在 RCU 软中断里）：删掉按指针的继承登记 */
static void sa_on_free_task(void *data, struct task_struct *p)
{
	unsigned long flags;

	if (xa_empty(&sa_inherit))
		return;
	xa_lock_irqsave(&sa_inherit, flags);
	__xa_erase(&sa_inherit, (unsigned long)p);
	xa_unlock_irqrestore(&sa_inherit, flags);
}

/* ------------------------------------------------------------- 解析装载 */

static void sa_free_table(struct sa_table *t)
{
	unsigned int i;

	for (i = 0; i < t->nr; i++)
		free_cpumask_var(t->rules[i].mask);
	for (i = 0; i < t->nr_classes; i++)
		free_cpumask_var(t->classes[i].mask);
	kfree(t->rules);
	t->rules = NULL;
	t->nr = 0;
	t->nr_classes = 0;
}

/*
 * 解析并安装一张规则表（内建默认表与用户写入共用）。
 * text 由调用者保证以 NUL 结尾且可写。
 */
static int sa_load_table(char *text)
{
	struct sa_table new = { };
	char *cursor = text, *line;
	int ret = 0;

	new.rules = kcalloc(SA_MAX_RULES, sizeof(*new.rules), GFP_KERNEL);
	if (!new.rules)
		return -ENOMEM;

	while ((line = strsep(&cursor, "\n"))) {
		/* mod2：t1 要比线程名长：以前 %15s 只读 15 个字符，16 个字符的
		 * "SurfaceSwapChain" 剩下的 "n" 被当成掩码，整条规则被丢掉 */
		char t0[32] = { }, t1[32] = { }, t2[SA_MASK_BUF] = { };
		char t3[16] = { }, t4[24] = { }, t5[16] = { };
		int nf;

		if (!*line || *line == '#' || *line == '\r')
			continue;

		nf = sscanf(line, "%31s %31s %95s %15s %23s %15s", t0, t1, t2, t3, t4, t5);

		if (!strcmp(t0, "class")) {
			struct sa_class *c;

			if (nf < 3 || new.nr_classes >= SA_MAX_CLASSES)
				continue;
			c = &new.classes[new.nr_classes];
			strscpy(c->name, t1, sizeof(c->name));
			if (!zalloc_cpumask_var(&c->mask, GFP_KERNEL)) {
				ret = -ENOMEM;
				goto out;
			}
			if (sa_resolve_mask(&new, t2, c->mask)) {
				free_cpumask_var(c->mask);
				continue;
			}
			cpumask_and(c->mask, c->mask, cpu_present_mask);
			if (cpumask_empty(c->mask)) {
				free_cpumask_var(c->mask);
				continue;
			}
			new.nr_classes++;
			continue;
		}

		if (nf < 3 || new.nr >= SA_MAX_RULES)
			continue;

		{
			struct sa_rule *r = &new.rules[new.nr];
			unsigned int uid = 0;

			if (!strcmp(t0, "*")) {
				r->any_uid = true;
			} else if (kstrtouint(t0, 10, &uid)) {
				continue;
			}
			r->uid = KUIDT_INIT(uid);
			/* 线程名最多 15 个字符，规则名同样截到 15 个（截断的线程名照样命中） */
			strscpy(r->comm, t1, SA_COMM_LEN);

			/* t3: exact/prefix 或直接写场景；含 u= 的 token 视为 uclamp */
			if (!strcmp(t3, "prefix")) {
				r->match = SA_MATCH_PREFIX;
			} else if (!strcmp(t3, "exact")) {
				r->match = SA_MATCH_EXACT;
			} else {
				r->match = SA_MATCH_EXACT;
			}

			/* 从 t3/t4/t5 里挑出场景与 uclamp */
			r->scenes = SA_SCENE_ALL;
			r->uclamp_min = 0;
			{
				const char *toks[3];
				int ti;

				toks[0] = (!strcmp(t3, "prefix") ||
					   !strcmp(t3, "exact")) ? NULL : t3;
				toks[1] = t4;
				toks[2] = t5;
				for (ti = 0; ti < 3; ti++) {
					const char *tk = toks[ti];

					if (!tk || !*tk)
						continue;
					if (tk[0] == 'u' && tk[1] == '=') {
						u32 v = 0;

						if (!kstrtou32(tk + 2, 10, &v))
							r->uclamp_min =
								min_t(u32, v, 1024);
					} else if (!strncmp(tk, "all", 3) ||
						   !strncmp(tk, "idle", 4) ||
						   !strncmp(tk, "touch", 5) ||
						   !strncmp(tk, "boost", 5)) {
						r->scenes = sa_parse_scenes(tk);
					}
				}
			}

			if (!zalloc_cpumask_var(&r->mask, GFP_KERNEL)) {
				ret = -ENOMEM;
				goto out;
			}
			if (sa_resolve_mask(&new, t2, r->mask)) {
				free_cpumask_var(r->mask);
				continue;
			}
			cpumask_and(r->mask, r->mask, cpu_present_mask);
			if (cpumask_empty(r->mask)) {
				free_cpumask_var(r->mask);
				continue;
			}
			new.nr++;
		}
	}

	spin_lock(&sa_lock);
	sa_free_table(&sa_tab);
	sa_tab = new;
	spin_unlock(&sa_lock);

	mutex_lock(&sa_enable_mutex);
	sa_update_active();
	mutex_unlock(&sa_enable_mutex);

	pr_info("table loaded: %u rule(s), %u class(es)\n",
		sa_tab.nr, sa_tab.nr_classes);
	return 0;

out:
	sa_free_table(&new);
	return ret;
}

/* ------------------------------------------------------------- debugfs */

static int sa_rules_show(struct seq_file *m, void *v)
{
	char buf[SA_MASK_BUF];
	unsigned int i;

	spin_lock(&sa_lock);
	seq_printf(m, "# scene=%s rules=%u classes=%u pending=%d%s\n",
		   sa_scene_cur == SA_SCENE_IDLE ? "idle" :
		   sa_scene_cur == SA_SCENE_TOUCH ? "touch" : "boost",
		   sa_tab.nr, sa_tab.nr_classes, atomic_read(&sa_pending_cnt),
		   static_branch_unlikely(&sa_active) ? "" : " (inactive)");

	for (i = 0; i < sa_tab.nr_classes; i++) {
		sa_mask_to_str(sa_tab.classes[i].mask, buf, sizeof(buf));
		seq_printf(m, "class %s %s\n", sa_tab.classes[i].name, buf);
	}
	for (i = 0; i < sa_tab.nr; i++) {
		const struct sa_rule *r = &sa_tab.rules[i];
		char scenebuf[32] = "";
		char ubuf[16] = "";

		sa_mask_to_str(r->mask, buf, sizeof(buf));
		if (r->scenes & (1u << SA_SCENE_IDLE))
			strlcat(scenebuf, "idle,", sizeof(scenebuf));
		if (r->scenes & (1u << SA_SCENE_TOUCH))
			strlcat(scenebuf, "touch,", sizeof(scenebuf));
		if (r->scenes & (1u << SA_SCENE_BOOST))
			strlcat(scenebuf, "boost,", sizeof(scenebuf));
		if (scenebuf[0])
			scenebuf[strlen(scenebuf) - 1] = '\0';

		if (r->uclamp_min)
			snprintf(ubuf, sizeof(ubuf), " u=%u", r->uclamp_min);
		else
			ubuf[0] = '\0';

		if (r->any_uid)
			seq_printf(m, "* %s %s %s %s%s\n", r->comm, buf,
				   r->match == SA_MATCH_PREFIX ? "prefix" : "exact",
				   scenebuf, ubuf);
		else
			seq_printf(m, "%u %s %s %s %s%s\n", __kuid_val(r->uid),
				   r->comm, buf,
				   r->match == SA_MATCH_PREFIX ? "prefix" : "exact",
				   scenebuf, ubuf);
	}
	spin_unlock(&sa_lock);
	return 0;
}

static int sa_rules_open(struct inode *inode, struct file *file)
{
	return single_open(file, sa_rules_show, NULL);
}

static ssize_t sa_rules_write(struct file *file, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char *kbuf;
	int ret;

	if (!count || count > 128 * 1024)
		return -EINVAL;

	kbuf = memdup_user_nul(ubuf, count);
	if (IS_ERR(kbuf))
		return PTR_ERR(kbuf);

	strim(kbuf);

	if (!strncmp(kbuf, "clear", 5)) {
		/* 先停钩子、清表，再还原（还原排在已入队的接管之后） */
		spin_lock(&sa_lock);
		sa_free_table(&sa_tab);
		spin_unlock(&sa_lock);
		mutex_lock(&sa_enable_mutex);
		sa_update_active();
		mutex_unlock(&sa_enable_mutex);
		sa_revert_all();
		pr_info("cleared (disabled)\n");
		kfree(kbuf);
		return count;
	}

	if (!strncmp(kbuf, "reset", 5)) {
		char *copy = kstrdup(sa_default_rules, GFP_KERNEL);

		if (!copy) {
			kfree(kbuf);
			return -ENOMEM;
		}
		sa_revert_all();
		ret = sa_load_table(copy);
		kfree(copy);
		kfree(kbuf);
		if (ret)
			return ret;
		queue_work(sa_wq, &sa_sweep);
		return count;
	}

	ret = sa_load_table(kbuf);
	kfree(kbuf);
	if (ret)
		return ret;

	queue_work(sa_wq, &sa_sweep);
	return count;
}

static const struct file_operations sa_rules_fops = {
	.owner		= THIS_MODULE,
	.open		= sa_rules_open,
	.read		= seq_read,
	.write		= sa_rules_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int sa_scene_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%s\n", sa_scene_cur == SA_SCENE_IDLE ? "idle" :
			       sa_scene_cur == SA_SCENE_TOUCH ? "touch" : "boost");
	return 0;
}

static int sa_scene_open(struct inode *inode, struct file *file)
{
	return single_open(file, sa_scene_show, NULL);
}

static ssize_t sa_scene_write(struct file *file, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char buf[16] = { };
	unsigned int s;

	if (!count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[strnlen(buf, sizeof(buf))] = '\0';
	strim(buf);

	if (!strncmp(buf, "idle", 4))
		s = SA_SCENE_IDLE;
	else if (!strncmp(buf, "touch", 5))
		s = SA_SCENE_TOUCH;
	else if (!strncmp(buf, "boost", 5))
		s = SA_SCENE_BOOST;
	else
		return -EINVAL;

	if (s != sa_scene_cur) {
		sa_scene_cur = s;
		pr_info("scene -> %s\n", buf);
		queue_work(sa_wq, &sa_sweep);
	}
	return count;
}

static const struct file_operations sa_scene_fops = {
	.owner		= THIS_MODULE,
	.open		= sa_scene_open,
	.read		= seq_read,
	.write		= sa_scene_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static ssize_t sa_apply_write(struct file *file, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	queue_work(sa_wq, &sa_sweep);
	return count;
}

static const struct file_operations sa_apply_fops = {
	.owner		= THIS_MODULE,
	.write		= sa_apply_write,
};


static int sa_dump_show(struct seq_file *m, void *v)
{
	struct task_struct *g, *t;
	unsigned int n = 0;

	seq_printf(m, "%-7s %-16s %-14s %-9s %s\n",
		   "pid", "comm", "cpus_allowed", "uclamp_eff", "命中规则");
	rcu_read_lock();
	for_each_process_thread(g, t) {
		const struct sa_rule *r;
		char buf[SA_MASK_BUF], rcomm[SA_COMM_LEN];

		if (sa_skip(t))
			continue;
		spin_lock(&sa_lock);
		r = sa_lookup(sa_uid_of(t), t->comm);
		/* mod2：解锁后规则表可能被整体替换释放，名字在锁内拷贝 */
		if (r)
			strscpy(rcomm, r->comm, sizeof(rcomm));
		spin_unlock(&sa_lock);
		if (!r)
			continue;

		sa_mask_to_str(&t->cpus_mask, buf, sizeof(buf));
		seq_printf(m, "%-7d %-16s %-14s %-9lu %s\n",
			   t->pid, t->comm, buf,
			   uclamp_eff_value(t, 0), rcomm);
		if (++n >= 200)
			break;
	}
	rcu_read_unlock();
	seq_printf(m, "\n# %u task(s) matched\n", n);
	return 0;
}

static int sa_dump_open(struct inode *inode, struct file *file)
{
	return single_open(file, sa_dump_show, NULL);
}

static const struct file_operations sa_dump_fops = {
	.owner		= THIS_MODULE,
	.open		= sa_dump_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ------------------------------------------------------------- 模块入口 */

static int __init sa_init(void)
{
	int ret = -ENOMEM;
	char *copy;

	/* 有序队列：同一线程的"接管"和"还原"必须按提交顺序执行 */
	sa_wq = alloc_ordered_workqueue("sa-sched", WQ_HIGHPRI);
	if (!sa_wq)
		return -ENOMEM;

	sa_batch_mask = kcalloc(SA_MAX_SWEEP, sizeof(cpumask_var_t), GFP_KERNEL);
	if (!sa_batch_mask)
		goto err_wq;

	sa_debugfs = debugfs_create_dir("strelitzia_scheduling", NULL);
	debugfs_create_file("rules", 0600, sa_debugfs, NULL, &sa_rules_fops);
	debugfs_create_file("scene", 0600, sa_debugfs, NULL, &sa_scene_fops);
	debugfs_create_file("apply", 0200, sa_debugfs, NULL, &sa_apply_fops);
	debugfs_create_file("dump", 0400, sa_debugfs, NULL, &sa_dump_fops);

	/* 内建默认规则：开机即生效，不需要任何用户态配合 */
	copy = kstrdup(sa_default_rules, GFP_KERNEL);
	if (copy) {
		ret = sa_load_table(copy);
		kfree(copy);
		if (ret)
			pr_err("builtin rules failed: %d\n", ret);
	}

	/* 普通 hook 先注册：restricted 的改名钩子注册后无法撤销 */
	ret = register_trace_android_vh_free_task(sa_on_free_task, NULL);
	if (ret) {
		pr_err("register free_task failed: %d\n", ret);
		goto err;
	}
	ret = register_trace_android_vh_dup_task_struct(sa_on_dup_task, NULL);
	if (ret) {
		pr_err("register dup_task_struct failed: %d\n", ret);
		goto err_free_hook;
	}
	/* 可选：没有它只是要等定时重扫 */
	if (register_trace_android_vh_cpuset_attach_task(sa_on_cpuset_attach, NULL))
		pr_warn("register cpuset_attach_task failed (cpuset moves picked up by the periodic sweep)\n");

	ret = register_trace_android_rvh_set_task_comm(sa_on_set_task_comm, NULL);
	if (ret) {
		pr_err("register set_task_comm failed: %d\n", ret);
		unregister_trace_android_vh_cpuset_attach_task(sa_on_cpuset_attach, NULL);
		unregister_trace_android_vh_dup_task_struct(sa_on_dup_task, NULL);
		goto err_free_hook;
	}

	sa_inited = true;
	schedule_delayed_work(&sa_arm, msecs_to_jiffies(SA_ARM_MS));

	pr_info("ready (v6-mod2: builtin rules, %u entries, %s)\n", sa_tab.nr,
		READ_ONCE(sa_enabled) ? "enabled" : "disabled by strelitzia_scheduling.enabled=0");
	return 0;

err_free_hook:
	unregister_trace_android_vh_free_task(sa_on_free_task, NULL);
	tracepoint_synchronize_unregister();

err:
	debugfs_remove_recursive(sa_debugfs);
	kfree(sa_batch_mask);
err_wq:
	destroy_workqueue(sa_wq);
	return ret;
}

/*
 * mod：用户态总开关  /sys/module/strelitzia_scheduling/parameters/enabled
 *   读：1 = 开，0 = 关；root 写 0 = 停用并把所有线程还原，写 1 = 重新启用
 *   开机参数 strelitzia_scheduling.enabled=0 可默认关闭（早于 sa_init 解析，
 *   这时只记下取值）。
 */
static int sa_enabled_param_set(const char *val, const struct kernel_param *kp)
{
	bool on;
	int ret = kstrtobool(val, &on);

	if (ret)
		return ret;
	if (!READ_ONCE(sa_inited)) {
		WRITE_ONCE(sa_enabled, on);
		return 0;
	}
	sa_set_enabled(on);
	return 0;
}

static int sa_enabled_param_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%d\n", READ_ONCE(sa_enabled) ? 1 : 0);
}

static const struct kernel_param_ops sa_enabled_param_ops = {
	.set	= sa_enabled_param_set,
	.get	= sa_enabled_param_get,
};
module_param_cb(enabled, &sa_enabled_param_ops, NULL, 0644);
MODULE_PARM_DESC(enabled, "1 = per-thread affinity/uclamp rules active, 0 = off (all tasks restored)");

/*
 * mod：uclamp 开关  /sys/module/strelitzia_scheduling/parameters/uclamp
 *   1 = 按规则的 u= 设 uclamp_min（默认），0 = 只设亲和性，已设的
 *   uclamp_min 在随后的重扫里写回原值。开机参数 strelitzia_scheduling.uclamp=0。
 *   （原来在 debugfs 的 uclamp；user 版系统默认不挂 debugfs。）
 */
static int sa_uclamp_param_set(const char *val, const struct kernel_param *kp)
{
	bool on;
	int ret = kstrtobool(val, &on);

	if (ret)
		return ret;
	WRITE_ONCE(sa_uclamp_on, on);
	if (READ_ONCE(sa_inited)) {
		pr_info("uclamp %s\n", on ? "on" : "off");
		queue_work(sa_wq, &sa_sweep);
	}
	return 0;
}

static int sa_uclamp_param_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%d\n", READ_ONCE(sa_uclamp_on) ? 1 : 0);
}

static const struct kernel_param_ops sa_uclamp_param_ops = {
	.set	= sa_uclamp_param_set,
	.get	= sa_uclamp_param_get,
};
module_param_cb(uclamp, &sa_uclamp_param_ops, NULL, 0644);
MODULE_PARM_DESC(uclamp, "1 = also raise uclamp_min per rule, 0 = affinity only");

/*
 * 刻意不提供 module_exit：restricted vendor hook 注册后无法反注册，
 * 允许 rmmod 会让钩子指向已释放的代码段。内核在 exit 缺失时拒绝卸载。
 */
module_init(sa_init);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("code002-2");
MODULE_DESCRIPTION("StrelitziaApus-scheduling: builtin per-thread CPU affinity scheduler");
