/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PID_FS_H
#define _LINUX_PID_FS_H

#include <linux/pid.h>

struct dentry;

/*
 * Arunika: vendor modules see struct pid, so its layout must not change. The
 * fields that newer kernels add to it for pidfs live right behind numbers[] in
 * the same allocation; every pid cache is created with room for them.
 * init_struct_pid is static and has no such tail, but it never gets a pidfd.
 */
struct pid_ext {
	struct dentry *stashed;
	u64 ino;
};

static inline struct pid_ext *pid_ext(struct pid *pid)
{
	return (struct pid_ext *)&pid->numbers[pid->level + 1];
}

#define pid_alloc_size(levels)	\
	(struct_size_t(struct pid, numbers, (levels)) + sizeof(struct pid_ext))

struct file *pidfs_alloc_file(struct pid *pid, unsigned int flags);
void __init pidfs_init(void);

#endif /* _LINUX_PID_FS_H */
