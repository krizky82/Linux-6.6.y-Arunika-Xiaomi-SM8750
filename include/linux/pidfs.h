/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PID_FS_H
#define _LINUX_PID_FS_H

#include <linux/pid.h>
#include <linux/rbtree.h>

struct dentry;
struct path;
struct super_block;
struct vfsmount;

/*
 * Arunika: vendor modules see struct pid, so its layout must not change. The
 * fields that newer kernels add to it for pidfs live right behind numbers[] in
 * the same allocation; every pid cache is created with room for them.
 * init_struct_pid is static and has no such tail, but it never gets a pidfd.
 */
struct pid_ext {
	struct dentry *stashed;
	u64 ino;
	struct rb_node ino_node;
	struct pid *pid;
};

static inline struct pid_ext *pid_ext(struct pid *pid)
{
	return (struct pid_ext *)&pid->numbers[pid->level + 1];
}

#define pid_alloc_size(levels)	\
	(struct_size_t(struct pid, numbers, (levels)) + sizeof(struct pid_ext))

struct file *pidfs_alloc_file(struct pid *pid, unsigned int flags);
void __init pidfs_init(void);

/* Look up a live pid by its pidfs inode number, takes a reference on it. */
struct pid *pidfs_ino_get_pid(u64 ino);

/*
 * Arunika: upstream has ->permission() and ->open() in export_operations for
 * these. Vendor modules know that struct, so fs/fhandle.c calls pidfs directly.
 */
bool is_pidfs_sb(const struct super_block *sb);
struct vfsmount *pidfs_get_mnt(void);
int pidfs_export_permission(unsigned int oflags);
struct file *pidfs_export_open(const struct path *path, unsigned int oflags);

#endif /* _LINUX_PID_FS_H */
