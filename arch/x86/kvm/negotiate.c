// SPDX-License-Identifier: GPL-2.0-only
/*
 * Proof-of-concept KVM_MIGRATE_NEGOTIATE stub for VMs that have no
 * platform negotiation backend.
 *
 * The stub is controlled through the global debugfs file
 * /sys/kernel/debug/kvm/migrate_negotiate:
 *
 *  - Nothing written (or "clear"): every call returns KVM_NEGOTIATE_DONE
 *    with an empty out blob.
 *  - "N pass" or "N fail", N > 0: the blobs exchanged by source and
 *    destination carry a decimal counter.  The source's first call
 *    (in_len == 0) produces "0"; every later call parses the peer's value
 *    k and produces k + 1.  Once the produced value reaches N, the result
 *    is KVM_NEGOTIATE_DONE for "pass" or KVM_NEGOTIATE_CANCEL for "fail".
 *    A side that receives a value already >= N finishes without an out
 *    blob, as its peer has finished first.
 *
 * The stub keeps no per-VM state; the counter lives in the blobs.
 */
#include <linux/debugfs.h>
#include <linux/kstrtox.h>
#include <linux/kvm_host.h>
#include <linux/mutex.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "x86.h"

/* Large enough for any long in decimal plus a terminating NUL */
#define NEGOTIATE_BLOB_MAX	24

static DEFINE_MUTEX(negotiate_lock);
static long negotiate_target = -1;	/* < 0: not set */
static bool negotiate_pass;

static void negotiate_get_config(long *target, bool *pass)
{
	guard(mutex)(&negotiate_lock);
	*target = negotiate_target;
	*pass = negotiate_pass;
}

static int negotiate_put_blob(struct kvm_migrate_negotiate *neg, long value)
{
	char buf[NEGOTIATE_BLOB_MAX];
	int len = scnprintf(buf, sizeof(buf), "%ld", value);

	if (neg->out_len < len) {
		neg->out_len = len;
		return -ENOSPC;
	}

	if (copy_to_user(u64_to_user_ptr(neg->out_addr), buf, len))
		return -EFAULT;

	neg->out_len = len;
	return 0;
}

int kvm_migrate_negotiate_stub(struct kvm *kvm,
			       struct kvm_migrate_negotiate *neg)
{
	char buf[NEGOTIATE_BLOB_MAX];
	u32 final_result;
	long target, k, next;
	bool pass;
	int r;

	negotiate_get_config(&target, &pass);
	if (target < 0) {
		neg->out_len = 0;
		neg->result = KVM_NEGOTIATE_DONE;
		return 0;
	}

	final_result = pass ? KVM_NEGOTIATE_DONE : KVM_NEGOTIATE_CANCEL;

	if (!neg->in_len) {
		next = 0;
	} else {
		if (neg->in_len >= sizeof(buf))
			return -EINVAL;
		if (copy_from_user(buf, u64_to_user_ptr(neg->in_addr),
				   neg->in_len))
			return -EFAULT;
		buf[neg->in_len] = '\0';

		if (kstrtol(buf, 10, &k) || k < 0)
			return -EINVAL;

		/* The peer reached the target first; nothing more to send. */
		if (k >= target) {
			neg->out_len = 0;
			neg->result = final_result;
			return 0;
		}
		next = k + 1;
	}

	r = negotiate_put_blob(neg, next);
	if (r)
		return r;

	neg->result = next >= target ? final_result : KVM_NEGOTIATE_CONTINUE;
	return 0;
}

static int negotiate_ctl_show(struct seq_file *m, void *v)
{
	long target;
	bool pass;

	negotiate_get_config(&target, &pass);
	if (target < 0)
		seq_puts(m, "unset\n");
	else
		seq_printf(m, "%ld %s\n", target, pass ? "pass" : "fail");
	return 0;
}

static int negotiate_ctl_open(struct inode *inode, struct file *file)
{
	return single_open(file, negotiate_ctl_show, NULL);
}

static ssize_t negotiate_ctl_write(struct file *file, const char __user *ubuf,
				   size_t count, loff_t *ppos)
{
	char buf[32], verdict[8];
	long target;
	bool pass;

	if (count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	if (sysfs_streq(buf, "clear")) {
		target = -1;
		pass = false;
	} else {
		if (sscanf(buf, "%ld %7s", &target, verdict) != 2 || target <= 0)
			return -EINVAL;
		if (!strcmp(verdict, "pass"))
			pass = true;
		else if (!strcmp(verdict, "fail"))
			pass = false;
		else
			return -EINVAL;
	}

	scoped_guard(mutex, &negotiate_lock) {
		negotiate_target = target;
		negotiate_pass = pass;
	}

	return count;
}

static const struct file_operations negotiate_ctl_fops = {
	.owner		= THIS_MODULE,
	.open		= negotiate_ctl_open,
	.read		= seq_read,
	.write		= negotiate_ctl_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

void kvm_migrate_negotiate_debugfs_init(struct dentry *dir)
{
	debugfs_create_file("migrate_negotiate", 0600, dir, NULL,
			    &negotiate_ctl_fops);
}
