#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uar204_config.h"

/* Storage for the run-time parameters (see uar204_config.h). */
unsigned long long UAR_TARGET_CPUS;
unsigned long long UAR_KERNEL_TAG;
unsigned long long UAR_KASLR_ALIGN;
unsigned long long UAR_KASLR_MAX_SLIDE;
unsigned long long UAR_STOCK_ANON_PIPE_BUF_OPS;
unsigned long long UAR_STOCK_COMMIT_CREDS;
unsigned long long UAR_STOCK_NFULNL_LOGGER;
unsigned long long UAR_NFULNL_LOGGER_IMAGE_OFF;
unsigned long long UAR_STOCK_ROOT_USER;
unsigned long long UAR_STOCK_INIT_USER_NS;
unsigned long long UAR_STOCK_INIT_UCOUNTS;
unsigned long long UAR_STOCK_INIT_GROUPS;
unsigned long long UAR_STOCK_SECURITY;
unsigned long long UAR_STOCK_SELINUX_STATE;
unsigned long long UAR_OFF_SKB_DESTRUCTOR;
unsigned long long UAR_OFF_SKB_SK;
unsigned long long UAR_OFF_SKB_HEAD;
unsigned long long UAR_OFF_SKB_DATA;
unsigned long long UAR_OFF_SKB_TRUESIZE;
unsigned long long UAR_OFF_SKB_USERS;
unsigned long long UAR_OFF_CRED_USAGE;
unsigned long long UAR_OFF_CRED_UID;
unsigned long long UAR_OFF_CRED_GID;
unsigned long long UAR_OFF_CRED_EUID;
unsigned long long UAR_OFF_CRED_EGID;
unsigned long long UAR_OFF_CRED_FSUID;
unsigned long long UAR_OFF_CRED_FSGID;
unsigned long long UAR_OFF_CRED_CAP_INH;
unsigned long long UAR_OFF_CRED_CAP_PRM;
unsigned long long UAR_OFF_CRED_CAP_EFF;
unsigned long long UAR_OFF_CRED_CAP_BSET;
unsigned long long UAR_OFF_CRED_SECURITY;
unsigned long long UAR_OFF_CRED_USER;
unsigned long long UAR_OFF_CRED_USER_NS;
unsigned long long UAR_OFF_CRED_UCOUNTS;
unsigned long long UAR_OFF_CRED_GROUP_INFO;
unsigned long long UAR_SIZEOF_CRED;
unsigned long long UAR_OFF_SELINUX_SID;
unsigned long long UAR_OFF_SELINUX_OSID;
unsigned long long UAR_OFF_SELINUX_EXEC_SID;
unsigned long long UAR_OFF_SELINUX_ENFORCING;
unsigned long long UAR_SIZEOF_TASK_SECURITY;
unsigned long long UAR_SELINUX_SID_KERNEL;
unsigned long long UAR_SKB_FCLONE_BYTES;
unsigned long long UAR_MSG_MSG_HEADER;
unsigned long long UAR_FAKE_OBJECT_OFFSET;
unsigned long long UAR_MSG_MSG_TYPE_OFFSET;
unsigned long long UAR_MSG_SID_PATCH_OFF;
unsigned long long UAR_MSG_SID_TARGET_OFF;
unsigned long long UAR_CAP_FULLSET;

struct uar204_entry { const char *name; unsigned long long *slot; };

static struct uar204_entry uar204_entries[] = {
	{ "UAR_TARGET_CPUS", &UAR_TARGET_CPUS },
	{ "UAR_KERNEL_TAG", &UAR_KERNEL_TAG },
	{ "UAR_KASLR_ALIGN", &UAR_KASLR_ALIGN },
	{ "UAR_KASLR_MAX_SLIDE", &UAR_KASLR_MAX_SLIDE },
	{ "UAR_STOCK_ANON_PIPE_BUF_OPS", &UAR_STOCK_ANON_PIPE_BUF_OPS },
	{ "UAR_STOCK_COMMIT_CREDS", &UAR_STOCK_COMMIT_CREDS },
	{ "UAR_STOCK_NFULNL_LOGGER", &UAR_STOCK_NFULNL_LOGGER },
	{ "UAR_NFULNL_LOGGER_IMAGE_OFF", &UAR_NFULNL_LOGGER_IMAGE_OFF },
	{ "UAR_STOCK_ROOT_USER", &UAR_STOCK_ROOT_USER },
	{ "UAR_STOCK_INIT_USER_NS", &UAR_STOCK_INIT_USER_NS },
	{ "UAR_STOCK_INIT_UCOUNTS", &UAR_STOCK_INIT_UCOUNTS },
	{ "UAR_STOCK_INIT_GROUPS", &UAR_STOCK_INIT_GROUPS },
	{ "UAR_STOCK_SECURITY", &UAR_STOCK_SECURITY },
	{ "UAR_STOCK_SELINUX_STATE", &UAR_STOCK_SELINUX_STATE },
	{ "UAR_OFF_SKB_DESTRUCTOR", &UAR_OFF_SKB_DESTRUCTOR },
	{ "UAR_OFF_SKB_SK", &UAR_OFF_SKB_SK },
	{ "UAR_OFF_SKB_HEAD", &UAR_OFF_SKB_HEAD },
	{ "UAR_OFF_SKB_DATA", &UAR_OFF_SKB_DATA },
	{ "UAR_OFF_SKB_TRUESIZE", &UAR_OFF_SKB_TRUESIZE },
	{ "UAR_OFF_SKB_USERS", &UAR_OFF_SKB_USERS },
	{ "UAR_OFF_CRED_USAGE", &UAR_OFF_CRED_USAGE },
	{ "UAR_OFF_CRED_UID", &UAR_OFF_CRED_UID },
	{ "UAR_OFF_CRED_GID", &UAR_OFF_CRED_GID },
	{ "UAR_OFF_CRED_EUID", &UAR_OFF_CRED_EUID },
	{ "UAR_OFF_CRED_EGID", &UAR_OFF_CRED_EGID },
	{ "UAR_OFF_CRED_FSUID", &UAR_OFF_CRED_FSUID },
	{ "UAR_OFF_CRED_FSGID", &UAR_OFF_CRED_FSGID },
	{ "UAR_OFF_CRED_CAP_INH", &UAR_OFF_CRED_CAP_INH },
	{ "UAR_OFF_CRED_CAP_PRM", &UAR_OFF_CRED_CAP_PRM },
	{ "UAR_OFF_CRED_CAP_EFF", &UAR_OFF_CRED_CAP_EFF },
	{ "UAR_OFF_CRED_CAP_BSET", &UAR_OFF_CRED_CAP_BSET },
	{ "UAR_OFF_CRED_SECURITY", &UAR_OFF_CRED_SECURITY },
	{ "UAR_OFF_CRED_USER", &UAR_OFF_CRED_USER },
	{ "UAR_OFF_CRED_USER_NS", &UAR_OFF_CRED_USER_NS },
	{ "UAR_OFF_CRED_UCOUNTS", &UAR_OFF_CRED_UCOUNTS },
	{ "UAR_OFF_CRED_GROUP_INFO", &UAR_OFF_CRED_GROUP_INFO },
	{ "UAR_SIZEOF_CRED", &UAR_SIZEOF_CRED },
	{ "UAR_OFF_SELINUX_SID", &UAR_OFF_SELINUX_SID },
	{ "UAR_OFF_SELINUX_OSID", &UAR_OFF_SELINUX_OSID },
	{ "UAR_OFF_SELINUX_EXEC_SID", &UAR_OFF_SELINUX_EXEC_SID },
	{ "UAR_OFF_SELINUX_ENFORCING", &UAR_OFF_SELINUX_ENFORCING },
	{ "UAR_SIZEOF_TASK_SECURITY", &UAR_SIZEOF_TASK_SECURITY },
	{ "UAR_SELINUX_SID_KERNEL", &UAR_SELINUX_SID_KERNEL },
	{ "UAR_SKB_FCLONE_BYTES", &UAR_SKB_FCLONE_BYTES },
	{ "UAR_MSG_MSG_HEADER", &UAR_MSG_MSG_HEADER },
	{ "UAR_FAKE_OBJECT_OFFSET", &UAR_FAKE_OBJECT_OFFSET },
	{ "UAR_MSG_MSG_TYPE_OFFSET", &UAR_MSG_MSG_TYPE_OFFSET },
	{ "UAR_MSG_SID_PATCH_OFF", &UAR_MSG_SID_PATCH_OFF },
	{ "UAR_MSG_SID_TARGET_OFF", &UAR_MSG_SID_TARGET_OFF },
	{ "UAR_CAP_FULLSET", &UAR_CAP_FULLSET },
};

int uar204_config_load(const char *path)
{
	FILE *fp;
	char line[256];
	unsigned int hit = 0;
	size_t i;

	for (i = 0; i < sizeof(uar204_entries) / sizeof(uar204_entries[0]); i++)
		*uar204_entries[i].slot = 0;
	if (!path)
		path = getenv("UAR204_CONFIG");
	if (!path || !*path)
		return -1;
	fp = fopen(path, "r");
	if (!fp)
		return -1;
	while (fgets(line, sizeof(line), fp)) {
		char *name = line;
		char *value;
		char *end;
		unsigned long long parsed;

		while (*name == ' ' || *name == '\t')
			name++;
		if (*name == '#' || *name == '\n' || !*name)
			continue;
		value = strchr(name, '=');
		if (!value)
			continue;
		*value++ = 0;
		end = name + strlen(name);
		while (end > name && (end[-1] == ' ' || end[-1] == '\t'))
			*--end = 0;
		parsed = strtoull(value, NULL, 0);
		for (i = 0; i < sizeof(uar204_entries) / sizeof(uar204_entries[0]); i++) {
			if (!strcmp(name, uar204_entries[i].name)) {
				*uar204_entries[i].slot = parsed;
				hit++;
				break;
			}
		}
	}
	fclose(fp);
	if (!UAR_TARGET_CPUS)
		UAR_TARGET_CPUS = 4;
	return hit ? 0 : -1;
}

static int uar204_bad;

static void uar204_require(const char *name, unsigned long long value,
			   unsigned long long max)
{
	if (!value) {
		printf("[layout] %-28s MISSING\n", name);
		uar204_bad++;
		return;
	}
	if (max && value >= max) {
		printf("[layout] %-28s 0x%llx >= struct size 0x%llx\n",
		       name, value, max);
		uar204_bad++;
		return;
	}
	printf("[layout] %-28s 0x%llx\n", name, value);
}

static void uar204_require_kernel(const char *name, unsigned long long value)
{
	if (!value) {
		printf("[layout] %-28s MISSING\n", name);
		uar204_bad++;
		return;
	}
	if ((value >> 48) != UAR_KERNEL_TAG) {
		printf("[layout] %-28s 0x%llx is not a kernel address\n",
		       name, value);
		uar204_bad++;
		return;
	}
	printf("[layout] %-28s 0x%llx\n", name, value);
}

/* sk_buff and cred are both smaller than a page on every arm64 GKI build the
 * chain targets; an offset beyond that means the config came from another
 * kernel. */
#define UAR_SKB_MAX 0x400ULL

int uar204_layout_validate(void)
{
	uar204_bad = 0;

	uar204_require_kernel("UAR_STOCK_COMMIT_CREDS", UAR_STOCK_COMMIT_CREDS);
	uar204_require_kernel("UAR_STOCK_ANON_PIPE_BUF_OPS",
			    UAR_STOCK_ANON_PIPE_BUF_OPS);
	uar204_require_kernel("UAR_STOCK_NFULNL_LOGGER", UAR_STOCK_NFULNL_LOGGER);
	uar204_require_kernel("UAR_STOCK_ROOT_USER", UAR_STOCK_ROOT_USER);
	uar204_require_kernel("UAR_STOCK_INIT_USER_NS", UAR_STOCK_INIT_USER_NS);
	uar204_require_kernel("UAR_STOCK_INIT_UCOUNTS", UAR_STOCK_INIT_UCOUNTS);
	uar204_require_kernel("UAR_STOCK_INIT_GROUPS", UAR_STOCK_INIT_GROUPS);
	uar204_require_kernel("UAR_STOCK_SECURITY", UAR_STOCK_SECURITY);
	uar204_require_kernel("UAR_STOCK_SELINUX_STATE", UAR_STOCK_SELINUX_STATE);
	uar204_require("UAR_NFULNL_LOGGER_IMAGE_OFF",
		      UAR_NFULNL_LOGGER_IMAGE_OFF, 0);

	uar204_require("UAR_OFF_SKB_DESTRUCTOR", UAR_OFF_SKB_DESTRUCTOR,
		       UAR_SKB_MAX);
	uar204_require("UAR_OFF_SKB_SK", UAR_OFF_SKB_SK, UAR_SKB_MAX);
	uar204_require("UAR_OFF_SKB_HEAD", UAR_OFF_SKB_HEAD, UAR_SKB_MAX);
	uar204_require("UAR_OFF_SKB_DATA", UAR_OFF_SKB_DATA, UAR_SKB_MAX);
	uar204_require("UAR_OFF_SKB_TRUESIZE", UAR_OFF_SKB_TRUESIZE, UAR_SKB_MAX);
	uar204_require("UAR_OFF_SKB_USERS", UAR_OFF_SKB_USERS, UAR_SKB_MAX);

	uar204_require("UAR_SIZEOF_CRED", UAR_SIZEOF_CRED, 0);
	uar204_require("UAR_OFF_CRED_SECURITY", UAR_OFF_CRED_SECURITY,
		       UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_USER", UAR_OFF_CRED_USER, UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_USER_NS", UAR_OFF_CRED_USER_NS,
		       UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_UCOUNTS", UAR_OFF_CRED_UCOUNTS,
		       UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_GROUP_INFO", UAR_OFF_CRED_GROUP_INFO,
		       UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_UID", UAR_OFF_CRED_UID, UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_EUID", UAR_OFF_CRED_EUID, UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_CAP_INH", UAR_OFF_CRED_CAP_INH,
		       UAR_SIZEOF_CRED);
	uar204_require("UAR_OFF_CRED_CAP_BSET", UAR_OFF_CRED_CAP_BSET,
		       UAR_SIZEOF_CRED);

	uar204_require("UAR_FAKE_OBJECT_OFFSET", UAR_FAKE_OBJECT_OFFSET, 0);
	uar204_require("UAR_MSG_MSG_TYPE_OFFSET", UAR_MSG_MSG_TYPE_OFFSET, 0);
	uar204_require("UAR_MSG_SID_PATCH_OFF", UAR_MSG_SID_PATCH_OFF, 0);
	uar204_require("UAR_MSG_SID_TARGET_OFF", UAR_MSG_SID_TARGET_OFF, 0);

	/* The four capability words are consecutive kernel_cap_t entries. */
	if (UAR_OFF_CRED_CAP_PRM != UAR_OFF_CRED_CAP_INH + 8 ||
	    UAR_OFF_CRED_CAP_EFF != UAR_OFF_CRED_CAP_INH + 16 ||
	    UAR_OFF_CRED_CAP_BSET != UAR_OFF_CRED_CAP_INH + 24) {
		printf("[layout] capability words are not spaced by 8 bytes\n");
		uar204_bad++;
	}

	if (uar204_bad) {
		printf("[layout] %d problem(s); refusing to run\n", uar204_bad);
		return -1;
	}
	printf("[layout] ok\n");
	return 0;
}
