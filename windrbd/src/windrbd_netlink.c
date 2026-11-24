#include "drbd_int.h"
#include <windrbd_internal.h>
#include <linux/kthread.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <net/netlink.h>
#include <net/genetlink.h>

#ifdef DRBD_9_3
#include <linux/drbd_genl.h>	/* For DRBD_ADM_PRIMARY */
#endif

const struct genl_family *the_windrbd_netlink_family;

int genl_register_family(struct genl_family *family)
{
	printk("About to register netlink family %s ...\n", family->name);

	if (the_windrbd_netlink_family != NULL) {
		printk("re-registering a family not supported.\n");
		return -EINVAL;
	}
	the_windrbd_netlink_family = family;

	return 0;
}

int genl_unregister_family(const struct genl_family *f)
{
	the_windrbd_netlink_family = NULL;

	return 0;
}

void *skb_put(struct sk_buff *skb, unsigned int len)
{
	unsigned char *tmp = skb_tail_pointer(skb);
	skb->tail += len;
	skb->len  += len;

	if (skb->tail > skb->end)
		printk("drbd:skb_put: skb_over_panic\n");

	return tmp;
}

struct nlmsghdr *
__nlmsg_put(struct sk_buff *skb, u32 portid, u32 seq, int type, int len, int flags)
{
	struct nlmsghdr *nlh;
	int size = nlmsg_msg_size(len);

	nlh = skb_put(skb, NLMSG_ALIGN(size));
	nlh->nlmsg_type = type;
	nlh->nlmsg_len = size;
	nlh->nlmsg_flags = flags;
	nlh->nlmsg_pid = portid;
	nlh->nlmsg_seq = seq;
	if (!__builtin_constant_p(size) || NLMSG_ALIGN(size) - size != 0)
		memset(nlmsg_data(nlh) + len, 0, NLMSG_ALIGN(size) - size);
	return nlh;
}

void *genlmsg_put(struct sk_buff *skb, u32 portid, u32 seq,
		  const struct genl_family *family, int flags, u8 cmd)
{
	struct nlmsghdr *nlh;
	struct genlmsghdr *hdr;

	nlh = nlmsg_put(skb, portid, seq, family->id, GENL_HDRLEN + family->hdrsize, flags);
	if (nlh == NULL)
		return NULL;

	hdr = nlmsg_data(nlh);
	hdr->cmd = cmd;
	hdr->version = family->version;
	hdr->reserved = 0;

	return (char *) hdr + GENL_HDRLEN;
}

        /* See include/net/netlink.h: the register function sets
         * this variable to the static drbd_genl_family defined
         * somewhere magically in drbd-headers/linux/genl_magic
         * something.
         */

struct genl_reply_buffer {
	struct list_head list;
	void *buf;
	size_t len;
};

struct genl_reply {
	struct list_head buffer_list;
	struct list_head list;
	u32 portid;
	ULONGLONG last_used;
};

static LIST_HEAD(reply_buffers);

struct genl_multicast_element {
	struct list_head list;
	u32 portid;
	char name[GENL_NAMSIZ];
	struct _FILE_OBJECT *file_object;
};

static LIST_HEAD(multicast_elements);

static struct mutex genl_reply_mutex;
static struct mutex genl_multicast_mutex;

static struct genl_reply *find_reply(u32 portid)
{
	struct genl_reply *g;
	list_for_each_entry(g, &reply_buffers, list) {
		if (g->portid == portid)
			return g;
	}
	return NULL;
}

static struct genl_reply *find_or_create_reply(u32 portid)
{
	struct genl_reply *g;
	g = find_reply(portid);
	if (g == NULL) {
		g = kzalloc(sizeof(*g), GFP_KERNEL);
		if (g == NULL)
			return NULL;
		g->portid = portid;
		INIT_LIST_HEAD(&g->buffer_list);
		list_add(&g->list, &reply_buffers);
	}
	return g;
}

static struct genl_reply_buffer *new_buffer(struct genl_reply *r)
{
	struct genl_reply_buffer *b;

	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (b == NULL)
		return NULL;

	list_add_tail(&b->list, &r->buffer_list);
	return b;
}

static int next_buffer_size(struct genl_reply *r)
{
	struct genl_reply_buffer *b;

	if (!list_empty(&r->buffer_list)) {
		b = list_first_entry(&r->buffer_list, struct genl_reply_buffer, list);
		return b->len;
	}
	return -1;
}

static struct genl_reply_buffer *next_buffer(struct genl_reply *r)
{
	struct genl_reply_buffer *b;

	if (!list_empty(&r->buffer_list)) {
		b = list_first_entry(&r->buffer_list, struct genl_reply_buffer, list);
		list_del(&b->list);
		return b;
	}
	return NULL;
}

static int delete_reply_if_empty(struct genl_reply *r)
{
	if (list_empty(&r->buffer_list)) {
		list_del(&r->list);
		kfree(r);
		return 1;
	}
	return 0;
}

static void touch(struct genl_reply *r)
{
	if (r)
		r->last_used = jiffies;
}

	/* Must hold genl_multicast_mutex */
static void delete_multicast_elements_for_portid(u32 portid)
{
	struct list_head *lh, *lhn;
	struct genl_multicast_element *m;

	list_for_each_safe(lh, lhn, &multicast_elements) {
		m = list_entry(lh, struct genl_multicast_element, list);
		if (m->portid == portid) {
			list_del(&m->list);
			kfree(m);
		}
	}
}

static void delete_reply(struct genl_reply *r)
{
	struct list_head *bh, *bhn;
	struct genl_reply_buffer *b;
	if (!r)
		return;

	list_for_each_safe(bh, bhn, &r->buffer_list) {
		b = list_entry(bh, struct genl_reply_buffer, list);
		list_del(&b->list);
		kfree(b->buf);
		kfree(b);
	}
	list_del(&r->list);
	kfree(r);
}

static void delete_replies_for_portid(u32 portid)
{
	struct list_head *rh, *rhn;
	struct genl_reply *r;

	list_for_each_safe(rh, rhn, &reply_buffers) {
		r = list_entry(rh, struct genl_reply, list);
		if (r->portid == portid)
			delete_reply(r);
	}
}

static void delete_multicast_elements_and_replies_for_file_object(struct _FILE_OBJECT *f)
{
	struct list_head *lh, *lhn;
	struct genl_multicast_element *m;

	mutex_lock(&genl_multicast_mutex);
	mutex_lock(&genl_reply_mutex);

	list_for_each_safe(lh, lhn, &multicast_elements) {
		m = list_entry(lh, struct genl_multicast_element, list);
		if (m->file_object == f) {
			delete_replies_for_portid(m->portid);
			list_del(&m->list);
			kfree(m);
		}
	}

	mutex_unlock(&genl_reply_mutex);
	mutex_unlock(&genl_multicast_mutex);
}

#define MAX_REPLY_AGE 10

static int run_reaper;
static void *reaper_thread_object;

	/* TODO: this should mostly get away. We now know when
	 * the userland utility exits (device file gets closed)
	 * and should free the memory there instead.
	 */

static void __attribute__((stdcall)) reply_reaper(void *unused)
{
	LARGE_INTEGER interval;
	struct list_head *rh, *rhn;
	struct genl_reply *r;
	ULONGLONG now;

	while (run_reaper) {
		interval.QuadPart = -1*1000*1000;   /* 1/10th second relative */
		KeDelayExecutionThread(KernelMode, FALSE, &interval);
		now = jiffies;

		mutex_lock(&genl_multicast_mutex);
		mutex_lock(&genl_reply_mutex);
		list_for_each_safe(rh, rhn, &reply_buffers) {
			r = list_entry(rh, struct genl_reply, list);
			if (r->last_used + MAX_REPLY_AGE*1000 < now) {
				delete_multicast_elements_for_portid(r->portid);
				delete_reply(r);
			}
		}
		mutex_unlock(&genl_reply_mutex);
		mutex_unlock(&genl_multicast_mutex);

		windrbd_reap_threads();
	}
}

bool windrbd_are_there_netlink_packets(u32 portid)
{
	bool ret;

	mutex_lock(&genl_reply_mutex);
	ret = find_reply(portid) != NULL;
	mutex_unlock(&genl_reply_mutex);

	return ret;
}

size_t windrbd_receive_netlink_packets(void *vbuf, size_t remaining_size, u32 portid)
{
	struct genl_reply *r;
	struct genl_reply_buffer *b;
	size_t bytes_copied;
	char *buf = vbuf;

printk("1\n");
	bytes_copied = 0;
	mutex_lock(&genl_reply_mutex);

	r = find_reply(portid);
	if (r == NULL)
		goto out_mutex;

printk("2\n");
	touch(r);
	for (;;) {
printk("3\n");
		int nbs = next_buffer_size(r);
		if (nbs == -1)
			break;
		if (nbs > remaining_size)
			break;

		b = next_buffer(r);
		RtlCopyMemory(buf, b->buf, nbs);
			/* b maybe NULL here? There is a BSOD sometimes ... */
		kfree(b->buf);
		kfree(b);
printk("4\n");

		remaining_size -= nbs;
		bytes_copied += nbs;
		buf += nbs;

printk("5\n");
		if (delete_reply_if_empty(r))
			break;

			/* Workaround for drbdsetup being not able
			 * to handle multiple packets. Remove this
			 * break if it is fixed.
			 */
		break;
	}
out_mutex:
printk("6\n");
	mutex_unlock(&genl_reply_mutex);
	return bytes_copied;
}

static int do_genlmsg_unicast(struct sk_buff *skb, u32 portid)
{
	struct genl_reply *reply;
	struct genl_reply_buffer *buffer;
	int ret = -ENOMEM;

printk("1\n");
	mutex_lock(&genl_reply_mutex);
printk("2\n");
	reply = find_or_create_reply(portid);
	touch(reply);
	if (reply == NULL)
		goto out_mutex;

printk("3\n");
	buffer = new_buffer(reply);
	if (buffer == NULL)
		goto out_mutex;

printk("4\n");
	buffer->buf = kzalloc(skb->len, GFP_KERNEL);
	if (buffer->buf == NULL)
		goto out_mutex;
		/* TODO: clean up. */

printk("5\n");
	buffer->len = skb->len;
	RtlCopyMemory(buffer->buf, skb->data, skb->len);

	ret = 0;

printk("6\n");
out_mutex:
printk("7\n");
	mutex_unlock(&genl_reply_mutex);
	return ret;
}

int genlmsg_unicast(struct net *net, struct sk_buff *skb, u32 portid)
{
	int ret;

printk("1\n");
	ret = do_genlmsg_unicast(skb, portid);
	nlmsg_free(skb);
printk("2\n");
	return ret;
}

static int do_genl_multicast(struct sk_buff *skb, const char *group_name)
{

	struct genl_multicast_element *m;
	int ret;

	ret = 0;
	mutex_lock(&genl_multicast_mutex);
	list_for_each_entry(m, &multicast_elements, list) {
		if (strncmp(m->name, group_name, sizeof(m->name)) == 0) {
			ret = do_genlmsg_unicast(skb, m->portid);
			if (ret != 0)
				break;
		}
	}
	mutex_unlock(&genl_multicast_mutex);

	nlmsg_free(skb);
	return ret;
}

/* This is a generated function originally. It calls genl_multicast
 * with drbd as the genl_family and events as the multicast group.
 * If we really have time we keep that and implement genl_multicast()
 * instead.
 */

/*
int drbd_genl_multicast_events(struct sk_buff * skb, gfp_t flags)
{
	return do_genl_multicast(skb, "events");
}
*/

int genlmsg_multicast(const struct genl_family *family, struct sk_buff *skb, u32 portid,
		      unsigned int group, gfp_t flags)
{
	return do_genl_multicast(skb, "events");
}

int genlmsg_multicast_allns(const struct genl_family *family,
                            struct sk_buff *skb, u32 portid,
                            unsigned int group)
{
	return do_genl_multicast(skb, "events");
}


int windrbd_join_multicast_group(u32 portid, const char *name, struct _FILE_OBJECT *f)
{
	struct genl_multicast_element *m;

	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (m == NULL)
		return -ENOMEM;

	strncpy(m->name, name, sizeof(m->name)-1);
	m->name[sizeof(m->name)-1] = '\0';
	m->portid = portid;
	m->file_object = f;
	mutex_lock(&genl_multicast_mutex);
	list_add(&m->list, &multicast_elements);
	mutex_unlock(&genl_multicast_mutex);

	return 0;
}

int windrbd_delete_multicast_groups_for_file(struct _FILE_OBJECT *f)
{
		/* maybe TODO: also delete other replies here ..
		 * in that case we won't need the reply_reaper
		 * any more (but how to associate replies with
		 * file objects?)
		 */

	delete_multicast_elements_and_replies_for_file_object(f);

	return 0;
}

/* TODO: into drbd_limits.h */
#define DRBD_MAX_ATTRS 128

static struct genl_info *genl_info_new(struct nlmsghdr * nlh)
{
	struct genl_info *info = kzalloc(sizeof(*info), GFP_KERNEL);
	if (!info)
		return NULL;

	info->attrs = kzalloc(sizeof(*info->attrs)*DRBD_MAX_ATTRS, GFP_KERNEL);
	if (!info->attrs) {
		kfree(info);
		return NULL;
	}
	info->nlhdr = nlh;
	info->genlhdr = nlmsg_data(nlh);
	info->snd_seq = nlh->nlmsg_seq;
	info->snd_portid = nlh->nlmsg_pid;
	info->family = the_windrbd_netlink_family;

	return info;
}

struct sk_buff *genlmsg_new(size_t payload, gfp_t flags)
{
	struct sk_buff *skb;

	skb = kzalloc(sizeof(*skb) + payload, GFP_KERNEL);
	if (skb == NULL)
		return NULL;

	skb->len = 0;
	skb->tail = 0;
	skb->end = payload - sizeof(*skb);
	skb->sk = NULL;	/* only used in DRBD 9.2 drbd_nl.c for getting the
			 * net namespace (which is always init_net in WinDRBD) */

	return skb;
}

/**
* nlmsg_free - free a netlink message
* @skb: socket buffer of netlink message
*/

void nlmsg_free(struct sk_buff *skb)
{
	kfree(skb);
}

/* This is a separate thread, since it blocks until Windows has finished
 * booting. It initializes everything we need and then exits. You can
 * ignore the return value.
 */

void windrbd_init_netlink(void)
{
	NTSTATUS    status;

        mutex_init(&genl_reply_mutex);
        mutex_init(&genl_multicast_mutex);

	run_reaper = 1;
	status = windrbd_create_windows_thread(reply_reaper, NULL, &reaper_thread_object);
	if (!NT_SUCCESS(status))
		printk(KERN_WARNING "Couldn't start reply reaper (status is %x), expect memory leaks.\n", status);

	printk("Netlink initialized.\n");
}

void windrbd_shutdown_netlink(void)
{
	NTSTATUS status;

	run_reaper = 0;
	status = windrbd_cleanup_windows_thread(reaper_thread_object);

	if (!NT_SUCCESS(status))
		printk("Could not clean up reply reaper, status is %x\n", status);
}

/*
static void dump_skb(struct sk_buff *skb)
{
	int i;
	printk("Dumping skb %p ...\n", skb);
	// for (i=skb->tail;i<skb->end;i++)
	for (i=0;i<skb->tail;i++)
		printk("skb %p [%d] = %02X (%u)\n", skb, i, skb->data[i], skb->data[i]);
}
*/

#ifdef DRBD_9_3
static int _genl_dump(const struct genl_split_ops * pops, struct sk_buff * skb, struct netlink_callback * cb, struct genl_info * info)
#else
static int _genl_dump(struct genl_ops * pops, struct sk_buff * skb, struct netlink_callback * cb, struct genl_info * info)
#endif
{
    struct nlmsghdr * nlh = NULL;
    int err = pops->dumpit(skb, cb);

    if (err == 0)
    {
	nlh = nlmsg_put(skb, cb->nlh->nlmsg_pid, cb->nlh->nlmsg_seq, NLMSG_DONE, GENL_HDRLEN, NLM_F_MULTI);
    }
    else if (err < 0)
    {
	nlh = nlmsg_put(skb, cb->nlh->nlmsg_pid, cb->nlh->nlmsg_seq, NLMSG_DONE, GENL_HDRLEN, NLM_F_ACK);

        // -ENODEV : occured by first drbdadm adjust. response?
        printk("drbd_adm_get_status_all err = %d\n", err);
    }

    if (nlh)
    {
        struct genlmsghdr * hdr = nlmsg_data(nlh);
        hdr->cmd = 0;
        hdr->version = 0;
        hdr->reserved = 0;
    }

	if (err > 0) {
		struct drbd_genlmsghdr *dh =
			(struct drbd_genlmsghdr*) (((char*)&skb->data[0])+NLMSG_HDRLEN+GENL_HDRLEN);
		if (dh->ret_code != NO_ERROR) {
			printk("DRBD Error %d in dumping, returning error to drbdsetup\n", dh->ret_code);
			err = -1;	/* or so ... */
		}
	}

	genlmsg_end(skb, genlmsg_data(nlmsg_data(nlmsg_hdr(skb))));
	if (genlmsg_reply(skb, info))
		printk(KERN_ERR "error sending genl reply\n");

	return err;
}

unsigned long long config_key;
int is_locked = 0;

int lock_interface(const char *config_key_param)
{
	if (is_locked)
		return -EPERM;

	is_locked = 1;
	config_key = my_strtoull(config_key_param, NULL, 16);
	return 0;
}

int windrbd_is_locked(void)
{
	return is_locked;
}

/* Sort of kernel function, but now (4.18) this is in
 * genl_family_rcv_msg()
 */

#ifdef DRBD_9_3
static int _genl_ops(const struct genl_split_ops * pops, struct genl_info * pinfo)
#else
static int _genl_ops(struct genl_ops * pops, struct genl_info * pinfo)
#endif
{
	if ((pops->flags & GENL_ADMIN_PERM) && (current->is_root == 0))
		return -EPERM;

	if ((pops->flags & GENL_ADMIN_PERM) && is_locked) {
		unsigned long long reg_val;
		NTSTATUS status;

		status = get_registry_long_long(L"ConfigKey", &reg_val, -1);
		if (status != STATUS_SUCCESS)
			return -EPERM;
		if (reg_val != config_key)
			return -EPERM;
	}

#ifdef DRBD_9_3
	if (pops->flags == GENL_CMD_CAP_DUMP)
#else
	if (pinfo->nlhdr->nlmsg_flags & NLM_F_DUMP)
#endif
	{
printk("dump!\n");
		int ret;
		struct sk_buff *skb;
		struct netlink_callback ncb;
		int i;

		ncb.nlh = pinfo->nlhdr;
		for (i=0; i<ARRAY_SIZE(ncb.args); i++)
			ncb.args[i] = 0;

		do {
			skb = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
			if (skb == NULL)
				return -ENOMEM;

			ncb.skb = skb;

				/* This calls drbd_adm_send_reply internally,
				 * which in turn calls genlmsg_free, which
				 * will free the skb (Under Linux it changes
				 * ownership to the network stack, which
				 * eventually also frees it). So we need
				 * a new skb after that.
				 */

			ret = _genl_dump(pops, skb, &ncb, pinfo);
		} while (ret > 0);

		if (pops->done)
			pops->done(&ncb);
        } else if (pops->doit) {
		int ret;
		struct sk_buff *dummy_skb;
#ifndef DRBD_9_3
			/* DRBD does not use this struct: initialize it in
			 * case this changes one day:
			 */
		struct genl_split_ops dummy_split_ops;
#endif

		dummy_skb = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
		if (dummy_skb == NULL)
			return -ENOMEM;

#ifdef DRBD_9_3
		if (pops->pre_doit) {
			ret = pops->pre_doit(pops, dummy_skb, pinfo);
#else
		if (the_windrbd_netlink_family->pre_doit) {
			ret = the_windrbd_netlink_family->pre_doit(&dummy_split_ops, dummy_skb, pinfo);
#endif
			if (ret)
				goto out;
		}
		ret = pops->doit(dummy_skb, pinfo);
#ifdef DRBD_9_3
		if (pops->post_doit)
			pops->post_doit(pops, dummy_skb, pinfo);
#else
		if (the_windrbd_netlink_family->post_doit)
			the_windrbd_netlink_family->post_doit(&dummy_split_ops, dummy_skb, pinfo);
#endif


out:
		nlmsg_free(dummy_skb);
		return ret;
	}

	return 0;
}


struct genl_thread_args {
	struct genl_info *info;
#ifdef DRBD_9_3
	const struct genl_split_ops *op;
#else
	struct genl_ops *op;
#endif
	KEVENT completion_event;
	int ret;
};

	/* We need to execute the actual netlink procedure in a separate
	 * thread, else driver verifier will complain (with BSOD) when
	 * we do I/O (ZwQuerySymbolicLinkObject() in attach for example)
	 * while in user mode context.
	 */

static int windrbd_netlink_thread(void *context)
{
	struct genl_thread_args *args = (struct genl_thread_args*) context;

		/* This actually calls the routine in drbd_nl.c */
	args->ret = _genl_ops(args->op, args->info);
	KeSetEvent(&args->completion_event, 0, FALSE);
	return 0;
}

int windrbd_process_netlink_packet(void *msg, size_t msg_size)
{
	struct nlmsghdr *nlh;
	struct genl_info *info;
	int ret;
	NTSTATUS status;
	struct genl_thread_args args;
	struct task_struct *t;

	if (msg == NULL)
		return -EINVAL;

	nlh = (struct nlmsghdr *)msg;
	info = genl_info_new(nlh);
	if (info == NULL)
		return -ENOMEM;

	unsigned int cmd = info->genlhdr->cmd;
#ifdef DRBD_9_3
	const struct genl_split_ops *op = get_drbd_genl_ops(cmd);
#else
	const struct genl_ops *op = get_drbd_genl_ops(cmd);
#endif

	if (!op) {
		ret = -EINVAL;
		goto out_free_info;
	}

#ifdef DRBD_9_2
	drbd_tla_parse(nlh, info->attrs);
#else	/* netlink internals changed with DRBD 9.3 */
printk("op->maxattr is %d\n", op->maxattr);
	nla_parse(info->attrs, op->maxattr,
		nlmsg_attrdata(nlh, GENL_HDRLEN + the_windrbd_netlink_family->hdrsize),
		nlmsg_attrlen(nlh, GENL_HDRLEN + the_windrbd_netlink_family->hdrsize),
		op->policy);
#endif

	if (!nlmsg_ok(nlh, msg_size)) {
		ret = -EINVAL;
		goto out_free_info;
	}
		/* modifies things. Currently used for event log threshold */
		/* Do not log PRIMARY/SECONDARY, DRBD reactor does this
		 * every 5 seconds or so ... */
	if ((op->flags & GENL_ADMIN_PERM &&
	     cmd != DRBD_ADM_PRIMARY &&
             cmd != DRBD_ADM_SECONDARY) ||
	    debug_printks_enabled)
		printk(KERN_NOTICE "drbd cmd(%s:%u)\n", windrbd_genl_cmd_to_str(cmd), cmd);

		/* else nothing. Users commonly have a drbdadm status every
		 * second or so if we log here, logfiles will be cluttered.
		 */

	args.op = op;
	args.info = info;
	KeInitializeEvent(&args.completion_event, SynchronizationEvent, FALSE);
	args.ret = -ENOMEM;

	t = kthread_run(windrbd_netlink_thread, (void *) &args, "netlink");
	if (IS_ERR(t)) {
		printk("Couldn't create netlink thread, error is %d\n", PTR_ERR(t));
		ret = PTR_ERR(t);
		goto out_free_info;
	}
	status = KeWaitForSingleObject(&args.completion_event, Executive, KernelMode, FALSE, (PLARGE_INTEGER)NULL);
	if (!NT_SUCCESS(status)) {
		printk("Couldn't wait for netlink thread completion event, status is %x\n", status);
		ret = -ENOMEM;
		goto out_free_info;
	}
	ret = args.ret;

out_free_info:
	kfree(info->attrs);
	kfree(info);

	return ret;
}

bool drbd_op_is_known(int cmd)
{
#ifdef DRBD_9_3
	const struct genl_split_ops *op = get_drbd_genl_ops(cmd);
#else
	const struct genl_ops *op = get_drbd_genl_ops(cmd);
#endif
	return op != NULL;
}
