#ifndef __NET_GENETLINK_H
#define __NET_GENETLINK_H

#include <linux/list.h>
#include <linux/netlink.h>

struct genl_family;

struct genl_multicast_group {
	struct genl_family	*family;	/* private */
        struct list_head	list;		/* private */
        char			name[GENL_NAMSIZ];
	u32			id;
};

extern const struct genl_family *the_windrbd_netlink_family;

/* TODO: implement this */
static inline int genl_register_family_with_ops(const struct genl_family *f, const struct genl_ops *o, int count)
{
	the_windrbd_netlink_family = f;
	(void)o;
	(void)count;
	return 0;
}

static inline int genl_unregister_family(const struct genl_family *f)
{
	the_windrbd_netlink_family = NULL;
	return 0;
}

static inline int genl_register_mc_group(struct genl_family *family,
					 struct genl_multicast_group *grp)
{
	grp->id = 1;
	return 0;
}

static inline void genl_unregister_mc_group(struct genl_family *family,
					    struct genl_multicast_group *grp)
{
}


void *genlmsg_put(struct sk_buff *skb, u32 portid, u32 seq,
		  const struct genl_family *family, int flags, u8 cmd);


struct sk_buff *genlmsg_new(size_t payload, gfp_t flags);

/**
 * genlmsg_put_reply - Add generic netlink header to a reply message
 * @skb: socket buffer holding the message
 * @info: receiver info
 * @family: generic netlink family
 * @flags: netlink message flags
 * @cmd: generic netlink command
 *
 * Returns pointer to user specific header
 */
static inline void *genlmsg_put_reply(struct sk_buff *skb,
				      struct genl_info *info,
				      const struct genl_family *family,
				      int flags, u8 cmd)
{
	return genlmsg_put(skb, info->snd_portid, info->snd_seq, family,
			   flags, cmd);
}

static inline void *genl_info_userhdr(const struct genl_info *info)
{
	return (u8 *)info->genlhdr + GENL_HDRLEN;
}

#endif
