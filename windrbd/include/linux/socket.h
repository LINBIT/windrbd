#ifndef _LINUX_SOCKET_H
#define _LINUX_SOCKET_H

#include <linux/completion.h>
#include <linux/kref.h>
#include <linux/uio.h>	/* for struct kvec */
#include <linux/net/sock.h>
#include <linux/mutex.h>
#include <linux/fs.h>
#include <linux/wait.h>
#include <wsk.h>	/* for struct sockaddr_storage */

/* drbd_headers.h includes this and uses a struct bio * later ... */
struct bio;

typedef unsigned short __kernel_sa_family_t;

/**
 * struct sockaddr_unsized - Unspecified size sockaddr for callbacks
 * @sa_family: Address family (AF_UNIX, AF_INET, AF_INET6, etc.)
 * @sa_data: Flexible array for address data
 *
 * This structure is designed for callback interfaces where the
 * total size is known via the sockaddr_len parameter. Unlike struct
 * sockaddr which has a fixed 14-byte sa_data limit or struct
 * sockaddr_storage which has a fixed 128-byte sa_data limit, this
 * structure can accommodate addresses of any size, but must be used
 * carefully.
 */
struct sockaddr_unsized {
	__kernel_sa_family_t	sa_family;	/* address family, AF_xxx */
	char			sa_data[];	/* flexible address data */
};

/* Originally somewhere in arch, we put it here, since it is only
 * used for kernel_accept() for now.
 */

#ifndef O_NONBLOCK
#define O_NONBLOCK	00004000
#endif

/* msg flags. Most (but not all) of them unimplemented. */

#if 0
#define MSG_OOB		1
#define MSG_PEEK	2
#endif
#define MSG_DONTROUTE	4
#if 0
#define MSG_TRYHARD     4       /* Synonym for MSG_DONTROUTE for DECnet */
#define MSG_CTRUNC	8
#endif
#define MSG_PROBE	0x10	/* Do not send. Only probe path f.e. for MTU */
#if 0
#define MSG_TRUNC	0x20
#endif
#define MSG_DONTWAIT	0x40	/* Nonblocking io		 */
#if 0
#define MSG_EOR         0x80	/* End of record */
#endif
#define MSG_WAITALL	0x100	/* Wait for a full request */
#if 0
#define MSG_FIN         0x200
#define MSG_SYN		0x400
#define MSG_CONFIRM	0x800	/* Confirm path validity */
#define MSG_RST		0x1000
#define MSG_ERRQUEUE	0x2000	/* Fetch message from error queue */
#endif
#define MSG_NOSIGNAL	0x4000	/* Do not generate SIGPIPE */
#define MSG_MORE	0x8000	/* Sender will send more */
#if 0
#define MSG_WAITFORONE	0x10000	/* recvmmsg(): block until 1+ packets avail */
#define MSG_SENDPAGE_NOTLAST 0x20000 /* sendpage() internal : not the last page */
#define MSG_BATCH	0x40000 /* sendmmsg(): more messages coming */
#define MSG_EOF         MSG_FIN
#define MSG_NO_SHARED_FRAGS 0x80000 /* sendpage() internal : page frags are not shared */
#endif
#define MSG_SPLICE_PAGES 0x8000000	/* Splice the pages from the iterator in sendmsg() */

/* This is defined by Windows already, don't change them here. */
#if 0
#define SOL_SOCKET	1
#endif
#define SOL_TCP		6

/* This is defined by Windows already, don't change them here. */
#if 0
#define SO_KEEPALIVE	9
#endif

/* This is somewhere inside arch, we for now only need it here. */

typedef size_t __kernel_size_t;

/* most of these are unused in DRBD, except msg_flags */
/* DRBD 9.1 uses msg_iter */
struct msghdr {
	void		*msg_name;	/* ptr to socket address structure */
	int		msg_namelen;	/* size of socket address structure */
	struct iov_iter	msg_iter;	/* data */
	void		*msg_control;	/* ancillary data */
	__kernel_size_t	msg_controllen;	/* ancillary data buffer length */
	unsigned int	msg_flags;	/* flags on received message */
#if 0
	struct kiocb	*msg_iocb;	/* ptr to iocb for async requests */
#endif
};

struct _WSK_SOCKET;

typedef unsigned long jiffies_t;

struct traffic_shape_parameters {
        bool enabled;
        jiffies_t delay;
        jiffies_t epoch_length;
        u64 bytes_per_epoch;
};

extern struct traffic_shape_parameters tc;

struct traffic_shape {
        jiffies_t last_epoch;
        u64 bytes_tranferred_in_this_epoch;
};

struct firewall_rule {
	void *data;
	size_t data_len;
	bool is_output;
	char *peer_address;	/* unimplemented */
};

#define RECEIVE_BUFFER_DEFAULT_SIZE (128*1024)

struct socket {
	struct _WSK_SOCKET *wsk_socket;
	ULONG wsk_flags;
	struct kref kref;

	int no_delay:1;

	int error_status;

	spinlock_t send_buf_counters_lock;
	int num_sends_inflight;

	struct mutex wsk_mutex;
	const struct proto_ops *ops;

	spinlock_t accept_socket_lock;

	/* pointer to a ring buffer of struct _WSK_SOCKET pointers */
	struct _WSK_SOCKET **accept_wsk_sockets;
	int accept_sockets_head;
	int accept_sockets_tail;
	int num_accept_sockets;

	int dropped_accept_sockets;
	KEVENT accept_event;

	struct sock *sk;
	struct file *file;

	int is_closed;
	spinlock_t is_closed_lock;

	int receiver_cache_enabled;
	char *receive_buffer;
	int receive_buffer_size;
	int write_index;
	int read_index;
	bool receive_buffer_full;
	struct wait_queue_head buffer_available;
	struct wait_queue_head data_available;
	bool receive_thread_should_run;
	struct completion receiver_thread_completion;
	spinlock_t receive_lock;
	bool have_printed_status;

	ULONG_PTR flags;
	struct wait_queue_head connected_waitqueue;
	bool is_connected;
	struct wait_queue_head receive_waitqueue;
	bool data_received;
	struct wait_queue_head send_waitqueue;

	bool about_to_close;

	struct traffic_shape send_tc, receive_tc;
};

/* TODO: implement this: */
int sock_sendmsg(struct socket *sock, struct msghdr *msg);

/* WinDRBD specific: Since Windows distinguishes between LISTEN and
 * CONNECTION sockets, we use this to signal that we want to LISTEN
 * socket.
 */

#define SOCK_LISTEN 16

/* WinDRBD specific: Notify underlying wsk layer about changes in
 * send/receive buffer sizes.
 */

void windrbd_update_socket_buffer_sizes(struct socket *socket);

/* used by printk(): will go away soon (use kernel_sendmsg() instead) */

int SendTo(struct socket *socket, void *Buffer, size_t BufferSize, PSOCKADDR RemoteAddress);
// int SendTo(struct socket *socket, void *Buffer, size_t BufferSize, void *RemoteAddress);

/* WinDRBD specific: wait until network is initialized (used for boot
 * device).
 */

int windrbd_wait_for_network(void);

int sock_set_keepalive(struct sock *socket);

#endif
