/* Uncomment this if you want more debug output (disable for releases) */
// #define DEBUG 1

#ifdef RELEASE
#ifdef DEBUG
#undef DEBUG
#endif
#endif

#include "windrbd_config.h"
#include <linux/socket.h>
#include <linux/net.h>
#include <linux/tcp.h>
#include <linux/gfp.h>
#include <linux/printk.h>
#include <linux/jiffies.h>
#include <linux/delay.h>
#include <linux/rwlock.h>
#include <linux/kthread.h>
#include <pseh/pseh2.h>

#include <wsk.h>
#include <windef.h>

#include <windrbd_internal.h>

struct net init_net;

/* Protects from API functions being called before the WSK provider is
 * initialized (see SocketsInit).
 */
/* TODO: resource deallocation via goto's */

/* TODO: store type of wsk socket (WSK_FLAG_XXX) in socket and check it..
 * the Dispatcher cast is dangerous.
 */

/* TODO: !! have refcnt on struct socket. Reason is that there might
 * be use-after-free (in the completion handler) when the socket
 * is shut down.
 */

/* Done: In theory, stack can be swapped out while waiting for
 * the EVENTs (they are on the stack). See KeSetKernelStackSwapEnable()
 * To fix use:
 *	completion_event = kmalloc(sizeof(*completion_event));
 * instead of events on the stack.
 *
 * Update: yes this really happens!
 * Update: Now we disabled stack swapping in the WinDRBD thread library.
 */

#define WSK_DEINITIALIZED	0
#define WSK_DEINITIALIZING	1
#define WSK_INITIALIZING	2
#define WSK_INITIALIZED		3

static LONG wsk_state = WSK_DEINITIALIZED;

static struct _KEVENT net_initialized_event;

static WSK_REGISTRATION		g_WskRegistration;
static WSK_PROVIDER_NPI		g_WskProvider;
static WSK_CLIENT_DISPATCH	g_WskDispatch = { MAKE_WSK_VERSION(1, 0), 0, NULL };

static int winsock_to_linux_error(NTSTATUS status)
{
	switch (status) {
	case STATUS_SUCCESS:
		return 0;
	case STATUS_CONNECTION_RESET:
		return -ECONNRESET;
	case STATUS_CONNECTION_DISCONNECTED:
		return -ECONNRESET;
	case STATUS_CONNECTION_ABORTED:
		return -ECONNRESET;	/* was: -ECONNABORTED */
	case STATUS_IO_TIMEOUT:
	case STATUS_TIMEOUT:
		return -EAGAIN;
	case STATUS_INVALID_DEVICE_STATE:
		return -EINVAL;
	case STATUS_NETWORK_UNREACHABLE:
		return -ENETUNREACH;
	case STATUS_HOST_UNREACHABLE:
		return -EHOSTUNREACH;
	case STATUS_CONNECTION_REFUSED:
		return -ECONNREFUSED;
	case STATUS_ACCESS_DENIED:  /* returned when port is blocked by firewall, retry again later */
		/* Do not log this: logfile may get 150GB ... */
		return -EAGAIN;
	case STATUS_LOCAL_DISCONNECT: /* Sent by ReactOS on connection timeout */
		return -ECONNRESET;


	case STATUS_REMOTE_DISCONNECT:	/* Sometimes they happen on ReactOS */
		return -ECONNRESET;

	case STATUS_FILE_CLOSED:
		return -ECONNRESET;

	case STATUS_CANCELLED:
		return -EINTR;

	case STATUS_ADDRESS_ALREADY_EXISTS:
		return -EAGAIN; /* should be -EADDRINUSE, but we want DRBD to retry. */

	default:
		printk("Unknown status %x, returning -EIO.\n", status);
		return -EIO;
	}
}

static void terminate_receive_thread(struct socket *socket)
{
	if (socket->receive_thread_should_run) {
		socket->receive_thread_should_run = false;
		wake_up(&socket->buffer_available);
	}
}

static void sock_really_free(struct kref *kref)
{
	struct socket *socket = container_of(kref, struct socket, kref);

	kfree(socket->receive_buffer);
	kfree(socket->sk);
	kfree(socket);
}

	/* Use this only if socket is valid but socket->wsk_socket is
	 * not.
	 */

static void sock_free_linux_socket(struct socket *socket)
{
	if (socket == NULL)
		return;

	kref_put(&socket->kref, sock_really_free);
}

static NTSTATUS __attribute__((stdcall)) completion_fire_event(struct _DEVICE_OBJECT *DeviceObject,struct _IRP *irp, void *event_p)
{
	struct _KEVENT *event = event_p;
	/* Must not printk in here, will loop forever. Hence also no
	 * ASSERT.
	 */

	KeSetEvent(event, IO_NO_INCREMENT, FALSE);

	return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS __attribute__((stdcall)) connect_completion(struct _DEVICE_OBJECT *DeviceObject,struct _IRP *irp, void *sock_p)
{
	struct socket *s = sock_p;

	s->is_connected = true;
	wake_up(&s->connected_waitqueue);

	return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS __attribute__((stdcall)) receive_completion(struct _DEVICE_OBJECT *DeviceObject,struct _IRP *irp, void *sock_p)
{
	struct socket *s = sock_p;

	s->data_received = true;
	wake_up(&s->receive_waitqueue);

	return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS __attribute__((stdcall)) completion_free_irp(struct _DEVICE_OBJECT *DeviceObject,struct _IRP *Irp, void *event)
{
	IoFreeIrp(Irp);

	return STATUS_MORE_PROCESSING_REQUIRED;  /* meaning do not touch the irp */
}

	/* Creates a new IRP for use with wsk functions. If CompletionEvent
	 * is non-NULL, it is initialized and completion_fire_event (which
	 * signals the event) is used as completion routine, else
	 * completion_free_irp is used (which just frees the irp).
	 */

static struct _IRP *wsk_new_irp(struct _KEVENT *CompletionEvent, struct socket *s, PIO_COMPLETION_ROUTINE completion_routine)
{
	struct _IRP *irp;

	irp = IoAllocateIrp(1, FALSE);
	if (irp == NULL)
		return NULL;
	irp->Tail.Overlay.Thread = PsGetCurrentThread();

	if (CompletionEvent) {
		KeInitializeEvent(CompletionEvent, NotificationEvent, FALSE);
		IoSetCompletionRoutine(irp, completion_fire_event, CompletionEvent, TRUE, TRUE, TRUE);
	} else if (s) {
		IoSetCompletionRoutine(irp, completion_routine, s, TRUE, TRUE, TRUE);
	} else {
		IoSetCompletionRoutine(irp, completion_free_irp, NULL, TRUE, TRUE, TRUE);
	}
	return irp;
}

static NTSTATUS InitWskBuffer(
	__in  PVOID		Buffer,
	__in  ULONG		BufferSize,
	__out PWSK_BUF	WskBuffer,
	__in  BOOLEAN	bWriteAccess,
	__in  BOOLEAN	may_printk
)
{
	WskBuffer->Offset = 0;
	WskBuffer->Length = BufferSize;

	WskBuffer->Mdl = IoAllocateMdl(Buffer, BufferSize, FALSE, FALSE, NULL);
	if (!WskBuffer->Mdl) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	/* Use this instead of MmProbeAndLockPages: We don't have
	 * a exception (SEH) implementation that works on modern
	 * 64 bit Windows. Buffer must reside in the NonPaged
	 * pool which it usually does anyway. If not a tmp
	 * buffer must be allocated.
	 */
	MmBuildMdlForNonPagedPool(WskBuffer->Mdl);

	return STATUS_SUCCESS;
}

static VOID FreeWskBuffer(
__in PWSK_BUF WskBuffer,
int may_printk
)
{
	IoFreeMdl(WskBuffer->Mdl);
}

struct send_page_completion_info {
	struct page *page;
	char *data_buffer;
	struct _WSK_BUF *wsk_buffer;
	struct socket *socket;
	struct _MDL *the_mdl;	/* copy of the pointer. For debugging. */
};

	/* We track active completions to see if there is the completion
	 * routine called twice on the same completion. This is most likely
	 * due to a Windows bug which occurs after 2-3 days of running
	 * an I/O test.
	 */

struct allocated_completions {
	struct send_page_completion_info *completion;
	struct list_head list;
};

static LIST_HEAD(completions);
static spinlock_t completions_lock;

static int remove_completion_locked(struct send_page_completion_info *c)
{
	struct list_head *lh, *lhn;
	struct allocated_completions *alloc_completion;
	int n = 0;
	int m = 0;

	list_for_each_safe(lh, lhn, &completions) {
		alloc_completion = list_entry(lh, struct allocated_completions, list);
		if (alloc_completion->completion == c) {
			list_del(&alloc_completion->list);
			kfree(alloc_completion);
			n++;
		}
		m++;
	}
	if (n == 0)
		return -ENOENT;
	if (n == 1)
		return 0;

	return -EINVAL;
}

static int remove_completion(struct send_page_completion_info *c)
{
	int rv;
	KIRQL flags;

	spin_lock_irqsave(&completions_lock, flags);
	rv = remove_completion_locked(c);
	spin_unlock_irqrestore(&completions_lock, flags);

	return rv;
}

static int add_completion(struct send_page_completion_info *c)
{
	int rv;
	KIRQL flags;
	struct allocated_completions *new_completion;

	new_completion = kmalloc(sizeof(*new_completion), GFP_KERNEL);
	if (new_completion == NULL)
		return -ENOMEM;

	spin_lock_irqsave(&completions_lock, flags);
	rv = remove_completion_locked(c);

	if (rv != -ENOENT) {
		spin_unlock_irqrestore(&completions_lock, flags);
		kfree(new_completion);
		return -EEXIST;
	}
	new_completion->completion = c;
	list_add(&new_completion->list, &completions);

	spin_unlock_irqrestore(&completions_lock, flags);
	return 0;
}

struct traffic_shape_parameters tc;

static void shape_traffic(u64 bytes_to_transfer, struct traffic_shape *t)
{
	if (!tc.enabled)
		return;

	if (tc.delay > 0) {
		printk("delaying traffic .. sleeing %d ms\n", tc.delay);
		msleep(tc.delay);
	}

	if (t->last_epoch == 0 || t->last_epoch+tc.epoch_length < jiffies) {
		t->last_epoch = jiffies;
		t->bytes_tranferred_in_this_epoch = bytes_to_transfer;
		return;
	}

	if (t->bytes_tranferred_in_this_epoch > tc.bytes_per_epoch) {
		jiffies_t j = jiffies - t->last_epoch;
		if (j >= 0 && j < tc.epoch_length) {
			printk("shaping traffic .. sleeping %d ms\n", tc.epoch_length - j);
			msleep(tc.epoch_length - j);
		}
		t->last_epoch = jiffies;
		t->bytes_tranferred_in_this_epoch = bytes_to_transfer;
		return;
	}
	t->bytes_tranferred_in_this_epoch += bytes_to_transfer;
}

/* TODO: later this could be a list */
static struct firewall_rule the_firewall;
static bool firewall_enabled = false;
static struct wait_queue_head firewall_event;
static spinlock_t firewall_lock;

/* Must run with firewall_lock held: the byte compare loop reads
 * the_firewall.data, which enable_firewall()/finish_firewall() may
 * kfree() from another thread. Keeping the whole match under the
 * lock (rather than just the field reads) is what prevents that
 * kfree() from racing with this loop and creating a use-after-free.
 */
static bool rule_matches_locked(void *data, size_t data_len, bool is_output)
{
	ssize_t i, j;

	if (!firewall_enabled)
		return false;

	if (the_firewall.is_output != is_output)
		return false;

	if (data_len < the_firewall.data_len)
		return false;

	if (the_firewall.data_len == 0)
		return false;

	/* Very simple memmem(): don't think it exists in NT kernel ... */
	for (i=0; i<=data_len-the_firewall.data_len; i++) {
		for (j=0; j<the_firewall.data_len; j++) {
			if (((char*)data)[i+j] != ((char*)the_firewall.data)[j])
				break;
		}
		if (j == the_firewall.data_len)
			return true;
	}
	return false;
}

static bool rule_matches(void *data, size_t data_len, bool is_output)
{
	KIRQL flags;
	bool ret;

	spin_lock_irqsave(&firewall_lock, flags);
	ret = rule_matches_locked(data, data_len, is_output);
	spin_unlock_irqrestore(&firewall_lock, flags);

	return ret;
}

static void firewall(void *data, size_t data_len, bool is_output)
{
	if (rule_matches(data, data_len, is_output)) {
		printk("firewall rule matches, suspending TCP/IP stream.\n");
		wait_event(firewall_event, !rule_matches(data, data_len, is_output));
		printk("firewall rule dropped, resuming TCP/IP stream.\n");
	}
}

void enable_firewall(void *data, size_t data_len, bool is_output)
{
	KIRQL flags;
	void *old_data;

	if (firewall_enabled)
		printk("Warning: firewall already enabled, overwriting settings.\nRight now only one rule supported.\n");

	spin_lock_irqsave(&firewall_lock, flags);

	old_data = the_firewall.data;
	the_firewall.data = data;
	the_firewall.data_len = data_len;
	the_firewall.is_output = is_output;

	firewall_enabled = true;

	spin_unlock_irqrestore(&firewall_lock, flags);

	/* Only safe to free now that no rule_matches_locked() call can
	 * still be looking at old_data (it was swapped out under the lock).
	 */
	kfree(old_data);

	wake_up(&firewall_event);
}

void disable_firewall(void)
{
	KIRQL flags;

	spin_lock_irqsave(&firewall_lock, flags);
	firewall_enabled = false;
	spin_unlock_irqrestore(&firewall_lock, flags);

	wake_up(&firewall_event);
}

/* Call before driver unload (e.g. from windrbd_shutdown_wsk()): frees
 * the current rule's pattern buffer, if any. Without this, driver
 * verifier will blue screen on unload if a rule was ever enabled,
 * since the buffer passed to enable_firewall() is otherwise never
 * freed.
 */
void finish_firewall(void)
{
	KIRQL flags;
	void *old_data;

	spin_lock_irqsave(&firewall_lock, flags);

	firewall_enabled = false;
	old_data = the_firewall.data;
	the_firewall.data = NULL;
	the_firewall.data_len = 0;

	spin_unlock_irqrestore(&firewall_lock, flags);

	kfree(old_data);

	wake_up(&firewall_event);
}

static void have_sent(struct socket *socket, size_t length)
{
	KIRQL flags;

	spin_lock_irqsave(&socket->send_buf_counters_lock, flags);
	socket->sk->sk_wmem_queued -= length;
	socket->num_sends_inflight--;
	spin_unlock_irqrestore(&socket->send_buf_counters_lock, flags);

	wake_up(&socket->send_waitqueue);
}

static NTSTATUS __attribute__((stdcall)) SendPageCompletionRoutine(struct _DEVICE_OBJECT	*DeviceObject, struct _IRP *Irp,void *completion_p)
{
	struct send_page_completion_info *completion = completion_p;
	int may_printk = completion->socket->wsk_flags != WSK_FLAG_DATAGRAM_SOCKET;
	size_t length;

	if (Irp->IoStatus.Status != STATUS_SUCCESS) {
		int new_status = winsock_to_linux_error(Irp->IoStatus.Status);

		if (new_status != -EAGAIN && new_status != -EINTR)
			completion->socket->error_status = new_status;
	} else {
			/* Only for connectionless sockets: clear error
			 * status (they may "repair" themselves).
			 */
		if (completion->socket->wsk_flags == WSK_FLAG_DATAGRAM_SOCKET)
			completion->socket->error_status = 0;
	}

	length = completion->wsk_buffer->Length;
		/* Also unmaps the pages of the containg Mdl */

	FreeWskBuffer(completion->wsk_buffer, may_printk);
	kfree(completion->wsk_buffer);

	have_sent(completion->socket, length);

	if (completion->page)
		put_page(completion->page); /* Might free the page if connection is already down */

	if (completion->data_buffer) {	/* Is from SendPage, do not printk */
#if (defined KMALLOC_DEBUG) && (defined WINNT_52)
		ExFreePoolWithTag(completion->data_buffer, DRBD_TAG);
#else
		kfree(completion->data_buffer);
#endif
		if (completion->socket != NULL)
		        kref_put(&completion->socket->kref, sock_really_free);
	} else {
		if (completion->socket != NULL)
		        kref_put(&completion->socket->kref, sock_really_free);
	}

	kfree(completion);

	IoFreeIrp(Irp);

	return STATUS_MORE_PROCESSING_REQUIRED;
}

int duplicate_completions;

static NTSTATUS __attribute__((stdcall)) send_page_completion_onlyonce(struct _DEVICE_OBJECT *DeviceObject, struct _IRP	*Irp, void *completion_p)
{
	struct send_page_completion_info *completion = completion_p;
	int err;

	err = remove_completion(completion);
	if (err != 0) {
		duplicate_completions++;
		return STATUS_MORE_PROCESSING_REQUIRED;
	}
	return SendPageCompletionRoutine(DeviceObject, Irp, completion);
}

	/* NO printk's here it is in the UDP send path. */

static int wait_for_sendbuf(struct socket *socket, size_t want_to_send)
{
	KIRQL flags;
	int remaining_time;

retry:
	spin_lock_irqsave(&socket->send_buf_counters_lock, flags);

	if (socket->sk->sk_wmem_queued > socket->sk->sk_sndbuf) {
		spin_unlock_irqrestore(&socket->send_buf_counters_lock, flags);

		remaining_time = wait_event_interruptible_timeout(
			socket->send_waitqueue,
			socket->sk->sk_wmem_queued <= socket->sk->sk_sndbuf,
			socket->sk->sk_sndtimeo);

		if (remaining_time == 0)
			return -EAGAIN;
		if (remaining_time < 0)
			return remaining_time;

		goto retry;
	}
	socket->sk->sk_wmem_queued += want_to_send;
	socket->num_sends_inflight++;
	spin_unlock_irqrestore(&socket->send_buf_counters_lock, flags);

	return 0;
}

/* Library initialization routine: registers us and waits for
 * provider NPI to become ready (which may take some time on boot,
 * so do not call from DriverEntry, call it in a separate thread)
 */

static NTSTATUS SocketsInit(void)
{
	static WSK_CLIENT_NPI	WskClient = { 0 };
	NTSTATUS		Status;

	if (InterlockedCompareExchange(&wsk_state, WSK_INITIALIZING, WSK_DEINITIALIZED) != WSK_DEINITIALIZED)
		return STATUS_ALREADY_REGISTERED;

	WskClient.ClientContext = NULL;
	WskClient.Dispatch = &g_WskDispatch;

	Status = WskRegister(&WskClient, &g_WskRegistration);
	if (!NT_SUCCESS(Status)) {
		InterlockedExchange(&wsk_state, WSK_DEINITIALIZED);
		return Status;
	}

	printk("WskCaptureProviderNPI start.\n");
	Status = WskCaptureProviderNPI(&g_WskRegistration, WSK_INFINITE_WAIT, &g_WskProvider);
	printk("WskCaptureProviderNPI done.\n"); // takes long time! msg out after MVL loaded.

	if (!NT_SUCCESS(Status)) {
		printk(KERN_ERR "WskCaptureProviderNPI() failed with status 0x%08X\n", Status);
		WskDeregister(&g_WskRegistration);
		InterlockedExchange(&wsk_state, WSK_DEINITIALIZED);
		return Status;
	}

	InterlockedExchange(&wsk_state, WSK_INITIALIZED);
	KeSetEvent(&net_initialized_event, 0, FALSE);
	return STATUS_SUCCESS;
}

int windrbd_wait_for_network(void)
{
	NTSTATUS status;

	status = KeWaitForSingleObject(&net_initialized_event, Executive, KernelMode, FALSE, NULL);
	if (status != STATUS_SUCCESS) {
		printk("KeWaitForSingleObject returned %x when waiting for network event\n", status);
		return -1;
	}
	return 0;
}

/* Deregister network programming interface (NPI) and wsk. Reverse of
 * SocketsInit()
 */

static void SocketsDeinit(void)
{
	if (InterlockedCompareExchange(&wsk_state, WSK_INITIALIZED, WSK_DEINITIALIZING) != WSK_INITIALIZED)
		return;
	WskReleaseProviderNPI(&g_WskRegistration);
	WskDeregister(&g_WskRegistration);

	InterlockedExchange(&wsk_state, WSK_DEINITIALIZED);
}

/*
static int disconnect_socket(struct socket *socket)
{
	struct _KEVENT event;
	struct _IRP *irp;
	NTSTATUS status;

	if (wsk_state != WSK_INITIALIZED || socket == NULL)
		return -EINVAL;

	if (socket->wsk_flags != WSK_FLAG_CONNECTION_SOCKET)
		return 0;

	if (socket->error_status != 0)
		return socket->error_status;

	irp = wsk_new_irp(&event, NULL, NULL);
	if (irp == NULL)
		return -ENOMEM;

	status = ((PWSK_PROVIDER_CONNECTION_DISPATCH) socket->wsk_socket->Dispatch)->WskDisconnect(socket->wsk_socket, NULL, 0, irp);

	if (status == STATUS_PENDING) {
		KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
		status = irp->IoStatus.Status;
	}
	IoFreeIrp(irp);

	return winsock_to_linux_error(status);
}

static void drain_send_buffer(struct socket *socket)
{
	if (socket->error_status != 0)
		return;

	socket->about_to_close = true;

	wait_event_interruptible_timeout(
		socket->send_waitqueue,
		socket->sk->sk_wmem_queued == 0,
		socket->sk->sk_sndtimeo);
}
*/

static int CreateSocket(
	ADDRESS_FAMILY		AddressFamily,
	USHORT			SocketType,
	ULONG			Protocol,
	PVOID			SocketContext,
	struct _WSK_CLIENT_LISTEN_DISPATCH *Dispatch,
	ULONG			Flags,
	struct _WSK_SOCKET		**out
)
{
	KEVENT			CompletionEvent;
	PIRP			Irp = NULL;
	NTSTATUS		Status;

	/* NO _printk HERE, WOULD LOOP */
	if (wsk_state != WSK_INITIALIZED || out == NULL)
		return -EINVAL;

	Irp = wsk_new_irp(&CompletionEvent, NULL, NULL);
	if (Irp == NULL)
		return -ENOMEM;

	Status = g_WskProvider.Dispatch->WskSocket(
				g_WskProvider.Client,
				AddressFamily,
				SocketType,
				Protocol,
				Flags,
				SocketContext,
				Dispatch,
				NULL,
				NULL,
				NULL,
				Irp);

	if (Status == STATUS_PENDING) {
		KeWaitForSingleObject(&CompletionEvent, Executive, KernelMode, FALSE, NULL);
		Status = Irp->IoStatus.Status;
	}

	if (NT_SUCCESS(Status))
		*out = (struct _WSK_SOCKET*) Irp->IoStatus.Information;

	IoFreeIrp(Irp);
	return winsock_to_linux_error(Status);
}

static struct _WSK_SOCKET *get_accept_socket(struct socket *listening_socket)
{
	KIRQL flags;
	struct _WSK_SOCKET *ws = NULL;

	if (listening_socket->accept_wsk_sockets == NULL)
		return NULL;

	spin_lock_irqsave(&listening_socket->accept_socket_lock, flags);

	if (listening_socket->accept_sockets_head != listening_socket->accept_sockets_tail) {
		ws = listening_socket->accept_wsk_sockets[listening_socket->accept_sockets_tail];
		listening_socket->accept_sockets_tail++;
		if (listening_socket->accept_sockets_tail >= listening_socket->num_accept_sockets)
			listening_socket->accept_sockets_tail = 0;
	}

	spin_unlock_irqrestore(&listening_socket->accept_socket_lock, flags);

	return ws;
}

static int put_accept_socket(struct socket *listening_socket, struct _WSK_SOCKET *accept_socket)
{
	KIRQL flags;
	int old_accept_sockets_head;

	if (listening_socket->accept_wsk_sockets == NULL)
		return -EINVAL;

	spin_lock_irqsave(&listening_socket->accept_socket_lock, flags);
	old_accept_sockets_head = listening_socket->accept_sockets_head;

	listening_socket->accept_sockets_head++;
	if (listening_socket->accept_sockets_head >= listening_socket->num_accept_sockets)
		listening_socket->accept_sockets_head = 0;

	if (listening_socket->accept_sockets_head == listening_socket->accept_sockets_tail) {
		listening_socket->accept_sockets_head = old_accept_sockets_head;

		spin_unlock_irqrestore(&listening_socket->accept_socket_lock, flags);
		return -ENOBUFS;
	}
	listening_socket->accept_wsk_sockets[old_accept_sockets_head] = accept_socket;

	spin_unlock_irqrestore(&listening_socket->accept_socket_lock, flags);

	return 0;
}

	/* Use this only to close a newly created wsk_socket which
	 * does not have a Linux socket yet (e.g. in accept when
	 * creating Linux socket fails).
	 */

static void close_wsk_socket(struct _WSK_SOCKET *wsk_socket)
{
	struct _IRP *Irp;

	if (wsk_state != WSK_INITIALIZED || wsk_socket == NULL)
		return;

	Irp = wsk_new_irp(NULL, NULL, NULL);
	if (Irp == NULL)
		return;

printk("About to close wsk_socket %p\n", wsk_socket);
	(void) ((PWSK_PROVIDER_BASIC_DISPATCH) wsk_socket->Dispatch)->WskCloseSocket(wsk_socket, Irp);
}


	/* We do not wait for completion here, errors are ignored.
	 */

static void close_socket(struct socket *socket)
{
	struct _IRP *Irp;
	unsigned long irq_flags;

	if (wsk_state != WSK_INITIALIZED || socket == NULL)
		return;

	spin_lock_irqsave(&socket->is_closed_lock, irq_flags);
	if (socket->is_closed) {
		spin_unlock_irqrestore(&socket->is_closed_lock, irq_flags);
		return;
	}
	socket->is_closed = 1;	/* TODO: can it be reopened? Then we need to reset this flag. */
	spin_unlock_irqrestore(&socket->is_closed_lock, irq_flags);

		/* TODO: is this still needed? Or does the diskless test
		 * fail without this msleep():
		 */

	if (socket->error_status == 0)
		msleep(100);

	terminate_receive_thread(socket);

	Irp = wsk_new_irp(NULL, NULL, NULL);
	if (Irp == NULL)
		return;

	if (socket->accept_wsk_sockets != NULL) {
		struct _WSK_SOCKET *ws;

		while ((ws = get_accept_socket(socket)) != NULL) {
			close_wsk_socket(ws);
		}
		kfree(socket->accept_wsk_sockets);
		socket->accept_wsk_sockets = NULL;
	}

/*
	if (socket->error_status == 0)
		drain_send_buffer(socket);
*/

	if (socket->wsk_socket != NULL) {
		mutex_lock(&socket->wsk_mutex);

		/* gracefully disconnect if this is a connection oriented
		 * socket.
		 */

/*
		if (socket->error_status == 0)
			disconnect_socket(socket);
*/
printk("About to close wsk_socket %p\n", socket->wsk_socket);
		(void) ((PWSK_PROVIDER_BASIC_DISPATCH) socket->wsk_socket->Dispatch)->WskCloseSocket(socket->wsk_socket, Irp);
		socket->wsk_socket = NULL;

		mutex_unlock(&socket->wsk_mutex);
	}
	socket->error_status = 0;
}

static int wsk_getname(struct socket *socket, struct sockaddr *uaddr, int peer)
{
	KEVENT		CompletionEvent;
	PIRP		Irp = NULL;
	NTSTATUS	status;

	if (peer == 0)
		return -EOPNOTSUPP;

	if (wsk_state != WSK_INITIALIZED || socket == NULL || socket->wsk_socket == NULL)
		return -EINVAL;

	Irp = wsk_new_irp(&CompletionEvent, NULL, NULL);
	if (Irp == NULL)
		return -ENOMEM;

	status = ((PWSK_PROVIDER_CONNECTION_DISPATCH) socket->wsk_socket->Dispatch)->WskGetRemoteAddress(socket->wsk_socket, uaddr, Irp);
	if (status != STATUS_SUCCESS)
	{
		if (status == STATUS_PENDING) {
			KeWaitForSingleObject(&CompletionEvent, Executive, KernelMode, FALSE, NULL);
			status = Irp->IoStatus.Status;
		}
	}
	IoFreeIrp(Irp);

	if (status == STATUS_SUCCESS)
		return sizeof(*uaddr);

	return winsock_to_linux_error(status);
}

static int wsk_connect(struct socket *socket, struct sockaddr_unsized *vaddr, int sockaddr_len, int flags)
{
	PIRP		Irp = NULL;
	NTSTATUS	Status = STATUS_SUCCESS;

		/* TODO: check/implement those: */
	(void) sockaddr_len;
	(void) flags;

	if (wsk_state != WSK_INITIALIZED || socket == NULL || socket->wsk_socket == NULL || vaddr == NULL)
		return -EINVAL;

	Irp = wsk_new_irp(NULL, socket, connect_completion);
	if (Irp == NULL)
		return -ENOMEM;

	socket->is_connected = false;
	Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH) socket->wsk_socket->Dispatch)->WskConnect(
		socket->wsk_socket,
		(struct sockaddr*) vaddr,
		0,
		Irp);

	if (Status == STATUS_PENDING) {
		int ret;

		ret = wait_event_interruptible_timeout(
			socket->connected_waitqueue,
			socket->is_connected,
			socket->sk->sk_sndtimeo);

		if (ret == 0)
			ret = -EAGAIN;

		if (ret == -EAGAIN ||		/* Timed out */
		    ret == -EINTR ||		/* Signal was sent */
		    ret == -ERESTARTSYS) {	/* Signal was sent */
			IoCancelIrp(Irp);
			IoFreeIrp(Irp);

			return ret;
		}
		Status = STATUS_SUCCESS;
	}

	if (Status == STATUS_SUCCESS)
	{
		Status = Irp->IoStatus.Status;
		if (Status == STATUS_SUCCESS) {
			socket->sk->sk_state = TCP_ESTABLISHED;
			wake_up(&socket->buffer_available);
			wake_up(&socket->data_available);
		}
	}
	IoFreeIrp(Irp);

	return winsock_to_linux_error(Status);
}

static int sock_create_linux_socket(struct socket **out, unsigned short type);

int kernel_accept(struct socket *socket, struct socket **newsock, int io_flags)
{
	int err;
	struct _WSK_SOCKET *wsk_socket;
	struct socket *accept_socket;

	if (wsk_state != WSK_INITIALIZED || socket == NULL || socket->wsk_socket == NULL)
		return -EINVAL;

	if (socket->accept_wsk_sockets == NULL) {
		printk("Warning: accept() without listen() called.\n");
		return -EINVAL;
	}

	do {
		wsk_socket = get_accept_socket(socket);

		if (wsk_socket == NULL) {
			if ((io_flags & O_NONBLOCK) != 0)
				return -EWOULDBLOCK;

			/* TODO: handle signals */
			KeWaitForSingleObject(&socket->accept_event, Executive, KernelMode, FALSE, NULL);
		}
	} while (wsk_socket == NULL);

	err = sock_create_linux_socket(&accept_socket, SOCK_STREAM);
	if (err < 0)
		close_wsk_socket(wsk_socket);
	else {
		accept_socket->wsk_socket = wsk_socket;
		accept_socket->wsk_flags = WSK_FLAG_CONNECTION_SOCKET;
		accept_socket->sk->sk_state = TCP_ESTABLISHED;
		accept_socket->sk->sk_state_change = socket->sk->sk_state_change;
		accept_socket->sk->sk_user_data = socket->sk->sk_user_data;

		wake_up(&accept_socket->buffer_available);
		wake_up(&accept_socket->data_available);
		*newsock = accept_socket;
	}

	return err;
}

	/* TODO: Or use the ControlSocket function */

static int wsk_set_event_callbacks(struct socket *socket, int mask)
{
	KEVENT CompletionEvent;
	PIRP Irp;
	NTSTATUS Status;
	WSK_EVENT_CALLBACK_CONTROL callbackControl;

	if (wsk_state != WSK_INITIALIZED || socket == NULL || socket->wsk_socket == NULL)
		return -EINVAL;

	Irp = wsk_new_irp(&CompletionEvent, NULL, NULL);
	if (Irp == NULL)
		return -ENOMEM;

	callbackControl.NpiId = &NPI_WSK_INTERFACE_ID;
	callbackControl.EventMask = mask;

	Status = ((PWSK_PROVIDER_BASIC_DISPATCH)socket->wsk_socket->Dispatch)->WskControlSocket(socket->wsk_socket,
	        WskSetOption,
		SO_WSK_EVENT_CALLBACK,
		SOL_SOCKET,
		sizeof(WSK_EVENT_CALLBACK_CONTROL),
		&callbackControl,
		0,
		NULL,
		NULL,
		Irp
        );

	if (Status == STATUS_PENDING) {
		KeWaitForSingleObject(&CompletionEvent, Executive, KernelMode, FALSE, NULL);
		Status = Irp->IoStatus.Status;
	}

	IoFreeIrp(Irp);
	return winsock_to_linux_error(Status);
}

/* This just sets the callback event mask, socket->wsk_socket
 * must be a LISTEN socket (WSK_FLAG_LISTEN_SOCKET).
 */

static int wsk_listen(struct socket *socket, int backlog)
{
	if (wsk_state != WSK_INITIALIZED || socket == NULL || socket->wsk_socket == NULL)
		return -EINVAL;

	if (socket->accept_wsk_sockets != NULL) {
		printk("Warning: socket->accept_sockets is != NULL (%p), currently only one call to listen() is supported for a socket\n");
	} else {
		socket->accept_wsk_sockets = kmalloc(sizeof(struct _WSK_SOCKET*)*backlog, GFP_KERNEL);
		if (socket->accept_wsk_sockets == NULL)
			return -ENOMEM;

		socket->num_accept_sockets = backlog;
		socket->accept_sockets_head = 0;
		socket->accept_sockets_tail = 0;
	}

	return wsk_set_event_callbacks(socket, WSK_EVENT_ACCEPT);
}

int kernel_sock_shutdown(struct socket *sock, enum sock_shutdown_cmd how)
{
		/* TODO: one day ... */
	(void) how;

	if (wsk_state != WSK_INITIALIZED || sock == NULL || sock->wsk_socket == NULL)
		return -EINVAL;

	sock->sk->sk_state = 0;
	close_socket(sock);

	return 0;
}

static void dump_packet(unsigned char *buf, size_t buflen);

/* Low level sending function. Waits if the send buffer is full.
 * Sends len bytes from buffer buf using connected socket socket.
 * page is just for grabbing a reference to the page (and releasing
 * it in the completion routine) if the buffer is referenced by
 * a page. It may be NULL.
 * RemoteAddress is the remote address if the socket is a datagram
 * (i.e. UDP) socket. In that case WskSendTo (instead of WskSend)
 * will be called.
 */

static ssize_t do_send(struct socket *socket, void *buf, int len, struct page *page, PSOCKADDR RemoteAddress)
{
	struct _IRP *Irp;
	struct _WSK_BUF *WskBuffer;
	struct send_page_completion_info *completion;
	NTSTATUS status;
	int err, err2;
	int flags = 0;
	char *tmp_buffer;

	if (wsk_state != WSK_INITIALIZED || !socket || !socket->wsk_socket || !buf || ((int) len <= 0))
		return -EINVAL;

	if (socket->about_to_close)
		return -EINVAL;

	if (socket->error_status != 0)
		return socket->error_status;

	if (page)
		get_page(page);	/* we might sleep soon, do this before */

	err = wait_for_sendbuf(socket, len);
	if (err < 0)
		goto out_put_page;

	WskBuffer = kzalloc(sizeof(*WskBuffer), GFP_KERNEL);
	if (WskBuffer == NULL) {
		err = -ENOMEM;
		goto out_have_sent;
	}

	completion = kzalloc(sizeof(*completion), GFP_KERNEL);
	if (completion == NULL) {
		err = -ENOMEM;
		goto out_free_wsk_buffer;
	}

#if (defined KMALLOC_DEBUG) && (defined WINNT_52)

	/* We copy what we send to a tmp buffer, so
	 * caller may free or use otherwise what we
	 * have got in Buffer.
	 * Reason is that with kmalloc_debug the allocated
	 * region is not equal the pointer returned. At
	 * least Windows Server 2003 SP2 32 bit has a
	 * problem with that, so use the ExAllocatePoolWithTag
	 * function directory instead of kmalloc() here.
	 */

	if (page != NULL) {
		put_page(page);
		page = NULL;
	}

	tmp_buffer = ExAllocatePoolWithTag(WinDRBDNonPagedPool, len, DRBD_TAG);

	if (tmp_buffer == NULL) {
		err = -ENOMEM;
		goto out_free_completion;
	}
	memcpy(tmp_buffer, buf, len);

	status = InitWskBuffer(tmp_buffer, len, WskBuffer, FALSE, TRUE);
#else
	if (page == NULL || page->is_system_buffer) {

		/* We copy what we send to a tmp buffer, so
		 * caller may free or use otherwise what we
		 * have got in Buffer. Also copiing pages
		 * that we are not sure if they are from
		 * NonPaged pools (as indicated by
		 * is_system_buffer) need to be copiied,
		 * since we don't have MmProbeAndLockPages
		 * any more.
		 */

		tmp_buffer = kmalloc(len, GFP_KERNEL);
		if (tmp_buffer == NULL) {
			err = -ENOMEM;
			goto out_free_completion;
		}
		memcpy(tmp_buffer, buf, len);

		status = InitWskBuffer(tmp_buffer, len, WskBuffer, FALSE, TRUE);

		if (page != NULL) {
			put_page(page);
			page = NULL;
		}
	} else {
		tmp_buffer = NULL;
		status = InitWskBuffer(buf, len, WskBuffer, FALSE, TRUE);
	}
#endif
	if (!NT_SUCCESS(status)) {
		err = -ENOMEM;
		goto out_maybe_free_tmp_buffer;
	}

	completion->data_buffer = tmp_buffer;  /* may be NULL */
	completion->page = page;	/* may be NULL */
	completion->wsk_buffer = WskBuffer;
	completion->socket = socket;
	completion->the_mdl = WskBuffer->Mdl;
	kref_get(&socket->kref);

	err2 = add_completion(completion);
	if (err2 != 0) {
		err = -ENOMEM;
		goto out_free_wsk_buffer_mdl;
	}

	Irp = IoAllocateIrp(1, FALSE);
	if (Irp == NULL) {
		err = -ENOMEM;
		goto out_remove_completion;
	}
	Irp->Tail.Overlay.Thread = PsGetCurrentThread();
	IoSetCompletionRoutine(Irp, send_page_completion_onlyonce, completion, TRUE, TRUE, TRUE);

	if (socket->no_delay)
		flags |= WSK_FLAG_NODELAY;
	else
		flags &= ~WSK_FLAG_NODELAY;

	mutex_lock(&socket->wsk_mutex);

	if (socket->wsk_socket == NULL) {
		err = -ENOTCONN;
		goto out_unlock_mutex;
	}
	if (socket->wsk_flags == WSK_FLAG_DATAGRAM_SOCKET) {
		status = ((PWSK_PROVIDER_DATAGRAM_DISPATCH) socket->wsk_socket->Dispatch)->WskSendTo(
			socket->wsk_socket,
			WskBuffer,
			0,
			RemoteAddress,
			0,
			NULL,
			Irp);
	} else {
		printk("do_send dumping packet\n");
		dump_packet(buf, len);
		shape_traffic(len, &socket->send_tc);
		firewall(buf, len, true);

		status = ((PWSK_PROVIDER_CONNECTION_DISPATCH) socket->wsk_socket->Dispatch)->WskSend(
			socket->wsk_socket,
			WskBuffer,
			flags,
			Irp);
	}
	mutex_unlock(&socket->wsk_mutex);

	switch (status) {
	case STATUS_PENDING:
			/* This now behaves just like Linux kernel socket
			 * sending functions do for TCP/IP: on return,
			 * the data is queued, if there is an error later
			 * we cannot know now, but a follow-up sending
			 * function will fail. To know about it, we
			 * have a error_status field in our socket struct
			 * which is set by the completion routine on
			 * error.
			 */

		return len;

	case STATUS_SUCCESS:
		return (LONG) Irp->IoStatus.Information;
	}
	err = winsock_to_linux_error(status);
	if (err != 0 && err != -ENOMEM && err != -EAGAIN && err != -EINTR && err != -ERESTARTSYS)
		socket->error_status = err;

		/* Resources are freed by completion routine. */
	return err;

out_unlock_mutex:
	mutex_unlock(&socket->wsk_mutex);
out_remove_completion:
	remove_completion(completion);
out_free_wsk_buffer_mdl:
        kref_put(&socket->kref, sock_really_free);
	FreeWskBuffer(WskBuffer, 1);
out_maybe_free_tmp_buffer:
	kfree(tmp_buffer);
out_free_completion:
	kfree(completion);
out_free_wsk_buffer:
	kfree(WskBuffer);
out_have_sent:
	have_sent(socket, len);
out_put_page:
	if (page)
		put_page(page);

	if (err != 0 && err != -ENOMEM && err != -EAGAIN && err != -EINTR && err != -ERESTARTSYS)
		socket->error_status = err;
	return err;
}

static ssize_t wsk_sendpage(struct socket *socket, struct page *page, int offset, size_t len, int flags)
{
	if (!page)
		return -EINVAL;

	return do_send(socket, (void*) (((unsigned char *) page->addr)+offset), len, page, NULL);
}


	/* TODO: implement MSG_MORE? */
	/* TODO: honor len */

int kernel_sendmsg(struct socket *socket, struct msghdr *msg, struct kvec *vec,
                   size_t num, size_t len)
{
	int i, ret, bytes_sent;

	bytes_sent = 0;
	for (i=0;i<num;i++) {
		ret = do_send(socket, vec[i].iov_base, vec[i].iov_len, NULL, NULL);
		if (ret < 0)
			return ret;
		bytes_sent += ret;
		if (ret != vec[i].iov_len)
			break;
	}
	return bytes_sent;
}

int sock_sendmsg(struct socket *socket, struct msghdr *msg)
{
	const struct bio_vec *bio_vec = msg->msg_iter.bvec;

	return do_send(socket, bio_vec->bv_page->addr+bio_vec->bv_offset, bio_vec->bv_len, bio_vec->bv_page, NULL);
}

/* Do not use printk's in here, will loop forever... */

int SendTo(struct socket *socket, void *buf, size_t len, PSOCKADDR RemoteAddress)
{
	return do_send(socket, buf, len, NULL, RemoteAddress);
}


static int wsk_recvmsg(struct socket *socket, struct msghdr *msg, struct kvec *vec,
                   size_t num, size_t len, int flags)
{
	PIRP		Irp = NULL;
	WSK_BUF		WskBuffer = { 0 };
	LONG		BytesReceived;
	NTSTATUS	Status;
	ULONG		wsk_flags;

	int remaining_time;
	int cancel_remaining_time;

printk("1 socket is %p socket->write_index is %d socket->read_index is %d\n", socket, socket->write_index, socket->read_index);

	if (wsk_state != WSK_INITIALIZED || !socket || !socket->wsk_socket || !vec || vec[0].iov_base == NULL || ((int) vec[0].iov_len == 0))
		return -EINVAL;

	if (num != 1)
		return -EOPNOTSUPP;

	if (socket->error_status != 0)
		return socket->error_status;

	Status = InitWskBuffer(vec[0].iov_base, vec[0].iov_len, &WskBuffer, TRUE, TRUE);
	if (!NT_SUCCESS(Status)) {
		return winsock_to_linux_error(Status);
	}

	Irp = wsk_new_irp(NULL, socket, receive_completion);
	if (Irp == NULL) {
		FreeWskBuffer(&WskBuffer, 1);
		return -ENOMEM;
	}

	wsk_flags = 0;
	if (flags & MSG_WAITALL)
		wsk_flags |= WSK_FLAG_WAITALL;

	mutex_lock(&socket->wsk_mutex);

	if (socket->wsk_socket == NULL) {
		mutex_unlock(&socket->wsk_mutex);
		FreeWskBuffer(&WskBuffer, 1);
		return -ENOTCONN;
	}
printk("2 about to call Wsk wsk_socket is %p socket is %p socket->write_index is %d socket->read_index is %d\n", socket->wsk_socket, socket, socket->write_index, socket->read_index);
	socket->data_received = false;
	Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH) socket->wsk_socket->Dispatch)->WskReceive(
				socket->wsk_socket,
				&WskBuffer,
				wsk_flags,
				Irp);
printk("3 data received wsk_socket is %p socket is %p socket->write_index is %d socket->read_index is %d Status is %08x\n", socket->wsk_socket, socket, socket->write_index, socket->read_index, Status);
	mutex_unlock(&socket->wsk_mutex);

	if (Status == STATUS_PENDING)
	{
printk("4 pending is %p socket->write_index is %d socket->read_index is %d Status is %08x\n", socket, socket->write_index, socket->read_index, Status);
		remaining_time = wait_event_interruptible_timeout(
			socket->receive_waitqueue,
			socket->data_received,
			socket->sk->sk_rcvtimeo);

		if (remaining_time == 0)
			remaining_time = -EAGAIN;

		if (remaining_time == -EINTR || remaining_time == -EAGAIN || remaining_time == -ERESTARTSYS)
		{
			IoCancelIrp(Irp);
			cancel_remaining_time = wait_event_interruptible_timeout(
				socket->receive_waitqueue,
				socket->data_received,
				socket->sk->sk_rcvtimeo);

			if (cancel_remaining_time <= 0)
				printk("Warning: cancel_remaining_time is %d after IRP cancellation\n", cancel_remaining_time);

			if (Irp->IoStatus.Information > 0)
{
				BytesReceived = Irp->IoStatus.Information;
printk("5 after pending is %p socket->write_index is %d socket->read_index is %d Status is %08x BytesReceived is %d\n", socket, socket->write_index, socket->read_index, Status, BytesReceived);
}
			else
{
				BytesReceived = remaining_time;
printk("6 timeout or so after pending is %p socket->write_index is %d socket->read_index is %d Status is %08x BytesReceived is %d\n", socket, socket->write_index, socket->read_index, Status, BytesReceived);
}

			goto out;
		}
		Status = Irp->IoStatus.Status;
printk("7 got data after pending is %p socket->write_index is %d socket->read_index is %d Status is %08x\n", socket, socket->write_index, socket->read_index, Status);
	}
	if (Status == STATUS_SUCCESS)
{
		BytesReceived = (LONG) Irp->IoStatus.Information;
printk("8 got data after pending is %p socket->write_index is %d socket->read_index is %d Status is %08x BytesReceived is %d\n", socket, socket->write_index, socket->read_index, Status, BytesReceived);
}
	else
{
		BytesReceived = winsock_to_linux_error(Status);
printk("9 some error socket is %p socket->write_index is %d socket->read_index is %d Status is %08x BytesReceived is %d\n", socket, socket->write_index, socket->read_index, Status, BytesReceived);
}

out:
	IoFreeIrp(Irp);
	FreeWskBuffer(&WskBuffer, 1);

	if (BytesReceived < 0 && BytesReceived != -EINTR && BytesReceived != -EAGAIN && BytesReceived != -ERESTARTSYS) {
		socket->error_status = BytesReceived;
	}
	if (BytesReceived > 0) {
		printk("wsk_receive dumping packet\n");
		dump_packet(vec[0].iov_base, BytesReceived);
		shape_traffic(BytesReceived, &socket->receive_tc);
		firewall(vec[0].iov_base, BytesReceived, false);
	}
	return BytesReceived;
}

/* TODO for receiver cache:

	.) Test: disconnect on secondary
	.) Test: network outage (on linux using iptables)

   Done:
	.) Make it optional (via registry key, default on)
	.) Make it work with DRBD (Wrong magic value)
	.) Compare performance
		It is about 2-4 times faster than before (!).
	.) Test speed with -rc9
		Yes rc9 is really slow
	.) Rejected: Return partial data received on connection close / error?
	.) dynamically allocate receive buffer. And make its size
	   configurable (via registry key).
	.) Rejected: BSOD when writing on Primary
		Couldn't reproduce, continue observing.

*/

/* Do nothing..just for debugging ... */
static void dump_packet(unsigned char *buf, size_t buflen)
{
//	return;

	size_t i;
	char s[80];
	int pos;

	pos=0;
	printk("got %d bytes, outputting first 32 (max)\n", buflen);
        if (buflen > 32) buflen = 32;
	for (i=0;i<buflen;i++) {
		if (i%16 == 0)
			pos+=snprintf(s+pos, sizeof(s)-pos-1, "%08x: ", i);
		pos+=snprintf(s+pos, sizeof(s)-pos-1, "%02x ", buf[i]);
		if (i%16==15) {
			printk("%s\n", s);
			pos=0;
		}
	}
	if (i%16 != 0)
		printk("%s\n", s);
}

	/* This function returns data received by the receive_cache
	 * thread. We need that extra thread for performance reasons.
	 */

int kernel_recvmsg(struct socket *socket, struct msghdr *msg, struct kvec *vec,
                   size_t num, size_t len, int flags)
{
	size_t bytes_to_copy;
	size_t return_buffer_index;
	KIRQL irq_flags;
	int ret;
	LONG_PTR timeout, remaining_time;

	if (wsk_state != WSK_INITIALIZED || !socket || !socket->wsk_socket || !vec || vec[0].iov_base == NULL || ((int) vec[0].iov_len == 0))
		return -EINVAL;

printk("1 socket is %p socket->write_index is %d socket->read_index is %d\n", socket, socket->write_index, socket->read_index);

	if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
		if (!socket->have_printed_status) {
			if (!socket->receiver_cache_enabled)
				printk("Receiver cache disabled\n");
			else
				printk("Receiver cache enabled, buffer size is %d (socket is %p)\n", socket->receive_buffer_size, socket);

			socket->have_printed_status = true;
		}
	} else {
		printk("KeGetCurrentIrql() in kernel_recvmsg() should not happen.\n");
	}

	if (!socket->receiver_cache_enabled) {
		ret = wsk_recvmsg(socket, msg, vec, num, len, flags);
		if (ret > 0)
			dump_packet(vec[0].iov_base, ret);
		return ret;
	}

	if (num != 1)
		return -EOPNOTSUPP;

	if (socket->error_status != 0)
		return socket->error_status;

	return_buffer_index = 0;

printk("2 socket is %p socket->write_index is %d socket->read_index is %d\n", socket, socket->write_index, socket->read_index);
	timeout = socket->sk->sk_rcvtimeo;
	while (1) {
		if (timeout < 0) {
			printk("Warning: timeout < 0 before wait_event_interruptible_timeout...\n");
			return -EINVAL;
		}
printk("3 socket is %p socket->write_index is %d socket->read_index is %d\n", socket, socket->write_index, socket->read_index);
		remaining_time = wait_event_interruptible_timeout(
			socket->data_available,
			socket->write_index != socket->read_index ||
			(socket->write_index == socket->read_index && socket->receive_buffer_full) ||
			socket->error_status != 0 ||
			socket->sk->sk_state != TCP_ESTABLISHED ||
			((flags & MSG_DONTWAIT) != 0),
			timeout);

printk("4 socket is %p socket->write_index is %d socket->read_index is %d\n", socket, socket->write_index, socket->read_index);
		ret = 1;
		if (remaining_time < 0) {
			ret = remaining_time;
			if (ret == -EINTR)
				ret = -ERESTARTSYS;
		}
		if (remaining_time == 0)
			ret = -EAGAIN;
		timeout = remaining_time;

		if (socket->error_status != 0)
			ret = socket->error_status;
		if (socket->sk->sk_state != TCP_ESTABLISHED)
			ret = 0;

		if (((flags & MSG_DONTWAIT) != 0) && (ret == 1))
			ret = 0;

printk("5 socket is %p socket->write_index is %d socket->read_index is %d\n", socket, socket->write_index, socket->read_index);
		spin_lock_irqsave(&socket->receive_lock, irq_flags);
		if (socket->read_index < socket->write_index)
			bytes_to_copy = socket->write_index - socket->read_index;
		else {
			if (socket->read_index == socket->write_index) {
				if (socket->receive_buffer_full)
					bytes_to_copy = socket->receive_buffer_size - socket->read_index;
				else
					bytes_to_copy = 0;
			} else { /* read_index > write_index */
				bytes_to_copy = socket->receive_buffer_size - socket->read_index;
			}
		}
		spin_unlock_irqrestore(&socket->receive_lock, irq_flags);
printk("6 socket is %p socket->write_index is %d socket->read_index is %d bytes_to_copy is %d\n", socket, socket->write_index, socket->read_index, bytes_to_copy);

		if (bytes_to_copy > len-return_buffer_index) {
			bytes_to_copy = len-return_buffer_index;
		}
printk("7 socket is %p socket->write_index is %d socket->read_index is %d bytes_to_copy is %d\n", socket, socket->write_index, socket->read_index, bytes_to_copy);

		if (bytes_to_copy <= 0) {
			if (ret != 1)
				return ret;

			continue;
		}

		memcpy(&((char*)vec[0].iov_base)[return_buffer_index], 
			&socket->receive_buffer[socket->read_index],
			bytes_to_copy);

printk("8 socket is %p socket->write_index is %d socket->read_index is %d bytes_to_copy is %d\n", socket, socket->write_index, socket->read_index, bytes_to_copy);
		spin_lock_irqsave(&socket->receive_lock, irq_flags);

		return_buffer_index += bytes_to_copy;
		socket->read_index += bytes_to_copy;

		if (socket->read_index == socket->receive_buffer_size)
			socket->read_index = 0;

		if (socket->write_index == socket->read_index)
			socket->receive_buffer_full = false;

		spin_unlock_irqrestore(&socket->receive_lock, irq_flags);
printk("9 socket is %p socket->write_index is %d socket->read_index is %d bytes_to_copy is %d\n", socket, socket->write_index, socket->read_index, bytes_to_copy);

		wake_up(&socket->buffer_available);

		if (flags & MSG_WAITALL) {
			if (ret != 1 || return_buffer_index == len) {
				dump_packet(vec[0].iov_base, return_buffer_index);
				return return_buffer_index;
			}
		} else {
			dump_packet(vec[0].iov_base, return_buffer_index);
			return return_buffer_index;
		}
		if (ret != 1)
			return ret;
	}
	return -EINVAL;
}

static int socket_receive_thread(void *p)
{
	struct socket *s = p;
        struct kvec iov = { 0 };
        struct msghdr msg = { .msg_flags = 0 };
	int err;
	KIRQL flags;

printk("1 socket is %p socket->write_index is %d socket->read_index is %d\n", s, s->write_index, s->read_index);

// TODO: maybe enable this again?
	while (1) {
printk("2 socket is %p socket->write_index is %d socket->read_index is %d\n", s, s->write_index, s->read_index);
		wait_event(s->buffer_available, 
			!s->receive_thread_should_run ||
			(s->sk->sk_state == TCP_ESTABLISHED &&
			(s->write_index != s->read_index ||
			(s->write_index == s->read_index && !s->receive_buffer_full)))); 

		if (!s->receive_thread_should_run)
			break;

printk("3 socket is %p socket->write_index is %d socket->read_index is %d\n", s, s->write_index, s->read_index);
		spin_lock_irqsave(&s->receive_lock, flags);
		if (s->read_index == s->write_index && !s->receive_buffer_full) {
			s->read_index = s->write_index = 0;
			iov.iov_len = s->receive_buffer_size;
		} else {
			if (s->read_index < s->write_index)
				iov.iov_len = s->receive_buffer_size-s->write_index;
			else
				iov.iov_len = s->read_index-s->write_index;
		}
		iov.iov_base = &s->receive_buffer[s->write_index];
		spin_unlock_irqrestore(&s->receive_lock, flags);
printk("4 socket is %p socket->write_index is %d socket->read_index is %d\n", s, s->write_index, s->read_index);

		if (iov.iov_len == 0) {
			printk("Warning: iov.iov_len is 0 in WinDRBD receiver thread .. should not happen.\n");
			continue;	/* wait_event should block */
		}
		err = wsk_recvmsg(s, &msg, &iov, 1, iov.iov_len, msg.msg_flags);
printk("5 socket is %p socket->write_index is %d socket->read_index is %d err is %d\n", s, s->write_index, s->read_index, err);

		if (err == -EAGAIN || err == -EINTR || err == -ERESTARTSYS)
			continue;

		if (err <= 0) {
			printk(KERN_DEBUG "wsk_recvmsg returned %d, terminating receiver thread.\n", err);
			break;
		}

printk("6 socket is %p socket->write_index is %d socket->read_index is %d err is %d\n", s, s->write_index, s->read_index, err);
		spin_lock_irqsave(&s->receive_lock, flags);

		s->write_index+=err;
		if (s->write_index == s->receive_buffer_size)
			s->write_index = 0;

		if (s->write_index == s->read_index)
			s->receive_buffer_full = true;

		spin_unlock_irqrestore(&s->receive_lock, flags);
printk("7 socket is %p socket->write_index is %d socket->read_index is %d err is %d\n", s, s->write_index, s->read_index, err);

		wake_up(&s->data_available);
		if (s->sk->sk_data_ready)
			s->sk->sk_data_ready(s->sk);
printk("8 socket is %p socket->write_index is %d socket->read_index is %d err is %d\n", s, s->write_index, s->read_index, err);
	}

	s->sk->sk_state = TCP_NO_CONNECTION;
	wake_up(&s->data_available);
	kref_put(&s->kref, sock_really_free);
//	complete(&s->receiver_thread_completion);

	return 0;
}

/* Must not printk() from in here, might loop forever */
static int wsk_bind(
	struct socket *socket,
	struct sockaddr_unsized *myaddr,
	int sockaddr_len
)
{
	KEVENT		CompletionEvent;
	PIRP		Irp = NULL;
	NTSTATUS	Status;
	(void) sockaddr_len;	/* TODO: check this parameter */

	if (wsk_state != WSK_INITIALIZED || socket == NULL || socket->wsk_socket == NULL || myaddr == NULL)
		return -EINVAL;

	Irp = wsk_new_irp(&CompletionEvent, NULL, NULL);
	if (Irp == NULL)
		return -ENOMEM;

	Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH) socket->wsk_socket->Dispatch)->WskBind(
		socket->wsk_socket,
		(struct sockaddr*) myaddr,
		0,
		Irp);

	if (Status == STATUS_PENDING) {
		KeWaitForSingleObject(&CompletionEvent, Executive, KernelMode, FALSE, NULL);
		Status = Irp->IoStatus.Status;
	}
	IoFreeIrp(Irp);
	return winsock_to_linux_error(Status);
}

static NTSTATUS ControlSocket(
	__in PWSK_SOCKET	WskSocket,
	__in ULONG			RequestType,
	__in ULONG		    ControlCode,
	__in ULONG			Level,
	__in SIZE_T			InputSize,
	__in_opt PVOID		InputBuffer,
	__in SIZE_T			OutputSize,
	__out_opt PVOID		OutputBuffer,
	__out_opt SIZE_T	*OutputSizeReturned
)
{
	KEVENT		CompletionEvent;
	PIRP		Irp = NULL;
	NTSTATUS	Status;

	if (wsk_state != WSK_INITIALIZED || !WskSocket)
		return -EINVAL;

	Irp = wsk_new_irp(&CompletionEvent, NULL, NULL);
	if (Irp == NULL)
		return -ENOMEM;

	Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH) WskSocket->Dispatch)->WskControlSocket(
				WskSocket,
				RequestType,		// WskSetOption, 
				ControlCode,		// SIO_WSK_QUERY_RECEIVE_BACKLOG, 
				Level,				// IPPROTO_IPV6,
				InputSize,			// sizeof(optionValue),
				InputBuffer,		// NULL, 
				OutputSize,			// sizeof(int), 
				OutputBuffer,		// &backlog, 
				OutputSizeReturned, // NULL,
				Irp);


	if (Status == STATUS_PENDING) {
		KeWaitForSingleObject(&CompletionEvent, Executive, KernelMode, FALSE, NULL);
		Status = Irp->IoStatus.Status;
	}

	IoFreeIrp(Irp);
	return Status;
}

int kernel_setsockopt(struct socket *sock, int level, int optname, char *optval,
		      unsigned int optlen)
{
	NTSTATUS status;
	ULONG flag;

	if (sock == NULL)
		return -EINVAL;

	switch (level) {
	case SOL_TCP:
		switch (optname) {
		case TCP_NODELAY:
			if (optlen < 1)
				return -EINVAL;

			sock->no_delay = *optval;
			break;
		default:
			return -EOPNOTSUPP;
		}
		break;

	case SOL_SOCKET:
		switch (optname) {
		case SO_REUSEADDR:
			if (optlen < 1)
				return -EINVAL;

			flag = *optval;	
			status = ControlSocket(sock->wsk_socket, WskSetOption, SO_REUSEADDR, SOL_SOCKET, sizeof(flag), &flag, 0, NULL, NULL);

			return winsock_to_linux_error(status);

		default:
			return -EOPNOTSUPP;
		}

	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

struct proto_ops winsocket_ops = {
	.bind = wsk_bind,
	.listen = wsk_listen,
	.connect = wsk_connect,
	.sendpage = wsk_sendpage,
	.getname = wsk_getname
};

static void wsk_sock_state_change(struct sock *sk)
{
}

	/* Unimplemented at the moment. DRBD is patched to
	 * call windrbd_update_socket_buffer_sizes() to notify
	 * us. Reason is that there seems to be no callback
	 * when the receive buffer size is also changed.
	 */

static void wsk_sock_write_space(struct sock *sk)
{
}

static int sock_create_linux_socket(struct socket **out, unsigned short type)
{
	struct socket *socket;

	socket = kzalloc(sizeof(*socket), GFP_KERNEL);
	if (!socket)
		return -ENOMEM;

	socket->sk = kzalloc(sizeof(*socket->sk), GFP_KERNEL);
	if (!socket->sk) {
		kfree(socket);
		return -ENOMEM; 
	}

	/* Note that fields that are to be initialized to 0 or NULL
	 * are omitted here, we're doing kzalloc ...
	 */
	socket->error_status = 0;

	kref_init(&socket->kref);
	spin_lock_init(&socket->send_buf_counters_lock);
	spin_lock_init(&socket->accept_socket_lock);
	spin_lock_init(&socket->is_closed_lock);
	socket->num_sends_inflight = 0;
	KeInitializeEvent(&socket->accept_event, SynchronizationEvent, FALSE);
	mutex_init(&socket->wsk_mutex);
	socket->ops = &winsocket_ops;
	socket->about_to_close = false;

	get_registry_int(L"enable_receiver_cache", &socket->receiver_cache_enabled, 1);
	init_waitqueue_head(&socket->buffer_available);
	init_waitqueue_head(&socket->data_available);
	init_waitqueue_head(&socket->connected_waitqueue);
	init_waitqueue_head(&socket->receive_waitqueue);
	init_waitqueue_head(&socket->send_waitqueue);

	socket->have_printed_status = false;

/* TODO: also for SOCK_DGRAM but not for printk socket. printk at the
 * moment the only one using SOCK_DGRAM but this may change...
 */
	if (type != SOCK_STREAM)
		socket->receiver_cache_enabled = false;

	if (socket->receiver_cache_enabled) {
		get_registry_int(L"receive_buffer_size", &socket->receive_buffer_size, RECEIVE_BUFFER_DEFAULT_SIZE);
		if (socket->receive_buffer_size < 4096)
			socket->receive_buffer_size = 4096;
		if (socket->receive_buffer_size > 4*1024*1024)
			socket->receive_buffer_size = 4*1024*1024;
		socket->receive_buffer = kmalloc(socket->receive_buffer_size, GFP_KERNEL);
		if (socket->receive_buffer == NULL) {
			printk("Warning: could not allocate memory for socket receive buffer (size is %d), receiver cache disabled\n", socket->receive_buffer_size);
			socket->receiver_cache_enabled = false;
		} else {
			socket->write_index = 0;
			socket->read_index = 0;
//			init_completion(&socket->receiver_thread_completion);
			spin_lock_init(&socket->receive_lock);
			memset(socket->receive_buffer, 0xab, socket->receive_buffer_size);
		}
	}

	socket->sk->sk_sndbuf = 4*1024*1024;
	socket->sk->sk_rcvbuf = 4*1024*1024;
	socket->sk->sk_wmem_queued = 0;
	socket->sk->sk_socket = socket;
	socket->sk->sk_sndtimeo = 10*HZ;
	socket->sk->sk_rcvtimeo = 10*HZ;
	socket->sk->sk_state_change = wsk_sock_state_change;
	socket->sk->sk_write_space = wsk_sock_write_space;
	rwlock_init(&socket->sk->sk_callback_lock);

	socket->send_tc.last_epoch = 0;
	socket->send_tc.bytes_tranferred_in_this_epoch = 0;
	socket->receive_tc.last_epoch = 0;
	socket->receive_tc.bytes_tranferred_in_this_epoch = 0;

	if (socket->receiver_cache_enabled) {
		socket->receive_thread_should_run = true;
				/* This matches the kref_put at the end of
				 * the receiver thread. We must have it here
				 * before the thread is started because the
				 * socket might be freed before the thread
				 * actually starts.
				 */
		kref_get(&socket->kref);

printk("socket is %p socket->write_index is %d socket->read_index is %d\n", socket, socket->write_index, socket->read_index);
		kthread_run(socket_receive_thread, socket, "receive_cache");
	}

	*out = socket;

	return 0;
}

static NTSTATUS WSKAPI wsk_incoming_connection (
    _In_  PVOID         SocketContext,
    _In_  ULONG         Flags,
    _In_  PSOCKADDR     LocalAddress,
    _In_  PSOCKADDR     RemoteAddress,
    _In_opt_  PWSK_SOCKET AcceptSocket,
    _Outptr_result_maybenull_ PVOID *AcceptSocketContext,
    _Outptr_result_maybenull_ CONST WSK_CLIENT_CONNECTION_DISPATCH **AcceptSocketDispatch
)
{
	struct socket *socket = (struct socket*) SocketContext;
	int err;

	if (socket->accept_wsk_sockets == NULL) {
		printk("Warning: incoming_connection() without listen() called.\n");
		return -EINVAL;
	}

	err = put_accept_socket(socket, AcceptSocket);

	if (err < 0) {
		close_wsk_socket(AcceptSocket);
		socket->dropped_accept_sockets++;

		return STATUS_INSUFFICIENT_RESOURCES;
	}
	KeSetEvent(&socket->accept_event, IO_NO_INCREMENT, FALSE);

	if (socket->sk->sk_state_change)
		socket->sk->sk_state_change(socket->sk);

	if (AcceptSocketContext)
		*AcceptSocketContext = NULL;
	if (AcceptSocketDispatch)
		*AcceptSocketDispatch = NULL;

	return STATUS_SUCCESS;
}

static struct _WSK_CLIENT_LISTEN_DISPATCH listen_dispatch = {
	wsk_incoming_connection,
	NULL,
	NULL
};

static int wsk_sock_create_kern(void *net_namespace,
	ADDRESS_FAMILY		family,
	USHORT			type,
	ULONG			protocol,
	ULONG			Flags,
	struct socket  		**out)
{
	struct _WSK_SOCKET *wsk_socket;
	struct socket *socket;
	int err;

	if (net_namespace != &init_net)
		return -EINVAL;

	err = sock_create_linux_socket(&socket, type);
	if (err < 0)
		return err;

	if (Flags == WSK_FLAG_LISTEN_SOCKET)
		err = CreateSocket(family, type, protocol,
				socket, &listen_dispatch, Flags, &wsk_socket);
	else
		err = CreateSocket(family, type, protocol,
				NULL, NULL, Flags, &wsk_socket);

printk("About to create wsk_socket %p\n", wsk_socket);

	if (err < 0) {
		sock_free_linux_socket(socket);
		return err;
	}

	socket->wsk_socket = wsk_socket;
	socket->wsk_flags = Flags;
	*out = socket;

	return 0;
}

int sock_create_kern(struct net *net, int family, int type, int proto, struct socket **res)
{
	ULONG Flags;

	switch (type) {
	case SOCK_DGRAM:
		Flags = WSK_FLAG_DATAGRAM_SOCKET;
		break;

	case SOCK_STREAM:
		Flags = WSK_FLAG_CONNECTION_SOCKET;
		break;

	case SOCK_LISTEN:	/* windrbd specific */
		Flags = WSK_FLAG_LISTEN_SOCKET;
		type = SOCK_STREAM;
		break;

	default:
		return -EINVAL;
	}
	return wsk_sock_create_kern(net, family, type, proto, Flags, res);
}

void sock_release(struct socket *sock)
{
	if (sock == NULL)
		return;

		/* In case it is not closed already ... */
	close_socket(sock);
	sock_free_linux_socket(sock);
}

void windrbd_update_socket_buffer_sizes(struct socket *socket)
{
	NTSTATUS status;

	if (socket == NULL)
		return;

	if (socket->sk->sk_userlocks & SOCK_SNDBUF_LOCK) {
		wake_up(&socket->send_waitqueue);
		socket->sk->sk_userlocks &= ~SOCK_SNDBUF_LOCK;
	}
	if (socket->sk->sk_userlocks & SOCK_RCVBUF_LOCK) {
                status = ControlSocket(socket->wsk_socket, WskSetOption, SO_RCVBUF, SOL_SOCKET, sizeof(socket->sk->sk_rcvbuf), &socket->sk->sk_rcvbuf, 0, NULL, NULL);
                if (status != STATUS_SUCCESS)
                        printk(KERN_WARNING "Could not set receive buffer size to %d, status is %x\n", socket->sk->sk_rcvbuf, status);
		socket->sk->sk_userlocks &= ~SOCK_RCVBUF_LOCK;
	}
}

/* TODO: Currently does nothing */

int sock_set_keepalive(struct sock *socket)
{
	return 0;
}

void tcp_sock_set_nodelay(struct sock *sk)
{
	char val = 1;
	(void) kernel_setsockopt(sk->sk_socket, SOL_TCP, TCP_NODELAY, &val, sizeof(val));
}

void tcp_sock_set_cork(struct sock *sk, bool on)
{
}

void tcp_sock_set_quickack(struct sock *sk, int val)
{
}

/* Ignored on Windows */
void sk_set_memalloc(struct sock *sk)
{
}

static void *init_wsk_thread;

/* This is a separate thread, since it blocks until Windows has finished
 * booting. It initializes everything we need and then exits. You can
 * ignore the return value.
 */

static void __attribute__((stdcall)) windrbd_init_wsk_thread(void *unused)
{
	NTSTATUS status;

        /* We have to do that here in a separate thread, else Windows
	 * will deadlock on booting.
         */
        status = SocketsInit();

        if (!NT_SUCCESS(status)) {
		DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL, "Failed to initialize socket layer, status is %x.\n", status);
			/* and what now? */
	} else {
		printk("WSK initialized.\n");
	}
}

NTSTATUS windrbd_init_wsk(void)
{
	NTSTATUS status;

	spin_lock_init(&completions_lock);
	KeInitializeEvent(&net_initialized_event, NotificationEvent, FALSE);
	init_waitqueue_head(&firewall_event);
	spin_lock_init(&firewall_lock);

	status = windrbd_create_windows_thread(windrbd_init_wsk_thread, NULL, &init_wsk_thread);

	if (!NT_SUCCESS(status))
		printk("Couldn't create thread for initializing socket layer: windrbd_create_windows_thread failed with status 0x%x\n", status);

	return status;
}

	/* Under normal conditions, the thread already terminated long ago.
	 * Wait for its termination in case it is still running.
	 */

void windrbd_shutdown_wsk(void)
{
        NTSTATUS status;

        status = windrbd_cleanup_windows_thread(init_wsk_thread);

        if (!NT_SUCCESS(status))
                printk("windrbd_cleanup_windows_thread failed with status %x\n", status);

	/* Call this only if all sockets are closed/currently being closed.
	 * It waits until all sockets are closed, possibly forever.
	 */

	SocketsDeinit();

	finish_firewall();
}

