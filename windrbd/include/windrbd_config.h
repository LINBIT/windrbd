#ifndef _WINDRBD_CONFIG_H
#define _WINDRBD_CONFIG_H

#ifndef WINNT_52
#define CONFIG_HAVE_KERNEL_STACKSWAP_ENABLE 1
#define CONFIG_HAVE_NO_EXECUTE 1
#define CONFIG_HAVE_RW_LOCKS 1
#endif

/* SEH2 Currently only works on 32 bit platforms, but it isn't used any more: */
#ifdef CONFIG_32BIT
#define CONFIG_HAVE_SEH2 1
#endif

/* TODO: check if ReactOS has implemented this, but probably no */
#define CONFIG_HAVE_PNP_NOTIFICATION  1

#ifdef CONFIG_HAVE_NO_EXECUTE
	/* Windows >= Windows 8 */
	/* TODO: this should move somewhere else: */
#define NonPagedPoolNx 512
#define WinDRBDNonPagedPool NonPagedPoolNx
#define MdlMappingNoExecute     0x40000000  // Create the mapping as noexecute
#define WinDRBDMdlMappingNoExecute MdlMappingNoExecute
#else
	/* ReactOS, Windows < Windows 8 (for example Server 2003) */
#define WinDRBDNonPagedPool NonPagedPool
#define WinDRBDMdlMappingNoExecute 0

#endif

#endif
