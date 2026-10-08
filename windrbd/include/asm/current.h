#ifndef _ASM_WINDRBD_CURRENT_H
#define _ASM_WINDRBD_CURRENT_H

// #include "windrbd_internal.h"	/* required for windrbd_find_thread() */
//

struct task_struct* windrbd_find_thread(void *id);

#define current	windrbd_find_thread(KeGetCurrentThread())

#endif
