#ifndef __LINUX_DELAY_H
#define __LINUX_DELAY_H

void msleep(int ms);
unsigned long msleep_interruptible(unsigned int msecs);

#endif

