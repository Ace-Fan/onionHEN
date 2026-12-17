#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>
#include <elf.h>
#include <signal.h>

#include <ps5/kernel.h>
#include "../include/ucred.h"
#include "../include/injector.h"
#include "../include/notify.h"
#include "../include/server.h"

#include "ps5/mdbg.h"

#include <dlfcn.h>

bool inject_toolbox(int pid, uint8_t * elf)
{
    /* User-facing failure notifications belong to the daemon, which knows
     * whether this attempt is a silent Rest Mode recovery retry.  Sending a
     * toast from here produced one "ELF failed to inject!" per retry even
     * though a later attempt succeeded. */
    if(pid < 0 || !elf){
        return false;
    }
    const intptr_t target_proc = kernel_get_proc(pid);
    if (target_proc == 0 || target_proc == -1)
        return false;
    return inject_elf(pid, elf);
}
