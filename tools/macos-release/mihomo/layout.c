#include <libproc.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/proc_info.h>

#define OFFSET(name, member) printf("\t" #name " = %zu\n", offsetof(struct socket_fdinfo, member))

int main(void) {
    puts("// Code generated from sys/proc_info.h by layout.c; DO NOT EDIT.\n\npackage process\n\nconst (");
    printf("\tprocFDInfoSize = %zu\n", sizeof(struct proc_fdinfo));
    printf("\tprocFDTypeOffset = %zu\n", offsetof(struct proc_fdinfo, proc_fdtype));
    printf("\tprocSocketInfoSize = %zu\n", sizeof(struct socket_fdinfo));
    OFFSET(procSocketProtocolOffset, psi.soi_protocol);
    OFFSET(procSocketKindOffset, psi.soi_kind);
    OFFSET(procSocketVFlagOffset, psi.soi_proto.pri_in.insi_vflag);
    OFFSET(procSocketPortOffset, psi.soi_proto.pri_in.insi_lport);
    OFFSET(procSocketIPv4Offset, psi.soi_proto.pri_in.insi_laddr.ina_46.i46a_addr4);
    OFFSET(procSocketIPv6Offset, psi.soi_proto.pri_in.insi_laddr.ina_6);
    printf("\tprocPIDListFDs = %d\n\tprocPIDFDSocketInfo = %d\n\tprocFDSocket = %d\n", PROC_PIDLISTFDS, PROC_PIDFDSOCKETINFO, PROX_FDTYPE_SOCKET);
    puts(")");
    return 0;
}
