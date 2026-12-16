#include "cbpf.h"

#include <net/bpf.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <netinet/in.h>
#include <stdlib.h>

int cbpf_open(const char *ifname, unsigned int *out_buflen, int *out_dlt) {
    int fd = -1;
    char dev[32];

    // Find the first available /dev/bpfN.
    for (int i = 0; i < 256; i++) {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        fd = open(dev, O_RDWR);
        if (fd >= 0) break;
        if (errno == EBUSY) continue;      // busy, try the next one
        break;                             // EACCES or other: stop iterating
    }
    if (fd < 0) return -1;

    // Set the buffer size BEFORE binding the interface.
    unsigned int buflen = 32768;
    ioctl(fd, BIOCSBLEN, &buflen);

    // Bind to the interface.
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        close(fd);
        return -1;
    }

    // Immediate mode: read() returns as soon as a packet arrives.
    unsigned int one = 1;
    ioctl(fd, BIOCIMMEDIATE, &one);

    // Also see the packets this host sends: its SYN+ACK / RST answers are how
    // an inbound attempt is told apart as accepted or rejected.
    unsigned int see = 1;
    ioctl(fd, BIOCSSEESENT, &see);

    // Retrieve the effective buffer size and the data link type.
    if (ioctl(fd, BIOCGBLEN, &buflen) < 0) {
        close(fd);
        return -1;
    }
    int dlt = 0;
    ioctl(fd, BIOCGDLT, &dlt);

    if (out_buflen) *out_buflen = buflen;
    if (out_dlt) *out_dlt = dlt;
    return fd;
}

long cbpf_read_buffer(int fd, uint8_t *buf, unsigned int buflen) {
    return (long)read(fd, buf, buflen);
}

int cbpf_next_packet(const uint8_t *buf, long total, long offset,
                     const uint8_t **out_pkt, unsigned int *out_caplen,
                     long *out_next) {
    if (offset < 0 || offset + (long)sizeof(struct bpf_hdr) > total) return 0;

    const struct bpf_hdr *bh = (const struct bpf_hdr *)(buf + offset);
    long start = offset + bh->bh_hdrlen;
    if (start + (long)bh->bh_caplen > total) return 0;

    *out_pkt = buf + start;
    *out_caplen = bh->bh_caplen;
    *out_next = offset + BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
    return 1;
}

void cbpf_close(int fd) {
    if (fd >= 0) close(fd);
}

int cbpf_dlt_en10mb(void) { return DLT_EN10MB; }
int cbpf_dlt_null(void)   { return DLT_NULL; }
int cbpf_dlt_raw(void)    { return DLT_RAW; }

int cbpf_peer_pid(int fd) {
    pid_t pid = 0;
    socklen_t len = sizeof(pid);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) != 0) return -1;
    return (int)pid;
}

int cbpf_pid_path(int pid, char *buf, int buflen) {
    return proc_pidpath(pid, buf, buflen);
}

int cbpf_pid_for_local_port(int proto, unsigned short port, unsigned int *out_uid) {
    int nbytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (nbytes <= 0) return -1;
    int count = nbytes / (int)sizeof(pid_t);
    pid_t *pids = (pid_t *)calloc(count, sizeof(pid_t));
    if (!pids) return -1;
    nbytes = proc_listpids(PROC_ALL_PIDS, 0, pids, count * (int)sizeof(pid_t));
    count = nbytes / (int)sizeof(pid_t);

    int found = -1;
    for (int i = 0; i < count && found < 0; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;

        int fdbytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fdbytes <= 0) continue;
        struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc(fdbytes);
        if (!fds) continue;
        fdbytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, fdbytes);
        int fdcount = fdbytes / (int)sizeof(struct proc_fdinfo);

        for (int j = 0; j < fdcount; j++) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo si;
            int r = proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si));
            if (r < (int)sizeof(si)) continue;

            unsigned short lport = 0;
            int sproto = 0;
            if (si.psi.soi_kind == SOCKINFO_TCP) {
                lport = ntohs((unsigned short)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
                sproto = 6;
            } else if (si.psi.soi_kind == SOCKINFO_IN) {
                lport = ntohs((unsigned short)si.psi.soi_proto.pri_in.insi_lport);
                sproto = 17;
            } else {
                continue;
            }

            if (sproto == proto && lport == port) {
                found = pid;
                if (out_uid) {
                    struct proc_bsdshortinfo bsd;
                    if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &bsd, sizeof(bsd)) == (int)sizeof(bsd)) {
                        *out_uid = bsd.pbsi_uid;
                    }
                }
                break;
            }
        }
        free(fds);
    }
    free(pids);
    return found;
}
