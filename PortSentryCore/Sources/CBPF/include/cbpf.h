#ifndef CBPF_H
#define CBPF_H

#include <stdint.h>
#include <stddef.h>

/// Opens a BPF device (/dev/bpfN) bound to interface `ifname`, configured to
/// see only RECEIVED (inbound) packets in immediate mode.
///
/// Returns the descriptor (>=0) on success, or -1 on error (check errno:
/// EACCES = missing privileges / root required).
/// On success it fills `out_buflen` (read buffer size) and `out_dlt` (data link
/// type, e.g. DLT_EN10MB).
int cbpf_open(const char *ifname, unsigned int *out_buflen, int *out_dlt);

/// Reads a buffer of packets from the BPF descriptor. Wraps read().
/// Returns bytes read, 0 if no data, or -1 on error.
long cbpf_read_buffer(int fd, uint8_t *buf, unsigned int buflen);

/// Iterates the packets contained in a buffer read with cbpf_read_buffer.
/// Given `offset`, returns 1 if a packet was found (filling out_pkt/out_caplen
/// and out_next with the next offset), or 0 if there are no more.
int cbpf_next_packet(const uint8_t *buf, long total, long offset,
                     const uint8_t **out_pkt, unsigned int *out_caplen,
                     long *out_next);

void cbpf_close(int fd);

/// Data-link-type constants (mirror of <net/bpf.h>) exposed to Swift.
int cbpf_dlt_en10mb(void);
int cbpf_dlt_null(void);
int cbpf_dlt_raw(void);

/// PID of the process connected to the other end of a Unix socket
/// (LOCAL_PEERPID). Returns the pid, or -1 on error.
int cbpf_peer_pid(int fd);

/// Executable path of a process (proc_pidpath). Returns the length written to
/// `buf`, or <=0 on error.
int cbpf_pid_path(int pid, char *buf, int buflen);

/// Returns the PID owning the local socket bound to `port` for the given
/// protocol (6 = TCP, 17 = UDP), or -1 if none is found. On success, fills
/// `*out_uid` with the owner's uid. Requires privileges to inspect processes
/// owned by other users (the daemon runs as root).
int cbpf_pid_for_local_port(int proto, unsigned short port, unsigned int *out_uid);

#endif /* CBPF_H */
