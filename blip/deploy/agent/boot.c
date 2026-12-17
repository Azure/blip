// PID 1 on the real root. Give the service its connected setup socket, so
// the host can deliver the request before systemd has started networkd.
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void handoff(int listener, int conn) {
    // The systemd service reconnects normally if the handoff fails.
    alarm(60);
    int peer = accept(listener, NULL, NULL);
    if (peer < 0)
        return;
    struct iovec data = {.iov_base = "1", .iov_len = 1};
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1,
                         .msg_control = control.buf, .msg_controllen = sizeof(control.buf)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &conn, sizeof(conn));
    sendmsg(peer, &msg, MSG_NOSIGNAL);
}

static void boot(void) {
    // docker export includes this marker, which makes systemd mistake the VM
    // for a container and skip guest hardware initialization.
    unlink("/.dockerenv");
    // devtmpfs is fresh on each boot. Only root can take the descriptor.
    struct sockaddr_un local = {.sun_family = AF_UNIX, .sun_path = "/dev/.blip-init"};
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    mode_t mask = umask(0077);
    int bound = bind(listener, (struct sockaddr *)&local, sizeof(local));
    umask(mask);
    if (bound < 0 || listen(listener, 1) < 0)
        return;

    struct sockaddr_vm host = {.svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = 29796};
    int conn = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (conn < 0)
        return;
    // A missing bootstrap listener must not hold up normal systemd boot.
    struct timeval timeout = {.tv_sec = 1};
    setsockopt(conn, AF_VSOCK, SO_VM_SOCKETS_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
    // Wait for the host's reply, leaving the request queued for blip-init.
    struct pollfd request = {.fd = conn, .events = POLLIN};
    if (connect(conn, (struct sockaddr *)&host, sizeof(host)) < 0 ||
        send(conn, "BLIP/1\n", 7, MSG_NOSIGNAL) != 7 ||
        poll(&request, 1, 1000) != 1 || !(request.revents & POLLIN))
        return;
    if (fork() == 0) {
        handoff(listener, conn);
        _exit(0);
    }
}

int main(int argc, char **argv) {
    (void)argc;
    if (getpid() == 1 && access("/", W_OK) == 0)
        boot();
    execv("/usr/lib/systemd/systemd", argv);
    perror("exec systemd");
    return 1;
}
