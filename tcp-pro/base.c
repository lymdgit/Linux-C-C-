#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>

// ================= 配置区域 =================
#define SERVER_PORT 80          // 监听端口 (必须与 Client 一致)
#define MAX_EVENTS 1024         // Epoll 每次处理事件数
#define BUF_SIZE 2048           // 接收缓冲区
// ===========================================

static int set_nonblocking(int sockfd) {
    int flags = fcntl(sockfd, F_GETFL, 0);
    if (flags == -1) return -1;
    return fcntl(sockfd, F_SETFL, flags | O_NONBLOCK);
}

int main(int argc, char *argv[]) {
    int listen_fd, epfd, nfds, n;
    struct sockaddr_in server_addr;
    struct epoll_event ev, events[MAX_EVENTS];
    char buffer[BUF_SIZE];

    // 1. 创建监听 Socket
    if ((listen_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("socket");
        return 1;
    }

    // 2. 设置端口复用 (避免 TIME_WAIT 导致无法重启)
    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    // 3. 绑定地址
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_ANY); // 监听所有网卡
    server_addr.sin_port = htons(SERVER_PORT);

    if (bind(listen_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        return 1;
    }

    // 4. 监听
    if (listen(listen_fd, 2048) < 0) { // Backlog 设大一点
        perror("listen");
        return 1;
    }

    // 设置非阻塞，配合 Epoll 使用
    set_nonblocking(listen_fd);

    // 5. 创建 Epoll
    epfd = epoll_create1(0);
    if (epfd < 0) {
        perror("epoll_create1");
        return 1;
    }

    // 注册监听 Socket
    ev.events = EPOLLIN | EPOLLET; // 边缘触发
    ev.data.fd = listen_fd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, listen_fd, &ev) < 0) {
        perror("epoll_ctl: listen_fd");
        return 1;
    }

    printf("Linux Kernel TCP Echo Server running on port %d...\n", SERVER_PORT);

    // 6. 事件循环
    while (1) {
        nfds = epoll_wait(epfd, events, MAX_EVENTS, -1);
        if (nfds == -1) {
            perror("epoll_wait");
            break;
        }

        for (n = 0; n < nfds; ++n) {
            int current_fd = events[n].data.fd;

            if (current_fd == listen_fd) {
                // === 处理新连接 ===
                struct sockaddr_in client_addr;
                socklen_t client_len = sizeof(client_addr);
                int conn_fd;

                // 循环 accept 直到没连接 (边缘触发要求)
                while ((conn_fd = accept(listen_fd, (struct sockaddr *)&client_addr, &client_len)) > 0) {
                    set_nonblocking(conn_fd);
                    
                    // 注册新连接到 Epoll
                    ev.events = EPOLLIN | EPOLLET; 
                    ev.data.fd = conn_fd;
                    if (epoll_ctl(epfd, EPOLL_CTL_ADD, conn_fd, &ev) < 0) {
                        perror("epoll_ctl: conn_fd");
                        close(conn_fd);
                    }
                }
            } else {
                // === 处理数据 (Echo) ===
                while (1) {
                    ssize_t count = recv(current_fd, buffer, BUF_SIZE, 0);
                    if (count > 0) {
                        // 收到数据，原样发回 (Echo)
                        // 注意：这里为了简单，假设 send 缓冲区足够大，不处理 EAGAIN
                        send(current_fd, buffer, count, 0); 
                    } else if (count == 0) {
                        // 客户端关闭连接
                        close(current_fd);
                        break;
                    } else {
                        // 出错或读空
                        if (errno != EAGAIN) {
                            close(current_fd);
                        }
                        break; // 退出读取循环
                    }
                }
            }
        }
    }

    close(listen_fd);
    close(epfd);
    return 0;
}