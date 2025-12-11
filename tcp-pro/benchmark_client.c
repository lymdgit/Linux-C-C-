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
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/time.h>
#include <sys/resource.h> // 【修复】添加此头文件以支持 rlimit

// ================= 暴力配置区 =================
#define TARGET_IP "192.168.72.27"   // DPDK Server IP
#define TARGET_PORT 80              // 端口
#define NUM_THREADS 4               // 压测线程数 (建议设为 Client 的物理核数)
#define CONNS_PER_THREAD 200        // 每个线程的连接数 (总量 = 4 * 200 = 800)
#define PACKET_SIZE 512             // 载荷大小 (建议 64 ~ 1024)
#define TEST_DURATION 120            // 持续时间 (秒)
#define MAX_EVENTS 1024             // Epoll 每次处理的事件数
// ============================================

volatile int g_stop = 0;
volatile unsigned long long g_total_bytes = 0;
volatile unsigned long long g_total_pkts = 0;

struct thread_ctx {
    int id;
    int epfd;
    struct sockaddr_in addr;
    char send_buf[PACKET_SIZE];
    char recv_buf[4096]; // 接收缓冲区大一点，一次收多包
};

// 设置非阻塞
static int set_nonblocking(int sockfd) {
    int flags = fcntl(sockfd, F_GETFL, 0);
    if (flags == -1) return -1;
    return fcntl(sockfd, F_SETFL, flags | O_NONBLOCK);
}

// 核心工作线程
void *worker_thread(void *arg) {
    struct thread_ctx *ctx = (struct thread_ctx *)arg;
    struct epoll_event events[MAX_EVENTS];
    int *sockets = malloc(sizeof(int) * CONNS_PER_THREAD);
    int connected_count = 0;

    // 1. 创建 Epoll 实例
    ctx->epfd = epoll_create1(0);
    if (ctx->epfd < 0) {
        perror("epoll_create1");
        return NULL;
    }

    // 初始化数据
    memset(ctx->send_buf, 'Z', PACKET_SIZE);

    // 2. 批量发起非阻塞连接
    printf("[Thread %d] Firing %d connections...\n", ctx->id, CONNS_PER_THREAD);
    for (int i = 0; i < CONNS_PER_THREAD; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        set_nonblocking(sock);
        
        // 优化：禁用 Nagle 算法，减少延迟
        int flag = 1;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (char *)&flag, sizeof(int));

        sockets[i] = sock;

        // 发起连接
        connect(sock, (struct sockaddr *)&ctx->addr, sizeof(ctx->addr));

        // 注册到 Epoll：监听 可写(连接成功/缓冲空闲) 和 可读(有回显)
        struct epoll_event ev;
        ev.events = EPOLLIN | EPOLLOUT | EPOLLET; // 边缘触发
        ev.data.fd = sock;
        epoll_ctl(ctx->epfd, EPOLL_CTL_ADD, sock, &ev);
    }

    // 3. 事件循环 (Event Loop)
    while (!g_stop) {
        int nfds = epoll_wait(ctx->epfd, events, MAX_EVENTS, 100); // 100ms 超时

        for (int n = 0; n < nfds; n++) {
            int fd = events[n].data.fd;
            uint32_t evt = events[n].events;

            if (evt & (EPOLLERR | EPOLLHUP)) {
                close(fd);
                continue;
            }

            // --- 只有连接建立或有空位时才发 ---
            // 策略：为了喂饱服务器，只要可写就疯狂发，直到填满缓冲区 (EAGAIN)
            if (evt & EPOLLOUT) {
                while (1) {
                    int sent = send(fd, ctx->send_buf, PACKET_SIZE, 0);
                    if (sent > 0) {
                        // 发送成功，继续发！
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            // 缓冲区满了，下次再发
                            break;
                        } else {
                            // 真出错了
                            close(fd);
                        }
                        break;
                    }
                }
            }

            // --- 必须及时接收，否则窗口满了发不动 ---
            if (evt & EPOLLIN) {
                while (1) {
                    int recvd = recv(fd, ctx->recv_buf, sizeof(ctx->recv_buf), 0);
                    if (recvd > 0) {
                        // 统计：这里不区分包边界了，只算吞吐
                        __sync_fetch_and_add(&g_total_bytes, recvd);
                        // 估算包数
                        __sync_fetch_and_add(&g_total_pkts, recvd / PACKET_SIZE > 0 ? recvd / PACKET_SIZE : 1);
                    } else if (recvd == 0) {
                        close(fd); // 对端关闭
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break; // 读空了
                        } else {
                            close(fd);
                            break;
                        }
                    }
                }
            }
        }
    }

    // 清理
    close(ctx->epfd);
    free(sockets);
    return NULL;
}

int main() {
    pthread_t threads[NUM_THREADS];
    struct thread_ctx ctxs[NUM_THREADS];

    // 提高进程限制
    struct rlimit rlim;
    getrlimit(RLIMIT_NOFILE, &rlim);
    if (rlim.rlim_cur < NUM_THREADS * CONNS_PER_THREAD + 100) {
        printf("WARNING: ulimit -n is too low (%lu). Please run 'ulimit -n 65535'\n", rlim.rlim_cur);
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(TARGET_PORT);
    inet_pton(AF_INET, TARGET_IP, &addr.sin_addr);

    printf("======================================\n");
    printf("🚀 Epoll High-Perf Client Started\n");
    printf("Target: %s:%d\n", TARGET_IP, TARGET_PORT);
    printf("Threads: %d, Conns/Thread: %d (Total: %d)\n", NUM_THREADS, CONNS_PER_THREAD, NUM_THREADS * CONNS_PER_THREAD);
    printf("Mode: Non-blocking Flood (Epoll)\n");
    printf("======================================\n");

    for (int i = 0; i < NUM_THREADS; i++) {
        ctxs[i].id = i;
        ctxs[i].addr = addr;
        pthread_create(&threads[i], NULL, worker_thread, &ctxs[i]);
    }

    for (int i = 0; i < TEST_DURATION; i++) {
        sleep(1);
        unsigned long long bytes = g_total_bytes;
        unsigned long long pkts = g_total_pkts;
        double mbps = (double)bytes * 8 / 1024 / 1024 / (i + 1);
        printf("[Running %2d/%ds] Throughput: %.2f Mbps | Pkts: %llu\n", 
               i + 1, TEST_DURATION, mbps, pkts);
    }

    g_stop = 1;
    for (int i = 0; i < NUM_THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    printf("\n========= TEST FINISHED =========\n");
    printf("Avg Throughput: %.2f Mbps\n", (double)g_total_bytes * 8 / 1024 / 1024 / TEST_DURATION);
    printf("Avg PPS:        %.2f kpps\n", (double)g_total_pkts / TEST_DURATION / 1000);
    printf("=================================\n");

    return 0;
}