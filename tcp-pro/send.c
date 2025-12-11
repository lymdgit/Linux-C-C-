#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <rte_arp.h>
#include <rte_tcp.h>
#include <rte_ip.h>
#include <rte_ether.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>

#define NUM_MBUFS (4096-1)
#define BURST_SIZE 32
#define LOCAL_IP_CHANGE_ME "192.168.72.27" // 【请修改为你的DPDK IP】

// TCP 常量
#define TCP_MSS 1460
#define TCP_INITIAL_CWND (TCP_MSS * 2) // 初始拥塞窗口
#define TCP_INITIAL_SSTHRESH 65535     // 初始慢启动阈值

int gDpdkPortId = 0;
static uint32_t gLocalIp;
static uint8_t gLocalMac[RTE_ETHER_ADDR_LEN];

// ==========================================
// 1. TCP 状态与控制块 (TCB) 定义
// ==========================================

typedef enum {
    TCP_CLOSED = 0,
    TCP_LISTEN,
    TCP_SYN_RCVD,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSE_WAIT,
    TCP_TIME_WAIT,
    TCP_LAST_ACK
} tcp_state_t;

// Transmission Control Block - 每个连接一个
struct ng_tcp_tcb {
    // 四元组标识
    uint32_t sip;   // 远端 IP
    uint32_t dip;   // 本地 IP
    uint16_t sport; // 远端 Port
    uint16_t dport; // 本地 Port
    uint8_t client_mac[RTE_ETHER_ADDR_LEN]; // 客户端 MAC

    // 状态机
    tcp_state_t state;

    // 滑动窗口 & 序列号管理
    uint32_t snd_una; // 发送了但未被确认的序列号 (Send Unacknowledged)
    uint32_t snd_nxt; // 下一个要发送的序列号 (Send Next)
    uint32_t rcv_nxt; // 期望接收的序列号 (Receive Next)
    uint16_t rcv_wnd; // 接收窗口 (我们告诉对方我们还能收多少)
    uint16_t snd_wnd; // 发送窗口 (对方告诉我们它还能收多少)

    // 拥塞控制
    uint32_t cwnd;     // 拥塞窗口 (Congestion Window)
    uint32_t ssthresh; // 慢启动阈值 (Slow Start Threshold)

    // 链表指针
    struct ng_tcp_tcb *next;
};

// 全局 TCB 链表头
struct ng_tcp_tcb *g_tcb_list = NULL;

// ==========================================
// 2. TCB 管理 (查找、创建、销毁)
// ==========================================

// 【修复】添加 static 以避免 prototype 警告
static struct ng_tcp_tcb* find_tcb(uint32_t sip, uint16_t sport, uint32_t dip, uint16_t dport) {
    struct ng_tcp_tcb *node = g_tcb_list;
    while(node != NULL) {
        if(node->sip == sip && node->sport == sport && 
           node->dip == dip && node->dport == dport) {
            return node;
        }
        node = node->next;
    }
    return NULL;
}

// 【修复】添加 static
static struct ng_tcp_tcb* create_tcb(uint32_t sip, uint16_t sport, uint32_t dip, uint16_t dport, uint8_t *mac) {
    struct ng_tcp_tcb *tcb = rte_malloc("tcp_tcb", sizeof(struct ng_tcp_tcb), 0);
    if(!tcb) return NULL;
    
    memset(tcb, 0, sizeof(struct ng_tcp_tcb));
    tcb->sip = sip;
    tcb->dip = dip;
    tcb->sport = sport;
    tcb->dport = dport;
    rte_memcpy(tcb->client_mac, mac, RTE_ETHER_ADDR_LEN);

    // 初始状态与窗口
    tcb->state = TCP_LISTEN; 
    tcb->rcv_wnd = 14600; // 默认接收窗口
    tcb->cwnd = TCP_INITIAL_CWND;
    tcb->ssthresh = TCP_INITIAL_SSTHRESH;

    // 头插法加入链表
    tcb->next = g_tcb_list;
    g_tcb_list = tcb;
    
    return tcb;
}

// 【修复】添加 static
static void remove_tcb(struct ng_tcp_tcb *tcb) {
    if(!tcb) return;
    struct ng_tcp_tcb *node = g_tcb_list;
    struct ng_tcp_tcb *prev = NULL;

    while(node != NULL) {
        if(node == tcb) {
            if(prev == NULL) g_tcb_list = node->next;
            else prev->next = node->next;
            rte_free(node);
            return;
        }
        prev = node;
        node = node->next;
    }
}

// 【修复】添加 static
static const char* state_to_str(tcp_state_t state) {
    switch(state) {
        case TCP_CLOSED: return "CLOSED";
        case TCP_LISTEN: return "LISTEN";
        case TCP_SYN_RCVD: return "SYN_RCVD";
        case TCP_ESTABLISHED: return "ESTABLISHED";
        case TCP_FIN_WAIT_1: return "FIN_WAIT_1";
        case TCP_FIN_WAIT_2: return "FIN_WAIT_2";
        case TCP_CLOSE_WAIT: return "CLOSE_WAIT";
        case TCP_LAST_ACK: return "LAST_ACK";
        case TCP_TIME_WAIT: return "TIME_WAIT";
        default: return "UNKNOWN";
    }
}

// ==========================================
// 3. 网络发包工具函数
// ==========================================

static int ng_encode_tcp_pkt(uint8_t *msg, struct ng_tcp_tcb *tcb, uint8_t *data, uint16_t payload_len, uint8_t tcp_flags) {
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
    rte_memcpy(eth->d_addr.addr_bytes, tcb->client_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);
    eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);

    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
    uint16_t total_len = payload_len + sizeof(struct rte_tcp_hdr) + sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_ether_hdr);
    
    ip->version_ihl = 0x45;
    ip->type_of_service = 0;
    ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));
    ip->packet_id = 0;
    ip->fragment_offset = 0;
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = tcb->dip;
    ip->dst_addr = tcb->sip;
    ip->hdr_checksum = 0;
    ip->hdr_checksum = rte_ipv4_cksum(ip);

    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(ip + 1);
    tcp->src_port = tcb->dport;
    tcp->dst_port = tcb->sport;
    tcp->sent_seq = htonl(tcb->snd_nxt); // 使用 TCB 中的发送序号
    tcp->recv_ack = htonl(tcb->rcv_nxt); // 使用 TCB 中的确认序号
    tcp->data_off = 0x50;
    tcp->tcp_flags = tcp_flags;
    tcp->rx_win = htons(tcb->rcv_wnd);
    tcp->cksum = 0;
    tcp->tcp_urp = 0;

    if (data != NULL) {
        rte_memcpy((uint8_t *)(tcp + 1), data, payload_len);
    }

    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
    return total_len;
}

static void ng_send_tcp(struct rte_mempool *mbuf_pool, struct ng_tcp_tcb *tcb, uint8_t *data, uint16_t len, uint8_t flags) {
    struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf) return;

    uint8_t *pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);
    int pkt_len = ng_encode_tcp_pkt(pktdata, tcb, data, len, flags);

    if (pkt_len < 60) {
        memset(pktdata + pkt_len, 0, 60 - pkt_len);
        pkt_len = 60;
    }
    mbuf->pkt_len = pkt_len;
    mbuf->data_len = pkt_len;

    if (rte_eth_tx_burst(gDpdkPortId, 0, &mbuf, 1) < 1) {
        rte_pktmbuf_free(mbuf);
    }
}

// ARP 回复
static void ng_handle_arp(struct rte_mbuf *mbuf, struct rte_mempool *pool) {
    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    struct rte_arp_hdr *arp = (struct rte_arp_hdr *)(eth + 1);

    if (rte_be_to_cpu_16(arp->arp_opcode) == RTE_ARP_OP_REQUEST && arp->arp_data.arp_tip == gLocalIp) {
        struct rte_mbuf *resp = rte_pktmbuf_alloc(pool);
        if(!resp) return;
        
        struct rte_ether_hdr *eth_r = rte_pktmbuf_mtod(resp, struct rte_ether_hdr *);
        struct rte_arp_hdr *arp_r = (struct rte_arp_hdr *)(eth_r + 1);

        rte_memcpy(eth_r->d_addr.addr_bytes, eth->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
        rte_memcpy(eth_r->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);
        eth_r->ether_type = htons(RTE_ETHER_TYPE_ARP);

        arp_r->arp_hardware = htons(1);
        arp_r->arp_protocol = htons(RTE_ETHER_TYPE_IPV4);
        arp_r->arp_hlen = 6;
        arp_r->arp_plen = 4;
        arp_r->arp_opcode = htons(RTE_ARP_OP_REPLY);
        
        // 【关键修复】使用 & 取地址符，修复 "incompatible type for argument 1 of rte_memcpy"
        rte_memcpy(&arp_r->arp_data.arp_sha, gLocalMac, RTE_ETHER_ADDR_LEN);
        arp_r->arp_data.arp_sip = gLocalIp;
        
        // 【关键修复】使用 & 取地址符
        rte_memcpy(&arp_r->arp_data.arp_tha, &arp->arp_data.arp_sha, RTE_ETHER_ADDR_LEN);
        arp_r->arp_data.arp_tip = arp->arp_data.arp_sip;

        resp->data_len = 42;
        resp->pkt_len = 42;
        if(rte_eth_tx_burst(gDpdkPortId, 0, &resp, 1) < 1) rte_pktmbuf_free(resp);
    }
}

// ==========================================
// 4. TCP 核心逻辑：拥塞控制与状态机
// ==========================================

// 【修复】添加 static
// 简单的拥塞窗口更新 (模拟 Reno 算法)
static void tcp_congestion_control_ack(struct ng_tcp_tcb *tcb) {
    if (tcb->cwnd < tcb->ssthresh) {
        // 慢启动阶段 (Slow Start): 每一个 ACK，cwnd + MSS
        tcb->cwnd += TCP_MSS;
        // printf("[Congestion] Slow Start: cwnd = %u\n", tcb->cwnd);
    } else {
        // 拥塞避免阶段 (Congestion Avoidance): 线性增长
        // 为了简化，这里每收到一个ACK增加 MSS*MSS/cwnd (近似每个RTT增加1个MSS)
        uint32_t increase = (TCP_MSS * TCP_MSS) / tcb->cwnd;
        if(increase == 0) increase = 1;
        tcb->cwnd += increase;
        // printf("[Congestion] Avoidance: cwnd = %u\n", tcb->cwnd);
    }
}

// 【修复】添加 static
static void process_tcp(struct rte_mbuf *mbuf, struct rte_mempool *pool) {
    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(ip + 1);

    uint32_t seq = ntohl(tcp->sent_seq);
    uint32_t ack = ntohl(tcp->recv_ack);
    uint8_t flags = tcp->tcp_flags;
    uint8_t tcp_hdr_len = (tcp->data_off >> 4) * 4;
    uint16_t payload_len = ntohs(ip->total_length) - sizeof(struct rte_ipv4_hdr) - tcp_hdr_len;
    uint8_t *payload = (uint8_t *)tcp + tcp_hdr_len;

    // 1. 查找连接
    struct ng_tcp_tcb *tcb = find_tcb(ip->src_addr, tcp->src_port, ip->dst_addr, tcp->dst_port);

    // ================= 处理 NEW 连接 (LISTEN) =================
    if (tcb == NULL) {
        if (flags & RTE_TCP_SYN_FLAG) {
            printf("[NEW CONN] Client: %u -> Me, State: SYN_RCVD\n", ntohs(tcp->src_port));
            tcb = create_tcb(ip->src_addr, tcp->src_port, ip->dst_addr, tcp->dst_port, eth->s_addr.addr_bytes);
            if (!tcb) return;

            // 状态流转: LISTEN -> SYN_RCVD
            tcb->state = TCP_SYN_RCVD;
            tcb->rcv_nxt = seq + 1; // 消耗 SYN 序列号
            tcb->snd_nxt = 1000;    // 本地 ISN 设为 1000 (演示用)
            
            // 发送 SYN + ACK
            ng_send_tcp(pool, tcb, NULL, 0, RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG);
            
            // 发送了 SYN，本地序列号 +1
            tcb->snd_nxt++; 
        }
        return;
    }

    // 更新发送窗口信息 (对方告诉我的)
    tcb->snd_wnd = ntohs(tcp->rx_win);

    // 更新未确认序列号 snd_una (滑动窗口左沿)
    if (flags & RTE_TCP_ACK_FLAG) {
        if (ack > tcb->snd_una) {
            tcb->snd_una = ack;
            // 收到有效的 ACK，触发拥塞控制更新
            tcp_congestion_control_ack(tcb);
        }
    }

    // ================= 状态机处理 =================

    switch (tcb->state) {
        case TCP_SYN_RCVD:
            if ((flags & RTE_TCP_ACK_FLAG) && ack == tcb->snd_nxt) {
                tcb->state = TCP_ESTABLISHED;
                printf("[STATE] %u ESTABLISHED! cwnd=%u\n", ntohs(tcb->sport), tcb->cwnd);
            }
            break;

        case TCP_ESTABLISHED:
            // 1. 处理数据 (ECHO)
            if (payload_len > 0) {
                if (seq == tcb->rcv_nxt) { // 简单的按序接收检查
                    tcb->rcv_nxt += payload_len; // 更新期望接收号
                    
                    // 【滑动窗口检查】
                    // 实际发送前应该检查: if (payload_len <= min(tcb->cwnd, tcb->snd_wnd))
                    // 这里简化：直接回显
                    printf("[DATA] Recv %d bytes, Echo back. win=%u\n", payload_len, tcb->cwnd);
                    ng_send_tcp(pool, tcb, payload, payload_len, RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG);
                    tcb->snd_nxt += payload_len;
                } else {
                    // 乱序或丢包：发送重复 ACK (SACK太复杂，这里用标准重传机制)
                    // 告诉对方：我想要 tcb->rcv_nxt
                    ng_send_tcp(pool, tcb, NULL, 0, RTE_TCP_ACK_FLAG);
                }
            }
            
            // 2. 处理对方的主动关闭 (Client FIN)
            if (flags & RTE_TCP_FIN_FLAG) {
                printf("[STATE] Recv FIN, -> CLOSE_WAIT\n");
                tcb->state = TCP_CLOSE_WAIT;
                tcb->rcv_nxt++; // FIN 消耗 1 序列号
                
                // 发送 ACK
                ng_send_tcp(pool, tcb, NULL, 0, RTE_TCP_ACK_FLAG);

                // 模拟应用层处理完毕，发送我方的 FIN
                // 实际中这里应该由应用层触发，这里自动触发
                printf("[STATE] Sending FIN, -> LAST_ACK\n");
                ng_send_tcp(pool, tcb, NULL, 0, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG);
                tcb->snd_nxt++;
                tcb->state = TCP_LAST_ACK;
            }
            break;

        case TCP_LAST_ACK:
            if (flags & RTE_TCP_ACK_FLAG) {
                if (ack == tcb->snd_nxt) {
                    printf("[STATE] Recv Last ACK, -> CLOSED. Free TCB.\n");
                    tcb->state = TCP_CLOSED;
                    remove_tcb(tcb);
                }
            }
            break;
            
        // 其他状态暂略 (如主动关闭流程 FIN_WAIT_1 等)
        default:
            break;
    }
}


// ==========================================
// 5. 初始化与主循环
// ==========================================
static void ng_init_port(struct rte_mempool *mbuf_pool) {
    uint16_t nb_sys_ports = rte_eth_dev_count_avail();
    if (nb_sys_ports == 0) rte_exit(EXIT_FAILURE, "No Supported eth found\n");
    struct rte_eth_dev_info dev_info;
    rte_eth_dev_info_get(gDpdkPortId, &dev_info);
    
    struct rte_eth_conf port_conf = { .rxmode = { .max_rx_pkt_len = RTE_ETHER_MAX_LEN } };
    rte_eth_dev_configure(gDpdkPortId, 1, 1, &port_conf);
    rte_eth_rx_queue_setup(gDpdkPortId, 0, 1024, rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool);
    struct rte_eth_txconf tx_conf = dev_info.default_txconf;
    tx_conf.offloads = port_conf.rxmode.offloads;
    rte_eth_tx_queue_setup(gDpdkPortId, 0, 1024, rte_eth_dev_socket_id(gDpdkPortId), &tx_conf);
    rte_eth_dev_start(gDpdkPortId);
    rte_eth_promiscuous_enable(gDpdkPortId);
}

int main(int argc, char **argv) {
    if (rte_eal_init(argc, argv) < 0) rte_exit(EXIT_FAILURE, "EAL Init Error\n");
    
    struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (!mbuf_pool) rte_exit(EXIT_FAILURE, "Mempool Error\n");

    ng_init_port(mbuf_pool);
    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *)gLocalMac);
    gLocalIp = inet_addr(LOCAL_IP_CHANGE_ME);
    
    printf("DPDK Complete TCP Stack Started on %s\n", LOCAL_IP_CHANGE_ME);

    struct rte_mbuf *bufs[BURST_SIZE];
    while (1) {
        uint16_t nb_rx = rte_eth_rx_burst(gDpdkPortId, 0, bufs, BURST_SIZE);
        if (nb_rx == 0) continue;

        for (int i = 0; i < nb_rx; i++) {
            struct rte_ether_hdr *eth = rte_pktmbuf_mtod(bufs[i], struct rte_ether_hdr *);
            if (eth->ether_type == htons(RTE_ETHER_TYPE_ARP)) {
                ng_handle_arp(bufs[i], mbuf_pool);
            } else if (eth->ether_type == htons(RTE_ETHER_TYPE_IPV4)) {
                struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
                if (ip->dst_addr == gLocalIp && ip->next_proto_id == IPPROTO_TCP) {
                    process_tcp(bufs[i], mbuf_pool);
                }
            }
            rte_pktmbuf_free(bufs[i]);
        }
    }
    return 0;
}