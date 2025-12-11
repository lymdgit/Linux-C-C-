
/*
    2025.12.4
    效果还可以



*/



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
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_lcore.h>

#define NUM_MBUFS (8191)
#define BURST_SIZE 32
#define LOCAL_IP_CHANGE_ME "192.168.72.27" 

// TCP 常量
#define TCP_MSS 1460
#define TCP_INITIAL_CWND (TCP_MSS * 100) 
#define TCP_INITIAL_SSTHRESH 65535     

int gDpdkPortId = 0;
static uint32_t gLocalIp;
static uint8_t gLocalMac[RTE_ETHER_ADDR_LEN];
static uint16_t g_nb_queues = 1; 

// 【关键修复】核心到队列的映射表
// 因为 lcore_id 可能是不连续的 (比如 1,2)，但 queue_id 必须是连续的 (0,1)
static uint16_t g_lcore_to_queue[RTE_MAX_LCORE];

struct tcp_key {
    uint32_t sip;
    uint32_t dip;
    uint16_t sport;
    uint16_t dport;
};

struct rte_hash *g_tcp_hash = NULL;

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

struct ng_tcp_tcb {
    struct tcp_key key;
    uint8_t client_mac[RTE_ETHER_ADDR_LEN];
    tcp_state_t state;
    uint32_t snd_una; 
    uint32_t snd_nxt; 
    uint32_t rcv_nxt; 
    uint16_t rcv_wnd; 
    uint16_t snd_wnd; 
    uint32_t cwnd;     
    uint32_t ssthresh; 
    uint16_t queue_id; 
};

// ==========================================
// 1. TCB 管理
// ==========================================

static void init_tcp_hash_table(void) {
    struct rte_hash_parameters params = {
        .name = "TCP_TCB_HASH",
        .entries = 1024 * 10,
        .key_len = sizeof(struct tcp_key),
        .hash_func = rte_jhash,
        .socket_id = rte_socket_id(),
        .extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY 
    };
    g_tcp_hash = rte_hash_create(&params);
    if (!g_tcp_hash) rte_exit(EXIT_FAILURE, "Unable to create hash table\n");
}

static struct ng_tcp_tcb* find_tcb(uint32_t sip, uint16_t sport, uint32_t dip, uint16_t dport) {
    struct tcp_key key = { .sip = sip, .dip = dip, .sport = sport, .dport = dport };
    struct ng_tcp_tcb *tcb = NULL;
    int ret = rte_hash_lookup_data(g_tcp_hash, &key, (void**)&tcb);
    if (ret >= 0) return tcb;
    return NULL;
}

static struct ng_tcp_tcb* create_tcb(uint32_t sip, uint16_t sport, uint32_t dip, uint16_t dport, uint8_t *mac, uint16_t queue_id) {
    struct ng_tcp_tcb *tcb = rte_malloc("tcp_tcb", sizeof(struct ng_tcp_tcb), 0);
    if(!tcb) return NULL;
    memset(tcb, 0, sizeof(struct ng_tcp_tcb));
    
    tcb->key.sip = sip;
    tcb->key.dip = dip;
    tcb->key.sport = sport;
    tcb->key.dport = dport;
    rte_memcpy(tcb->client_mac, mac, RTE_ETHER_ADDR_LEN);

    tcb->state = TCP_LISTEN; 
    tcb->rcv_wnd = 14600; 
    tcb->cwnd = TCP_INITIAL_CWND;
    tcb->ssthresh = TCP_INITIAL_SSTHRESH;
    tcb->queue_id = queue_id; 

    int ret = rte_hash_add_key_data(g_tcp_hash, &tcb->key, tcb);
    if (ret < 0) {
        rte_free(tcb);
        return NULL;
    }
    return tcb;
}

static void remove_tcb(struct ng_tcp_tcb *tcb) {
    if(!tcb) return;
    rte_hash_del_key(g_tcp_hash, &tcb->key);
    rte_free(tcb);
}

// ==========================================
// 2. 发包逻辑
// ==========================================

static void ng_send_tcp_ctrl(struct rte_mempool *mbuf_pool, struct ng_tcp_tcb *tcb, uint8_t flags, uint16_t queue_id) {
    struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf) return;

    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    rte_memcpy(eth->d_addr.addr_bytes, tcb->client_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);
    eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);

    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
    uint16_t total_len = sizeof(struct rte_tcp_hdr) + sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_ether_hdr);
    
    ip->version_ihl = 0x45;
    ip->type_of_service = 0;
    ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));
    ip->packet_id = 0;
    ip->fragment_offset = 0;
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = tcb->key.dip;
    ip->dst_addr = tcb->key.sip;
    ip->hdr_checksum = 0;
    ip->hdr_checksum = rte_ipv4_cksum(ip);

    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(ip + 1);
    tcp->src_port = tcb->key.dport;
    tcp->dst_port = tcb->key.sport;
    tcp->sent_seq = htonl(tcb->snd_nxt);
    tcp->recv_ack = htonl(tcb->rcv_nxt);
    tcp->data_off = 0x50;
    tcp->tcp_flags = flags;
    tcp->rx_win = htons(tcb->rcv_wnd);
    tcp->cksum = 0;
    tcp->tcp_urp = 0;

    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);

    if (total_len < 60) {
        memset((uint8_t*)eth + total_len, 0, 60 - total_len);
        total_len = 60;
    }
    mbuf->pkt_len = total_len;
    mbuf->data_len = total_len;

    if (rte_eth_tx_burst(gDpdkPortId, queue_id, &mbuf, 1) < 1) {
        rte_pktmbuf_free(mbuf);
    }
}

static int ng_send_tcp_data_echo_zerocopy(struct rte_mbuf *mbuf, struct ng_tcp_tcb *tcb, 
                                         uint16_t payload_len, uint16_t queue_id) {
    
    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)((uint8_t *)ip + sizeof(struct rte_ipv4_hdr));

    rte_memcpy(eth->d_addr.addr_bytes, tcb->client_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);

    ip->src_addr = tcb->key.dip;
    ip->dst_addr = tcb->key.sip;
    ip->hdr_checksum = 0;
    ip->hdr_checksum = rte_ipv4_cksum(ip);

    tcp->src_port = tcb->key.dport;
    tcp->dst_port = tcb->key.sport;
    
    tcp->sent_seq = htonl(tcb->snd_nxt - payload_len); 
    tcp->recv_ack = htonl(tcb->rcv_nxt);
    
    tcp->tcp_flags = RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG;
    tcp->rx_win = htons(tcb->rcv_wnd);
    tcp->cksum = 0;
    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);

    if (rte_eth_tx_burst(gDpdkPortId, queue_id, &mbuf, 1) < 1) {
        return 0; 
    }
    return 1;
}

static void ng_handle_arp(struct rte_mbuf *mbuf, struct rte_mempool *pool, uint16_t queue_id) {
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
        
        rte_memcpy(&arp_r->arp_data.arp_sha, gLocalMac, RTE_ETHER_ADDR_LEN);
        arp_r->arp_data.arp_sip = gLocalIp;
        rte_memcpy(&arp_r->arp_data.arp_tha, &arp->arp_data.arp_sha, RTE_ETHER_ADDR_LEN);
        arp_r->arp_data.arp_tip = arp->arp_data.arp_sip;

        resp->data_len = 42;
        resp->pkt_len = 42;
        if(rte_eth_tx_burst(gDpdkPortId, queue_id, &resp, 1) < 1) rte_pktmbuf_free(resp);
    }
}

static int process_tcp(struct rte_mbuf *mbuf, struct rte_mempool *pool, uint16_t queue_id) {
    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(ip + 1);

    uint32_t seq = ntohl(tcp->sent_seq);
    uint32_t ack = ntohl(tcp->recv_ack);
    uint8_t flags = tcp->tcp_flags;
    uint8_t tcp_hdr_len = (tcp->data_off >> 4) * 4;
    uint16_t payload_len = ntohs(ip->total_length) - sizeof(struct rte_ipv4_hdr) - tcp_hdr_len;

    struct ng_tcp_tcb *tcb = find_tcb(ip->src_addr, tcp->src_port, ip->dst_addr, tcp->dst_port);

    if (tcb == NULL) {
        if (flags & RTE_TCP_SYN_FLAG) {
            tcb = create_tcb(ip->src_addr, tcp->src_port, ip->dst_addr, tcp->dst_port, eth->s_addr.addr_bytes, queue_id);
            if (!tcb) return 0;

            tcb->state = TCP_SYN_RCVD;
            tcb->rcv_nxt = seq + 1; 
            tcb->snd_nxt = 12345;   
            
            ng_send_tcp_ctrl(pool, tcb, RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG, queue_id);
            tcb->snd_nxt++; 
        }
        return 0; 
    }

    tcb->snd_wnd = ntohs(tcp->rx_win);

    if (flags & RTE_TCP_ACK_FLAG) {
        if (ack > tcb->snd_una) {
            tcb->snd_una = ack;
        }
    }

    switch (tcb->state) {
        case TCP_SYN_RCVD:
            if ((flags & RTE_TCP_ACK_FLAG) && ack == tcb->snd_nxt) {
                tcb->state = TCP_ESTABLISHED;
            }
            break;

        case TCP_ESTABLISHED:
            if (payload_len > 0) {
                if (seq == tcb->rcv_nxt) { 
                    tcb->rcv_nxt += payload_len; 
                    tcb->snd_nxt += payload_len;
                    return ng_send_tcp_data_echo_zerocopy(mbuf, tcb, payload_len, queue_id);

                } else if (seq + payload_len == tcb->rcv_nxt) {
                    return ng_send_tcp_data_echo_zerocopy(mbuf, tcb, payload_len, queue_id);
                
                } else {
                    ng_send_tcp_ctrl(pool, tcb, RTE_TCP_ACK_FLAG, queue_id);
                }
            }
            
            if (flags & RTE_TCP_FIN_FLAG) {
                tcb->state = TCP_CLOSE_WAIT;
                tcb->rcv_nxt++; 
                ng_send_tcp_ctrl(pool, tcb, RTE_TCP_ACK_FLAG, queue_id);
                
                ng_send_tcp_ctrl(pool, tcb, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, queue_id);
                tcb->snd_nxt++;
                tcb->state = TCP_LAST_ACK;
            }
            break;

        case TCP_LAST_ACK:
            if (flags & RTE_TCP_ACK_FLAG) {
                if (ack == tcb->snd_nxt) {
                    tcb->state = TCP_CLOSED;
                    remove_tcb(tcb);
                }
            }
            break;
            
        default:
            break;
    }
    return 0; 
}

// ==========================================
// 3. Worker Loop
// ==========================================

static int lcore_main_loop(void *arg) {
    struct rte_mempool *mbuf_pool = (struct rte_mempool *)arg;
    unsigned lcore_id = rte_lcore_id();
    
    // 【关键修复】从映射表中获取正确的 Queue ID
    // 即使 lcore_id 是 1 和 2，映射后 queue_id 也会是 0 和 1
    uint16_t queue_id = g_lcore_to_queue[lcore_id];
    
    // 检查是否在有效范围内
    if (queue_id >= g_nb_queues) {
        // 这个核心虽然启动了，但没有被分配队列，所以直接退出
        return 0;
    }
    
    printf("Lcore %u: Mapped to Queue %u\n", lcore_id, queue_id);

    struct rte_mbuf *bufs[BURST_SIZE];

    while (1) {
        uint16_t nb_rx = rte_eth_rx_burst(gDpdkPortId, queue_id, bufs, BURST_SIZE);
        if (nb_rx == 0) continue;

        for (int i = 0; i < nb_rx; i++) {
            struct rte_ether_hdr *eth = rte_pktmbuf_mtod(bufs[i], struct rte_ether_hdr *);
            if (eth->ether_type == htons(RTE_ETHER_TYPE_ARP)) {
                ng_handle_arp(bufs[i], mbuf_pool, queue_id);
                rte_pktmbuf_free(bufs[i]); 
            } else if (eth->ether_type == htons(RTE_ETHER_TYPE_IPV4)) {
                struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
                if (ip->dst_addr == gLocalIp && ip->next_proto_id == IPPROTO_TCP) {
                    
                    int consumed = process_tcp(bufs[i], mbuf_pool, queue_id);
                    if (!consumed) {
                        rte_pktmbuf_free(bufs[i]);
                    }
                    
                } else {
                    rte_pktmbuf_free(bufs[i]);
                }
            } else {
                rte_pktmbuf_free(bufs[i]);
            }
        }
    }
    return 0;
}

// ==========================================
// 4. 初始化
// ==========================================

static void ng_init_port(struct rte_mempool *mbuf_pool, uint16_t num_queues) {
    uint16_t nb_sys_ports = rte_eth_dev_count_avail();
    if (nb_sys_ports == 0) rte_exit(EXIT_FAILURE, "No Supported eth found\n");
    
    struct rte_eth_dev_info dev_info;
    rte_eth_dev_info_get(gDpdkPortId, &dev_info);
    
    struct rte_eth_conf port_conf = {
        .rxmode = { 
            .max_rx_pkt_len = RTE_ETHER_MAX_LEN,
            .mq_mode = ETH_MQ_RX_RSS, 
        },
        .rx_adv_conf = {
            .rss_conf = {
                .rss_key = NULL, 
                .rss_hf = ETH_RSS_IP | ETH_RSS_TCP, 
            },
        },
    };

    // 【关键修复】根据网卡硬件能力自动调整 RSS 配置
    // 如果网卡不支持 TCP RSS (如 e1000)，这里会自动把 TCP 标志位去掉，只保留 IP
    port_conf.rx_adv_conf.rss_conf.rss_hf &= dev_info.flow_type_rss_offloads;
    if (port_conf.rx_adv_conf.rss_conf.rss_hf != (ETH_RSS_IP | ETH_RSS_TCP)) {
        printf("Info: RSS config adjusted by hardware capability. Actual rss_hf: 0x%lx\n", 
               port_conf.rx_adv_conf.rss_conf.rss_hf);
    }

    rte_eth_dev_configure(gDpdkPortId, num_queues, num_queues, &port_conf);

    for (int q = 0; q < num_queues; q++) {
        if (rte_eth_rx_queue_setup(gDpdkPortId, q, 1024, rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool) < 0) {
            rte_exit(EXIT_FAILURE, "Could not setup RX queue %d\n", q);
        }
        struct rte_eth_txconf tx_conf = dev_info.default_txconf;
        tx_conf.offloads = port_conf.rxmode.offloads;
        if (rte_eth_tx_queue_setup(gDpdkPortId, q, 1024, rte_eth_dev_socket_id(gDpdkPortId), &tx_conf) < 0) {
            rte_exit(EXIT_FAILURE, "Could not setup TX queue %d\n", q);
        }
    }

    rte_eth_dev_start(gDpdkPortId);
    rte_eth_promiscuous_enable(gDpdkPortId);
}

int main(int argc, char **argv) {
    if (rte_eal_init(argc, argv) < 0) rte_exit(EXIT_FAILURE, "EAL Init Error\n");
    
    // 初始化映射表，默认所有 Core 都无效
    for(int i=0; i<RTE_MAX_LCORE; i++) {
        g_lcore_to_queue[i] = 0xFFFF;
    }

    // 建立映射关系：Core 1 -> Queue 0, Core 2 -> Queue 1, ...
    unsigned int lcore_id;
    uint16_t q = 0;
    // RTE_LCORE_FOREACH 只会遍历 -l 参数指定的核心
    RTE_LCORE_FOREACH(lcore_id) {
        g_lcore_to_queue[lcore_id] = q;
        printf("Main: Mapping Lcore %u -> Queue %u\n", lcore_id, q);
        q++;
    }
    
    // 队列数等于启动的核心数
    g_nb_queues = q;
    
    printf("DPDK RSS TCP Stack: Enabled %u Queues for %u Cores\n", g_nb_queues, g_nb_queues);

    struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS * g_nb_queues, 
                                                            256, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (!mbuf_pool) rte_exit(EXIT_FAILURE, "Mempool Error\n");

    init_tcp_hash_table();
    ng_init_port(mbuf_pool, g_nb_queues);
    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *)gLocalMac);
    gLocalIp = inet_addr(LOCAL_IP_CHANGE_ME);
    
    rte_eal_mp_remote_launch(lcore_main_loop, mbuf_pool, CALL_MASTER);
    rte_eal_mp_wait_lcore();

    return 0;
}