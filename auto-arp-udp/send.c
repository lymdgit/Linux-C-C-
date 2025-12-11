#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <rte_arp.h>

#define NUM_MBUFS (4096-1)
#define BURST_SIZE  32

// 【配置区】请确保这里是你的 DPDK IP
#define LOCAL_IP_CHANGE_ME "192.168.72.27"

int gDpdkPortId = 0;

// 本机配置
static uint32_t gLocalIp;             
static uint8_t gLocalMac[RTE_ETHER_ADDR_LEN]; 

// 临时变量 (用于 UDP 回显)
static uint16_t gSrcPort;
static uint16_t gDstPort;
static uint32_t gSrcIp; 
static uint32_t gDstIp;

// 【修复2】删除了未使用的 gSrcMac
static uint8_t gDstMac[RTE_ETHER_ADDR_LEN];

static const struct rte_eth_conf port_conf_default = {
    .rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN }
};

static void ng_init_port(struct rte_mempool *mbuf_pool) {
    uint16_t nb_sys_ports = rte_eth_dev_count_avail();
    if (nb_sys_ports == 0) {
        rte_exit(EXIT_FAILURE, "No Supported eth found\n");
    }

    struct rte_eth_dev_info dev_info;
    rte_eth_dev_info_get(gDpdkPortId, &dev_info);

    const int num_rx_queues = 1;
    const int num_tx_queues = 1;
    struct rte_eth_conf port_conf = port_conf_default;
    rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);

    if (rte_eth_rx_queue_setup(gDpdkPortId, 0, 1024, 
        rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool) < 0) {
        rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");
    }

    struct rte_eth_txconf txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port_conf.rxmode.offloads;
    if (rte_eth_tx_queue_setup(gDpdkPortId, 0, 1024, 
        rte_eth_dev_socket_id(gDpdkPortId), &txq_conf) < 0) {
        rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");
    }

    if (rte_eth_dev_start(gDpdkPortId) < 0) {
        rte_exit(EXIT_FAILURE, "Could not start\n");
    }
        
    rte_eth_promiscuous_enable(gDpdkPortId);
}

// 构造完整的arp回应包
static int ng_encode_arp_pkt(uint8_t *msg) {
    
    // 整个包的顺序：以太网协议头 + ARP协议数据
    // eth指向以太网头
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
    // arp指向arp协议数据
    struct rte_arp_hdr *arp = (struct rte_arp_hdr *)(eth + 1);

    // 判断是否是ARP请求包
    if (rte_be_to_cpu_16(arp->arp_opcode) != RTE_ARP_OP_REQUEST) {
        return 0; 
    }

    // 判断IP地址是否正确
    if (arp->arp_data.arp_tip != gLocalIp) {
        return 0; 
    }

    // --- 构建 ARP 响应 ---
    // 以太网头中的MAC需要互换
    rte_memcpy(eth->d_addr.addr_bytes, eth->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);
    // arp包的类型设置为回应包
    arp->arp_opcode = rte_cpu_to_be_16(RTE_ARP_OP_REPLY);

    // 目的和源的MAC地址互换
    rte_memcpy(&arp->arp_data.arp_tha, &arp->arp_data.arp_sha, RTE_ETHER_ADDR_LEN);
    rte_memcpy(&arp->arp_data.arp_sha, gLocalMac, RTE_ETHER_ADDR_LEN);
    // 目的和源的IP地址互换
    arp->arp_data.arp_tip = arp->arp_data.arp_sip;
    arp->arp_data.arp_sip = gLocalIp;

    return 1; 
}

//   构造完整的回应数据包
    /*      pktdata (参数1)
                ↓
    DPDK内存池:  | [以太网头] [IP头] [UDP头] [ 空白区域...... ] |
                                                ↑
                                                | 拷贝动作
                                                |
    用户空间:    |  "H"  "e"  "l"  "l"  "o"  |
                    ↑
                data (参数2)
    */
static int ng_encode_udp_pkt(uint8_t *msg, unsigned char *data, uint16_t total_len) {
    // 1. ethhdr
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg; 
    rte_memcpy(eth->d_addr.addr_bytes, gDstMac, RTE_ETHER_ADDR_LEN);
    // 这里使用 gLocalMac (本机) 作为源地址
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN); 
    eth->ether_type = htons(RTE_ETHER_TYPE_IPV4); 

    // 2. iphdr
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(msg + sizeof(struct rte_ether_hdr));
    ip->version_ihl = 0x45; 
    ip->type_of_service = 0;
    ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));
    ip->packet_id = 0; 
    ip->fragment_offset = 0;
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_UDP;
    ip->src_addr = gSrcIp;
    ip->dst_addr = gDstIp;
    ip->hdr_checksum = 0;
    ip->hdr_checksum = rte_ipv4_cksum(ip);
 
    // 3. udphdr
    struct rte_udp_hdr *udp = (struct rte_udp_hdr *)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
    udp->src_port = gSrcPort;
    udp->dst_port = gDstPort;
    
    uint16_t udplen_host = total_len - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr);
    udp->dgram_len = htons(udplen_host);

    rte_memcpy((uint8_t *)(udp + 1), data, udplen_host); 

    udp->dgram_cksum = 0;
    udp->dgram_cksum = rte_ipv4_udptcp_cksum(ip, udp);

    struct in_addr addr;
    addr.s_addr = gSrcIp;
    printf(" --> [UDP发送] src: %s:%d, ", inet_ntoa(addr), ntohs(gSrcPort));
    addr.s_addr = gDstIp;
    printf("dst: %s:%d\n", inet_ntoa(addr), ntohs(gDstPort));

    return 0;
}

static struct rte_mbuf *ng_send(struct rte_mempool *mbuf_pool, uint8_t *data, uint16_t length) {
    const unsigned total_len = length + 42;

    // 从内存池中分配内存
    struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf) {
        rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc\n");
    }

    mbuf->pkt_len = total_len; 
    mbuf->data_len = total_len;     
    
    // 获取的包含以太网头+IP头+udp头+
    uint8_t *pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);
    /*      pktdata (参数1)
                ↓
    DPDK内存池:  | [以太网头] [IP头] [UDP头] [ 空白区域...... ] |
                                                ↑
                                                | 拷贝动作
                                                |
    用户空间:    |  "H"  "e"  "l"  "l"  "o"  |
                    ↑
                data (参数2)
    */
    ng_encode_udp_pkt(pktdata, data, total_len);

    return mbuf;
}

int main(int argc, char **argv) {
    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL init\n");
    }
    // 创建内存池
    struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("mbuf_poll", NUM_MBUFS, 0, 0, 
                                RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (!mbuf_pool) {
        rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");
    }

    ng_init_port(mbuf_pool);
    
    // 获取虚拟网卡的MAC
    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *) gLocalMac);
    gLocalIp = inet_addr(LOCAL_IP_CHANGE_ME);
    
    printf("\nDPDK 应用已启动！\n");
    printf("监听 MAC: %02X:%02X:%02X:%02X:%02X:%02X\n", 
        gLocalMac[0], gLocalMac[1], gLocalMac[2], gLocalMac[3], gLocalMac[4], gLocalMac[5]);
    printf("监听 IP : %s\n\n", LOCAL_IP_CHANGE_ME);

    while (1) {
        // 定义mbuf指针数组，存放接收到的数据包
        struct rte_mbuf *mbufs[BURST_SIZE];
        // 从网卡读取最多32个包
        unsigned num_recvd = rte_eth_rx_burst(gDpdkPortId, 0, mbufs, BURST_SIZE);
        if (num_recvd > BURST_SIZE) {
            rte_exit(EXIT_FAILURE, "Error receiving from eth\n");
        }

        unsigned i = 0;
        for (i = 0; i < num_recvd; i++) {
            // rte_pktmbuf_mtod：跳过mbuf管理结构体和头部预留空间，指向真正的数据区域
            struct rte_ether_hdr *ethhdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);
            uint16_t ether_type = ethhdr->ether_type;

            // 处理 ARP
            if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)) {
                // arp_data：指向真正的数据区域
                uint8_t *arp_data = rte_pktmbuf_mtod(mbufs[i], uint8_t*);
                
                // 
                int ret = ng_encode_arp_pkt(arp_data);
                
                if (ret) {
                    struct rte_mbuf *txbuf = mbufs[i];
                    rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                    continue; 
                } else {
                    rte_pktmbuf_free(mbufs[i]);
                    continue;
                }
            }

            // 处理 IPv4
            if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
                
                struct rte_ipv4_hdr *iphdr = rte_pktmbuf_mtod_offset(mbufs[i], struct rte_ipv4_hdr *,
                                                sizeof(struct rte_ether_hdr));
                
                if (iphdr->next_proto_id == IPPROTO_UDP) {
                    struct rte_udp_hdr *udphdr = (struct rte_udp_hdr *)(iphdr + 1);

                    rte_memcpy(gDstMac, ethhdr->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
                    rte_memcpy(&gSrcIp, &iphdr->dst_addr, sizeof(uint32_t));
                    rte_memcpy(&gDstIp, &iphdr->src_addr, sizeof(uint32_t));
                    rte_memcpy(&gSrcPort, &udphdr->dst_port, sizeof(uint16_t));
                    rte_memcpy(&gDstPort, &udphdr->src_port, sizeof(uint16_t)); 

                    uint16_t dgram_len = ntohs(udphdr->dgram_len);
                    if (dgram_len < 8) { 
                        rte_pktmbuf_free(mbufs[i]);
                        continue;
                    }
                    uint16_t payload_len = dgram_len - 8;
                    *((char*)udphdr + dgram_len) = '\0';

                    struct in_addr addr;
                    addr.s_addr = iphdr->src_addr;
                    printf("[UDP收到] src: %s:%d, len=%d, data:%s\n", 
                        inet_ntoa(addr), ntohs(udphdr->src_port), payload_len, (char *)(udphdr+1));
                    
                    struct rte_mbuf *txbuf = ng_send(mbuf_pool, (uint8_t *)(udphdr+1), payload_len);
                    
                    uint16_t nb_tx = rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                    if (nb_tx < 1) {
                        rte_pktmbuf_free(txbuf);
                        printf("UDP发送失败\n");
                    }
                    rte_pktmbuf_free(mbufs[i]);
                } else {
                    rte_pktmbuf_free(mbufs[i]);        
                }
                continue;
            }

            rte_pktmbuf_free(mbufs[i]);
        }
    }
    return 0;
}