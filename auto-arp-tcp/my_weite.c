#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <rte_arp.h>
#include <rte_tcp.h>

#define NUM_MBUFS (4096-1)
#define BURST_SIZE  32

// 【配置区】请确保这里是你的 DPDK IP
#define LOCAL_IP_CHANGE_ME "192.168.72.27"

int gDpdkPortId = 0;

static uint32_t gLocalIp;             
static uint8_t gLocalMac[RTE_ETHER_ADDR_LEN]; 

// 临时变量
static uint16_t gSrcPort;
static uint16_t gDstPort;
static uint32_t gSrcIp; 
static uint32_t gDstIp;
static uint8_t gDstMac[RTE_ETHER_ADDR_LEN];

static const struct rte_eth_conf port_conf_default = {
    .rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN }
};

// 初始化并启动一个指定的DPDK以太网接口 
static void ng_init_port(struct rte_mempool *mbuf_pool) {
    uint16_t nb_sys_ports = rte_eth_dev_count_avail();
    if (nb_sys_ports == 0) {
        rte_exit(EXIT_FAILURE, "No Supported eth found\n");
    }

    struct rte_eth_dev_info dev_info;
    rte_eth_dev_info_get(gDpdkPortId, &dev_info);

    // 使用一个接收队列和发射队列
    const int num_rx_queues = 1;
    const int num_tx_queues = 1;
    struct rte_eth_conf port_conf = port_conf_default;
    rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);

    // 设置接收队列，第0号队列，最大接收1024个包，硬件接收到数据后存入mbuf_poll
    if (rte_eth_rx_queue_setup(gDpdkPortId, 0, 1024, 
        rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool) < 0) {
        rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");
    }

    // 设置发送队列，第0号队列，最大接收1024个包
    struct rte_eth_txconf txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port_conf.rxmode.offloads;
    if (rte_eth_tx_queue_setup(gDpdkPortId, 0, 1024, 
        rte_eth_dev_socket_id(gDpdkPortId), &txq_conf) < 0) {
        rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");
    }

    // 开启网卡，准备收发数据
    if (rte_eth_dev_start(gDpdkPortId) < 0) {
        rte_exit(EXIT_FAILURE, "Could not start\n");
    }
    
    // 开启混杂模式
    rte_eth_promiscuous_enable(gDpdkPortId);
}

// 构造arp回应包：处理了以太网头 + arp头和数据
static int ng_encode_arp_pkt(uint8_t *msg){
    // 此处的msg为带有以太网+ip+tcp的完整数据包
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
    struct rte_arp_hdr *arp   = (struct rte_arp_hdr *)(eth + 1);

    // 不是arp请求包，直接返回
    if(rte_be_to_cpu_16(arp->arp_opcode) != RTE_ARP_OP_REQUEST ) return 0;
    // 目标IP不是找我，直接返回
    if(arp->arp_data.arp_tip != gLocalIp) return 0;

    // 以太网协议头重构 14个字节：目的MAC(6)+源MAC(6)+类型(2)
    rte_memcpy(eth->d_addr.addr_bytes, eth->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);

    // 小端转为大端后修改op为回复类型
    arp->arp_opcode = rte_cpu_to_be_16(RTE_ARP_OP_REPLY);

    // 互换arp里面的MAC地址
    rte_memcpy(&arp->arp_data.arp_tha, &arp->arp_data.arp_sha, RTE_ETHER_ADDR_LEN);
    rte_memcpy(&arp->arp_data.arp_sha, gLocalMac, RTE_ETHER_ADDR_LEN);

    // 互换arp里面的IP
    arp->arp_data.arp_tip = arp->arp_data.arp_sip;
    arp->arp_data.arp_sip = gLocalIp;

    return 1;
}


// 构造TCP回应包：TCP协议头20字节
static int ng_encode_tcp_pkt(uint8_t *msg, unsigned char *data, uint16_t total_len, 
                             uint32_t seq_num, uint32_t ack_num, uint8_t tcp_flags){
    // 获取到以太网头，这里的msg是包含全部协议头的完整包
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
    // 处理以太网头14个字节
    rte_memcpy(eth->d_addr.addr_bytes, gDstMac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);
    eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);

    // 获取到ip头
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
    ip->version_ihl = 0x45;
    ip->type_of_service = 0;
    ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));
    ip->packet_id = 0;
    ip->fragment_offset = 0;
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = gSrcIp;
    ip->dst_addr = gDstIp;
    ip->hdr_checksum = 0;
    ip->hdr_checksum = rte_ipv4_cksum(ip);

    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(ip + 1);
    // main函数里已经交换好了
    tcp->src_port = gSrcPort;
    tcp->dst_port = gDstPort;
    // 当前包的序号和应答
    tcp->sent_seq = htonl(seq_num);
    tcp->recv_ack = htonl(ack_num);
    // 手动转为大端，5个WORD，也就是TCP头部长20byte
    tcp->data_off = 0x50;
    tcp->tcp_flags = tcp_flags;
    // 告诉对方我还能收多少字节
    tcp->rx_win = htons(14600);       
    tcp->cksum = 0;
    tcp->tcp_urp = 0;
    
    if(data != NULL){
        rte_memcpy((uint8_t *)(tcp + 1), data, total_len - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr) - sizeof(struct rte_tcp_hdr));

    }

    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
    return 0;


}


static struct rte_mbuf *ng_send_tcp(struct rte_mempool *mbuf_pool, uint8_t *data, uint16_t payload_len, 
                                    uint32_t seq, uint32_t ack, uint8_t flags) {
    // 计算出整个数据包的长度，payload + 各种头
    unsigned total_len = payload_len + sizeof(struct rte_ether_hdr) + 
                               sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_tcp_hdr);
    // 从内存池中分配内存                                    
    struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf) rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc\n");
    
    // 指向有真实数据的部分
    uint8_t *pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);
    // pktdata：带有协议头的完整数据包开始
    // data：要传输的数据
    // total_len：总长度
    // seq：当前包的序号
    // ack：应答序号
    // flags：要回应的flag，在三次握手时使用
    ng_encode_tcp_pkt(pktdata, data, total_len, seq, ack, flags);

    if (total_len < 60) {
        memset(pktdata + total_len, 0, 60 - total_len);
        total_len = 60;
    }
    
    mbuf->pkt_len = total_len;
    mbuf->data_len = total_len;

    return mbuf;
}


int main(int argc, char **argv){
    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL init\n");
    }  
    // 获取MAC  
    struct rte_ether_addr check_mac;
    rte_eth_macaddr_get(gDpdkPortId, &check_mac);

    struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("mbuf_poll", NUM_MBUFS, 0, 0, 
                                RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (!mbuf_pool) rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");

    ng_init_port(mbuf_pool);

    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *) gLocalMac);
    gLocalIp = inet_addr(LOCAL_IP_CHANGE_ME);
    
    printf("\nDPDK TCP Server 已启动！监听 IP: %s\n", LOCAL_IP_CHANGE_ME);

    while(1){
        struct rte_mbuf *mbufs[BURST_SIZE];
        unsigned num_recvd = rte_eth_rx_burst(gDpdkPortId, 0, mbufs, BURST_SIZE);
        if (num_recvd > BURST_SIZE) continue;   

        unsigned i = 0;    
        for(i = 0; i < num_recvd; i++){
            struct rte_ether_hdr *ethhdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);
            uint16_t ether_type = ethhdr->ether_type;           
            // 1.如果是arp的请求包
            if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)) {
                uint8_t *arp_data = rte_pktmbuf_mtod(mbufs[i], uint8_t*);
                if (ng_encode_arp_pkt(arp_data)) {
                    struct rte_mbuf *txbuf = mbufs[i];
                    rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                    continue; 
                }

            }
            // 2.看一下目标ip再决定是否要处理
            if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
                 struct rte_ipv4_hdr *iphdr = rte_pktmbuf_mtod_offset(mbufs[i], struct rte_ipv4_hdr *, sizeof(struct rte_ether_hdr));
                // 目标IP不是我，直接丢弃              
                if (iphdr->dst_addr != gLocalIp) {
                    rte_pktmbuf_free(mbufs[i]);
                    continue;
                }

                // 目标IP确实是我，再看一下协议
                if(iphdr->next_proto_id == IPPROTO_TCP){
                    // 如果确实是TCP协议
                     struct rte_tcp_hdr *tcphdr = (struct rte_tcp_hdr *)(iphdr + 1);

                    rte_memcpy(gDstMac, ethhdr->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
                    gSrcIp = iphdr->dst_addr; 
                    gDstIp = iphdr->src_addr; 
                    gSrcPort = tcphdr->dst_port; 
                    gDstPort = tcphdr->src_port; 
                    
                    // 这个数据代表了TCP头部的长度
                    uint8_t tcp_hdr_len = (tcphdr->data_off >> 4) * 4;
                    uint16_t tcp_payload_len = ntohs(iphdr->total_length) - sizeof(struct rte_ipv4_hdr) - tcp_hdr_len;
                    
                    // 第一个请求包带有SYN
                    if(tcphdr->tcp_flags & RTE_TCP_SYN_FLAG){
                        printf("[TCP] 收到 SYN，发送 SYN+ACK...\n");
                        // 传入内存池的地址、data为NULL、payload长度为0、seq为0，ack为sent_seq + 1 、发送SYN+ACK
                        struct rte_mbuf *txbuf = ng_send_tcp(mbuf_pool, NULL, 0, 
                                 0, ntohl(tcphdr->sent_seq) + 1, RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG);
                        // 发送到Id为IDgDpdkPort的网卡、发送队列的ID为0、数据在txbuf中、最多取1个包发送
                        // 第一次握手
                        rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                    }
                    // 服务器不去处理第三次握手的信息了，client反正察觉不到
                    // 直接等待带有数据的信息
                    else if((tcphdr->tcp_flags & RTE_TCP_ACK_FLAG) && tcp_payload_len > 0){
                        // 指向payload地址
                        uint8_t *payload = (uint8_t *)tcphdr + tcp_hdr_len;
                        char tmp[1024] = {0};
                        uint32_t print_len = tcp_payload_len > 1023 ? 1023 : tcp_payload_len;
                        memcpy(tmp, payload, print_len);
                        printf("[TCP] 收到数据: %s\n", tmp);

                        // 组织好ack包
                        // sent_seq：自己要发送的数据包的序号（上一次接收到的ack的值）
                        // recv_ack：自己已经接收到的对方的包的序号（上一次接收到的seq + payload_len）
                        // 表明这是响应包，且告诉对面别缓存，直接给应用程序
                        struct rte_mbuf *txbuf = ng_send_tcp(mbuf_pool, payload, tcp_payload_len, 
                                                 ntohl(tcphdr->recv_ack),
                                                 ntohl(tcphdr->sent_seq) + tcp_payload_len,
                                                 RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG);

                        // 【修正】Double Free 修复
                        // 给gDpdkPortId网卡的0号队列，取txbuf中的一个数据发送
                        if (rte_eth_tx_burst(gDpdkPortId, 0 , &txbuf, 1) < 1) {
                            rte_pktmbuf_free(txbuf);
                        }
                    }
                    // 接收到了fin信号，构造ack+fin包
                    else if(tcphdr->tcp_flags & RTE_TCP_FIN_FLAG){
                        printf("[TCP] 收到 FIN，断开连接\n");
                        struct rte_mbuf *txbuf = ng_send_tcp(mbuf_pool, NULL, 0,
                                ntohl(tcphdr->recv_ack), 
                                ntohl(tcphdr->sent_seq) + 1,
                                RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG);
                        // 【修正】Double Free 修复
                        // 给gDpdkPortId网卡的0号队列，取txbuf中的一个数据发送
                        if (rte_eth_tx_burst(gDpdkPortId, 0 , &txbuf, 1) < 1) {
                            rte_pktmbuf_free(txbuf);
                        }
                    }

                }

            }
            // 此时TCP已断开，释放mbuf                        
             rte_pktmbuf_free(mbufs[i]);

        }
    }
    return 0;
}