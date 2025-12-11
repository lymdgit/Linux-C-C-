// 引入 DPDK 核心库的头文件
// rte_eal.h: 负责环境抽象层初始化 (Environment Abstraction Layer)，比如管理 CPU、内存、PCI 设备
#include <rte_eal.h>
// rte_ethdev.h: 负责以太网设备的配置和收发包 API
#include <rte_ethdev.h>
// rte_mbuf.h: 负责内存缓冲管理 (Memory Buffer)，这是 DPDK 中承载数据包的核心结构
#include <rte_mbuf.h>
#include <stdio.h>
// arpa/inet.h: 提供网络字节序转换函数 (htons, ntohs, inet_addr 等)
#include <arpa/inet.h>
// rte_arp.h: 包含 ARP 协议头的定义
#include <rte_arp.h>

// 定义内存池中的 mbuf 总数量
// 推荐值为 2^n - 1 (这里是 4096 - 1)，这样可以优化内存通道对齐性能
#define NUM_MBUFS (4096-1)

// 突发传输大小 (Burst Size)：每次从网卡收发包的最大数量
// 批量处理是 DPDK 高性能的核心原因之一
#define BURST_SIZE  32

// 【配置区】请确保这里是你的 DPDK 程序的 IP 地址
// 需要和你的 Windows 主机在同一个网段 (例如 Windows 是 192.168.72.1)
#define LOCAL_IP_CHANGE_ME "192.168.72.27"

// DPDK 使用的网卡端口 ID，通常第一个网卡是 0
int gDpdkPortId = 0;

// 本机配置 (在 init 函数中初始化)
static uint32_t gLocalIp;             // 本机 IP 地址 (二进制整数格式)
static uint8_t gLocalMac[RTE_ETHER_ADDR_LEN]; // 本机 MAC 地址

// 临时变量 (用于 UDP 回显功能)
static uint16_t gSrcPort; // 对方的源端口
static uint16_t gDstPort; // 我们的目的端口
static uint32_t gSrcIp;   // 对方的源 IP
static uint32_t gDstIp;   // 我们的目的 IP

// 【修复2】删除了未使用的 gSrcMac，只保留 gDstMac 用于存储对方的 MAC 地址
static uint8_t gDstMac[RTE_ETHER_ADDR_LEN];

// 端口默认配置结构体
// 设置最大接收包长为标准以太网帧长度 (1518 字节)
static const struct rte_eth_conf port_conf_default = {
    .rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN }
};

/**
 * @brief 初始化指定的以太网端口
 * * 作用：
 * 1. 检查可用端口数量
 * 2. 配置端口的接收/发送队列数量
 * 3. 将接收队列绑定到内存池
 * 4. 启动端口并开启混杂模式
 * * @param mbuf_pool 指向已经创建好的内存池指针，用于接收数据包时申请内存
 */
static void ng_init_port(struct rte_mempool *mbuf_pool) {
    // 1. 检查系统有没有识别到网卡
    // rte_eth_dev_count_avail() 返回可用网卡数量
    uint16_t nb_sys_ports = rte_eth_dev_count_avail();
    if (nb_sys_ports == 0) {
        rte_exit(EXIT_FAILURE, "No Supported eth found\n");
    }

    // 获取指定端口的硬件信息 (如支持多少队列、卸载能力等)
    struct rte_eth_dev_info dev_info;
    rte_eth_dev_info_get(gDpdkPortId, &dev_info);

    // 配置队列数量：我们只用 1 个接收队列 (RX) 和 1 个发送队列 (TX)
    const int num_rx_queues = 1;
    const int num_tx_queues = 1;
    struct rte_eth_conf port_conf = port_conf_default;
    
    // 2. 配置端口参数 (应用上面的配置)
    rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);

    // 3. 配置接收队列 (RX Queue 0)
    // 关键参数：mbuf_pool。网卡收到电信号转换成数据后，会通过 DMA 直接写到这个内存池里的 mbuf 中
    if (rte_eth_rx_queue_setup(gDpdkPortId, 0, 1024, 
        rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool) < 0) {
        rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");
    }

    // 4. 配置发送队列 (TX Queue 0)
    struct rte_eth_txconf txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port_conf.rxmode.offloads;
    if (rte_eth_tx_queue_setup(gDpdkPortId, 0, 1024, 
        rte_eth_dev_socket_id(gDpdkPortId), &txq_conf) < 0) {
        rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");
    }

    // 5. 正式启动端口 (Up 状态)
    if (rte_eth_dev_start(gDpdkPortId) < 0) {
        rte_exit(EXIT_FAILURE, "Could not start\n");
    }
        
    // 【重要】开启混杂模式 (Promiscuous Mode)
    // 作用：让网卡接收所有流经的数据，防止因虚拟化环境 MAC 地址不匹配导致的丢包
    rte_eth_promiscuous_enable(gDpdkPortId);
}

// 【修复1】删除了 total_len 参数，因为没用到
/**
 * @brief 处理 ARP 数据包
 * * 作用：
 * 1. 判断是不是 ARP 请求。
 * 2. 判断是不是在问我的 IP。
 * 3. 如果是，原地修改包内容，变成 ARP 响应发回去。
 */
static int ng_encode_arp_pkt(uint8_t *msg) {
    
    // 1. 获取以太网头指针
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;
    // 2. 获取 ARP 头指针 (紧跟在以太网头后面)
    struct rte_arp_hdr *arp = (struct rte_arp_hdr *)(eth + 1);

    // 3. 校验：是不是 ARP 请求 (Opcode = 1)
    // 注意：arp_opcode 是网络字节序 (大端)，需要转回 CPU 字节序 (小端) 来比较
    if (rte_be_to_cpu_16(arp->arp_opcode) != RTE_ARP_OP_REQUEST) {
        return 0; // 不是请求，不处理
    }

    // 4. 校验：是不是在问我的 IP？(arp_tip = Target IP)
    if (arp->arp_data.arp_tip != gLocalIp) {
        return 0; // 问的不是我，忽略
    }

    // --- 开始构建 ARP 响应 (原地修改数据) ---

    // 5. 修改以太网头
    // 目的 MAC = 刚才的源 MAC (eth->s_addr)
    rte_memcpy(eth->d_addr.addr_bytes, eth->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
    // 源 MAC = 我自己的 MAC (gLocalMac)
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN);

    // 6. 修改 ARP 头
    // (a) Opcode 改为 Reply (响应 = 2)
    arp->arp_opcode = rte_cpu_to_be_16(RTE_ARP_OP_REPLY);

    // (b) 填写 MAC 地址
    // 目标 MAC (tha) = 刚才的发送者 MAC (sha)
    rte_memcpy(&arp->arp_data.arp_tha, &arp->arp_data.arp_sha, RTE_ETHER_ADDR_LEN);
    // 发送者 MAC (sha) = 我的 MAC
    rte_memcpy(&arp->arp_data.arp_sha, gLocalMac, RTE_ETHER_ADDR_LEN);

    // (c) 填写 IP 地址
    // 目标 IP (tip) = 刚才的发送者 IP (sip)
    arp->arp_data.arp_tip = arp->arp_data.arp_sip;
    // 发送者 IP (sip) = 我的 IP (gLocalIp)
    arp->arp_data.arp_sip = gLocalIp;

    return 1; // 返回 1 表示我们生成了一个响应包，需要发送
}

/**
 * @brief 填充 UDP 数据包的各层头部 (Ethernet / IP / UDP)
 * * 作用：
 * 根据全局变量中保存的目标地址，手动构建一个完整的 UDP 回包
 */
static int ng_encode_udp_pkt(uint8_t *msg, unsigned char *data, uint16_t total_len) {
    // --- 1. 填充以太网头 ---
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg; 
    // 目的 MAC = 刚才记录的 gDstMac
    rte_memcpy(eth->d_addr.addr_bytes, gDstMac, RTE_ETHER_ADDR_LEN);
    // 源 MAC = 我自己的 MAC (gLocalMac)
    rte_memcpy(eth->s_addr.addr_bytes, gLocalMac, RTE_ETHER_ADDR_LEN); 
    // 协议类型 = IPv4 (0x0800)，注意转为大端序
    eth->ether_type = htons(RTE_ETHER_TYPE_IPV4); 

    // --- 2. 填充 IP 头 ---
    // IP 头紧跟在以太网头后面
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(msg + sizeof(struct rte_ether_hdr));
    ip->version_ihl = 0x45; // 版本=4, 头部长度=5 (20字节)
    ip->type_of_service = 0;
    // 总长度 = 整个包长 - 以太网头长 (转大端序)
    ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));
    ip->packet_id = 0; 
    ip->fragment_offset = 0;
    ip->time_to_live = 64;  // TTL
    ip->next_proto_id = IPPROTO_UDP; // 下一层协议是 UDP
    ip->src_addr = gSrcIp; // 源 IP = 刚才的目的 IP (我的 IP)
    ip->dst_addr = gDstIp; // 目的 IP = 刚才的源 IP (对方的 IP)
    ip->hdr_checksum = 0;
    // 计算 IP 校验和
    ip->hdr_checksum = rte_ipv4_cksum(ip);
 
    // --- 3. 填充 UDP 头 ---
    // UDP 头紧跟在 IP 头后面
    struct rte_udp_hdr *udp = (struct rte_udp_hdr *)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
    udp->src_port = gSrcPort;
    udp->dst_port = gDstPort;
    
    // 计算 UDP 长度 (包含 UDP 头部 + 数据载荷) - 使用主机字节序
    uint16_t udplen_host = total_len - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr);
    // 赋值给头部字段 (转大端序)
    udp->dgram_len = htons(udplen_host);

    // 拷贝用户数据到 UDP 头部后面
    rte_memcpy((uint8_t *)(udp + 1), data, udplen_host); 

    // 计算 UDP 校验和
    udp->dgram_cksum = 0;
    udp->dgram_cksum = rte_ipv4_udptcp_cksum(ip, udp);

    // 打印调试信息
    struct in_addr addr;
    addr.s_addr = gSrcIp;
    printf(" --> [UDP发送] src: %s:%d, ", inet_ntoa(addr), ntohs(gSrcPort));
    addr.s_addr = gDstIp;
    printf("dst: %s:%d\n", inet_ntoa(addr), ntohs(gDstPort));

    return 0;
}

/**
 * @brief 分配 mbuf 并封装数据包
 * * 作用：
 * 从内存池申请一个新的 mbuf，设置长度，并调用 encode 函数填充内容
 */
static struct rte_mbuf *ng_send(struct rte_mempool *mbuf_pool, uint8_t *data, uint16_t length) {
    // 计算实际总长度：数据 + 42字节头部 (14 Eth + 20 IP + 8 UDP)
    const unsigned total_len = length + 42;

    // 1. 申请 mbuf
    struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf) {
        rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc\n");
    }

    // 2. 设置 mbuf 的数据包长度
    mbuf->pkt_len = total_len; 
    mbuf->data_len = total_len;     
         
    // 3. 获取 mbuf 中存放数据的真实内存地址
    uint8_t *pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);
    // 4. 填充协议头和数据
    ng_encode_udp_pkt(pktdata, data, total_len);

    return mbuf;
}

int main(int argc, char **argv) {
    // 1. 初始化 DPDK 环境 (EAL)
    // 解析命令行参数，初始化内存、CPU 亲和性等
    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL init\n");
    }

    // 2. 创建内存池 (Mbuf Pool)
    struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("mbuf_poll", NUM_MBUFS, 0, 0, 
                                RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (!mbuf_pool) {
        rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");
    }

    // 3. 初始化端口
    ng_init_port(mbuf_pool);

    // 获取本机 MAC 地址存入 gLocalMac
    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *) gLocalMac);
    // 将字符串形式的 IP 转换为整数存入 gLocalIp
    gLocalIp = inet_addr(LOCAL_IP_CHANGE_ME);
    
    printf("\nDPDK 应用已启动！\n");
    printf("监听 MAC: %02X:%02X:%02X:%02X:%02X:%02X\n", 
        gLocalMac[0], gLocalMac[1], gLocalMac[2], gLocalMac[3], gLocalMac[4], gLocalMac[5]);
    printf("监听 IP : %s\n\n", LOCAL_IP_CHANGE_ME);

    // --- 主循环 (Polling Loop) ---
    while (1) {
        // 定义 mbuf 指针数组，用于存放接收到的包
        struct rte_mbuf *mbufs[BURST_SIZE];
        
        // 4. 接收数据包 (Rx)
        // 从网卡读取最多 BURST_SIZE 个包
        unsigned num_recvd = rte_eth_rx_burst(gDpdkPortId, 0, mbufs, BURST_SIZE);
        if (num_recvd > BURST_SIZE) {
            rte_exit(EXIT_FAILURE, "Error receiving from eth\n");
        }

        // 遍历处理每一个收到的包
        unsigned i = 0;
        for (i = 0; i < num_recvd; i++) {
            
            // 解析以太网头
            struct rte_ether_hdr *ethhdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);
            uint16_t ether_type = ethhdr->ether_type;

            // ============================
            // 分支 1: 处理 ARP 协议 (0x0806)
            // ============================
            if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)) {
                
                uint8_t *arp_data = rte_pktmbuf_mtod(mbufs[i], uint8_t*);
                
                // 调用 ARP 处理函数
                // 返回 1 表示已修改为响应包，需要发送；返回 0 表示忽略
                int ret = ng_encode_arp_pkt(arp_data);
                
                if (ret) {
                    // 原地修改好了，直接发回去
                    struct rte_mbuf *txbuf = mbufs[i];
                    rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                    continue; // 发送成功后驱动会释放 mbuf，不需要 free
                } else {
                    // 不需要回复，释放内存
                    rte_pktmbuf_free(mbufs[i]);
                    continue;
                }
            }

            // ============================
            // 分支 2: 处理 IPv4 协议 (0x0800)
            // ============================
            if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
                
                // 解析 IP 头 (跳过以太网头)
                struct rte_ipv4_hdr *iphdr = rte_pktmbuf_mtod_offset(mbufs[i], struct rte_ipv4_hdr *,
                                                sizeof(struct rte_ether_hdr));
                
                // 过滤：只处理 UDP 协议
                if (iphdr->next_proto_id == IPPROTO_UDP) {
                    struct rte_udp_hdr *udphdr = (struct rte_udp_hdr *)(iphdr + 1);

                    // 提取并交换地址信息，准备回显
                    rte_memcpy(gDstMac, ethhdr->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
                    rte_memcpy(&gSrcIp, &iphdr->dst_addr, sizeof(uint32_t));
                    rte_memcpy(&gDstIp, &iphdr->src_addr, sizeof(uint32_t));
                    rte_memcpy(&gSrcPort, &udphdr->dst_port, sizeof(uint16_t));
                    rte_memcpy(&gDstPort, &udphdr->src_port, sizeof(uint16_t)); 

                    // 获取 UDP 数据总长度
                    uint16_t dgram_len = ntohs(udphdr->dgram_len);
                    if (dgram_len < 8) { 
                        rte_pktmbuf_free(mbufs[i]);
                        continue;
                    }
                    // 计算 Payload 长度
                    uint16_t payload_len = dgram_len - 8;
                    // 为了打印方便，强制添加字符串结束符
                    *((char*)udphdr + dgram_len) = '\0';

                    struct in_addr addr;
                    addr.s_addr = iphdr->src_addr;
                    printf("[UDP收到] src: %s:%d, len=%d, data:%s\n", 
                        inet_ntoa(addr), ntohs(udphdr->src_port), payload_len, (char *)(udphdr+1));
                    
                    // 构造新的 UDP 响应包
                    struct rte_mbuf *txbuf = ng_send(mbuf_pool, (uint8_t *)(udphdr+1), payload_len);
                    
                    // 发送数据包
                    uint16_t nb_tx = rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                    if (nb_tx < 1) {
                        rte_pktmbuf_free(txbuf); // 发送失败需手动释放
                        printf("UDP发送失败\n");
                    }
                    rte_pktmbuf_free(mbufs[i]); // 释放收到的包
                } else {
                    rte_pktmbuf_free(mbufs[i]); // 非 UDP 包释放
                }
                continue;
            }

            // 其他未知协议包，直接释放
            rte_pktmbuf_free(mbufs[i]);
        }
    }
    return 0;
}