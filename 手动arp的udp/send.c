#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>

#include <stdio.h>
#include <arpa/inet.h>

#define NUM_MBUFS (4096-1)

// 突发传输大小 (Burst Size)：每次从网卡收发包的最大数量
// 批量处理是 DPDK 高性能的核心原因之一
#define BURST_SIZE  32

// 第一个网卡插槽
int gDpdkPortId = 0;

// 源端口+目的端口
static uint16_t gSrcPort;
static uint16_t gDstPort;

// 源IP和目的IP
static uint32_t gSrcIp; 
static uint32_t gDstIp;

// 源MAC	+ 目的MAC
static uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
static uint8_t gDstMac[RTE_ETHER_ADDR_LEN];


static const struct rte_eth_conf port_conf_default = {
	.rxmode = {.max_rx_pkt_len  = RTE_ETHER_MAX_LEN }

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
static void ng_init_port(struct rte_mempool *mbuf_pool){
	//1.检查系统有没有识别到网卡
	uint16_t nb_sys_ports = rte_eth_dev_count_avail();
	if(nb_sys_ports == 0){
		rte_exit(EXIT_FAILURE, "No Supported eth found\n");
	}

	struct rte_eth_dev_info dev_info;
	rte_eth_dev_info_get(gDpdkPortId, &dev_info);//获取端口的硬件能力信息

	// 配置队列
	const int num_rx_queues = 1;
	const int num_tx_queues = 1;
	// 获取配置相关的结构体
	struct rte_eth_conf port_conf = port_conf_default;
	// 配置端口参数
	rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);

	//2.配置接收队列
	if(rte_eth_rx_queue_setup(gDpdkPortId, 0, 1024, 
		rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool) < 0){
		
		rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");

	}

	//3.配置发送队列
	struct rte_eth_txconf txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port_conf.rxmode.offloads;
    if (rte_eth_tx_queue_setup(gDpdkPortId, 0 , 1024, 
        rte_eth_dev_socket_id(gDpdkPortId), &txq_conf) < 0) {
        rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");
    }

	// 4.正式启动端口
	if(rte_eth_dev_start(gDpdkPortId) < 0){
		rte_exit(EXIT_FAILURE, "Could not start\n");
	}
		
	// 【重要修复】开启混杂模式 (Promiscuous Mode)
    // 作用：让网卡接收所有流经的数据，防止因虚拟化环境 MAC 地址不匹配导致的丢包
    rte_eth_promiscuous_enable(gDpdkPortId);

}


/**
 * @brief 填充 UDP 数据包的各层头部 (Ethernet / IP / UDP)
 * * 作用：
 * 根据全局变量中保存的目标地址，手动构建一个完整的网络数据包头部
 * * @param msg       指向 mbuf 数据区的起始地址 (uint8_t*)
 *   @param data      指向要发送的用户数据 payload (unsigned char*)
 *   @param total_len 数据包的总长度 (Ethernet头 + IP头 + UDP头 + 数据)
 * * @return int      始终返回 0
 */
static int ng_encode_udp_pkt(uint8_t *msg, unsigned char *data, uint16_t total_len) {
	// ethhdr + ip + udp + payload

	// 1.ethhdr
	// 目的地址（6byte）+源地址（6byte）+类型（2byte） = 14byte
	
	struct rte_ether_hdr *eth = (struct rte_ether_hdr *)msg;  		// 让eth指向数据包
	rte_memcpy(eth->d_addr.addr_bytes, gDstMac, RTE_ETHER_ADDR_LEN);// 将源地址、目标地址写入对应的结构体
	rte_memcpy(eth->s_addr.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);

	eth->ether_type = RTE_ETHER_TYPE_IPV4;	//使用IPV4

	// 2.iphdr
	// 版本号（4bit）+首部长度（4bit）+TOS（1byte）+ 总长度（16bit）+ 
	// 分片偏移相关（4byte）+
	// TTL（1byte） + 首部校验和（2byte）
	// 32位源IP（4byte）
	// 32位目的IP（4byte） = 20byte(标准IP)
	struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(msg + sizeof(struct rte_ether_hdr));
	ip->version_ihl = 0x45; //版本号4，头部长度为5【4位，最大表示15个word，即总的IP包最大60个字节，但是这里是5，表示采用20个字节的标准IP协议】
	ip->type_of_service = 0;
	ip->total_length = htons(total_len - sizeof(struct rte_ether_hdr));// 减去ethhdr，即为IP包的长度，小端-->大端
	ip->packet_id = 0; // 分包使用，此处设为0
	ip->fragment_offset = 0;
	ip->time_to_live = 64;//默认最多经过64个网关，TTL=50，代表经过了64-50个网关
	ip->next_proto_id = IPPROTO_UDP; //使用UDP
	ip->src_addr = gSrcIp;
	ip->dst_addr = gDstIp;
	ip->hdr_checksum = 0;
	ip->hdr_checksum = rte_ipv4_cksum(ip);//校验之前必须清零
 
	// 3.udphdr
	
	struct rte_udp_hdr *udp = (struct rte_udp_hdr *)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));//找到udp的起始位置
	udp->src_port = gSrcPort;
	udp->dst_port = gDstPort;
	uint16_t udplen_host = total_len - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr);
	udp->dgram_len = htons(udplen_host);

	// payload放在udp的后边，为了得到udp校验值
	rte_memcpy((uint8_t *)(udp + 1), data, udplen_host); //在udp协议头之后进行msg的拼接

	// 计算udp的校验和
	udp->dgram_cksum = 0;
	udp->dgram_cksum = rte_ipv4_udptcp_cksum(ip, udp);

	// 打印
    struct in_addr addr;
    addr.s_addr = gSrcIp;
    printf(" --> [发送] src: %s:%d, ", inet_ntoa(addr), ntohs(gSrcPort));
    addr.s_addr = gDstIp;
    printf("dst: %s:%d\n", inet_ntoa(addr), ntohs(gDstPort));

	return 0;
	
	
}

/**
 * @brief 分配 mbuf 并封装数据包
 * * 作用：
 * 从内存池申请一个新的 mbuf，设置长度，并调用 encode 函数填充内容
 * * @param mbuf_pool 内存池指针
 * 	 @param data      用户要发送的纯数据
 *   @param length    用户数据的长度 (不包含任何头部)
 * * @return struct rte_mbuf* 指向填充好的 mbuf 指针，失败则退出程序
 */
static struct rte_mbuf *ng_send(struct rte_mempool *mbuf_pool, uint8_t *data, uint16_t length){
	// 计算一下一个完整的数据多长
	const unsigned total_len = length + 42;

	// 1.申请mbuf：用来管理数据
	struct rte_mbuf *mbuf = rte_pktmbuf_alloc(mbuf_pool);
	if(!mbuf){
		rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc\n");
	}

	// 2.设置mbbuf的数据包长度(此处没有分片)
	mbuf->pkt_len = total_len;  	// 整包长
	mbuf->data_len = total_len; 	// 本片段长
		 
	// 3.获取数据区域的指针
	// 参数1：mbuf 参数2：想要的类型
	/*
	内存起始地址 (buf_addr)
		  ↓
	|-----------------------------------------------------------------------|
	|  Headroom (车头留空)	|	 Actual Data (你的数据包)	  |  Tailroom (车尾留空) |
	|-----------------------------------------------------------------------|
							↑
					   数据起始位置
	*/
	uint8_t *pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);

	// 4.填充协议头和数据
	ng_encode_udp_pkt(pktdata, data, total_len);

	return mbuf;
}

/**
 * @brief 主函数
 * * 作用：
 * 1. EAL 初始化
 * 2. 打印端口 MAC 信息 (用于排查)
 * 3. 创建内存池
 * 4. 初始化端口
 * 5. 进入死循环：收包 -> 解析 -> 构造回包 -> 发包
 */
 int main(int argc, char **argv){
	// 1. 初始化 DPDK 环境 (EAL)
	// 解析命令行参数，初始化内存、CPU 亲和性等

	if(rte_eal_init(argc, argv) < 0){
		rte_exit(EXIT_FAILURE, "Error with EAL init\n");
	}

	// 2.创建内存池
	struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("mbuf_poll", NUM_MBUFS, 0, 0, 
										RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if(!mbuf_pool){
		rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");
	}

	// 3.初始化端口
	ng_init_port(mbuf_pool);

	// 获取本机MAC，存入gSrcMac
	rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr *) gSrcMac);

	while(1){

		// 定义mbuf指针数组，用来存放接收到的包
		struct rte_mbuf *mbufs[BURST_SIZE];

		//4.接收数据
		// 从网卡读取最多 32 个包
		unsigned num_recvd = rte_eth_rx_burst(gDpdkPortId, 0, mbufs, BURST_SIZE);
		if(num_recvd > BURST_SIZE){
			rte_exit(EXIT_FAILURE, "Error receiving from eth\n");
		}

		// 遍历处理每一个收到的包
		unsigned i = 0;
		for(i = 0; i<num_recvd; i++){
			// 解析以太网头
			struct rte_ether_hdr *ethhdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);

			// 只处理ipv4协议
			// 为什么使用rte_cpu_to_be_16而不是htons？
			// 因为宏定义在编译时就解决了小端-->大端的转换问题；当是变量时，再使用htons
			if(ethhdr->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)){
				rte_pktmbuf_free(mbufs[i]);
				continue;

			}

			// 解析IP头
			struct rte_ipv4_hdr *iphdr = rte_pktmbuf_mtod_offset(mbufs[i], struct rte_ipv4_hdr *,
											sizeof(struct rte_ether_hdr));
			// 过滤：只处理UDP协议
			if(iphdr->next_proto_id == IPPROTO_UDP){
				struct rte_udp_hdr *udphdr = (struct rte_udp_hdr *)(iphdr + 1);
				// 目的MAC填充为：eth包中的源MAC
				rte_memcpy(gDstMac, ethhdr->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);

				// 源IP填充为：ip包中的目的IP
				rte_memcpy(&gSrcIp, &iphdr->dst_addr, sizeof(uint32_t));
				// 目的IP填为：ip包中的源IP
				rte_memcpy(&gDstIp, &iphdr->src_addr, sizeof(uint32_t));
				// 源端口填充为：udp包中的目的端口
				rte_memcpy(&gSrcPort, &udphdr->dst_port, sizeof(uint16_t));
				// 目的端口填为：udp包中的源端口
				rte_memcpy(&gDstPort, &udphdr->src_port, sizeof(uint16_t));	

                uint16_t dgram_len = ntohs(udphdr->dgram_len);
                
                if (dgram_len < 8) { // 安全检查
                    rte_pktmbuf_free(mbufs[i]);
                    continue;
                }
                uint16_t payload_len = dgram_len - 8;
                
                // 为了打印安全，强制加字符串结束符 (仅限调试用)
                *((char*)udphdr + dgram_len) = '\0';

                struct in_addr addr;
                addr.s_addr = iphdr->src_addr;
                printf("[收到] src: %s:%d, len=%d, data:%s\n", 
                    inet_ntoa(addr), ntohs(udphdr->src_port), payload_len, (char *)(udphdr+1));
				
                // 5. 构造发送包 (Tx Packet)
                // 注意：这里只传 payload_len，不包含头部长度
                struct rte_mbuf *txbuf = ng_send(mbuf_pool, (uint8_t *)(udphdr+1), payload_len);

				// 6. 发送数据包 (Tx Burst)
                // 返回值 nb_tx 是实际发送成功的包数量
                uint16_t nb_tx = rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);

				// 如果 nb_tx == 1，说明发送成功，驱动会接管 mbuf 并自动释放，**千万不能手动 free**
                // 如果 nb_tx < 1，说明发送失败，**必须手动 free**，否则内存泄漏
                if (nb_tx < 1) {
                    rte_pktmbuf_free(txbuf);
                    printf("发送失败\n");
                }
				// 释放接收到的包 (Rx Packet)
                rte_pktmbuf_free(mbufs[i]);
				
			}
		else{
                // 非 UDP 包也需要释放
                rte_pktmbuf_free(mbufs[i]);			
		
		}

		}

	}
	return 0;
}










