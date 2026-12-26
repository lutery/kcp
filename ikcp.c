//=====================================================================
//
// KCP - A Better ARQ Protocol Implementation
// skywind3000 (at) gmail.com, 2010-2011
//  
// Features:
// + Average RTT reduce 30% - 40% vs traditional ARQ like tcp.
// + Maximum RTT reduce three times vs tcp.
// + Lightweight, distributed as a single source file.
//
//=====================================================================
#include "ikcp.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>

#define IKCP_FASTACK_CONSERVE

//=====================================================================
// KCP BASIC
//=====================================================================
const IUINT32 IKCP_RTO_NDL = 30;		// no delay min rto
const IUINT32 IKCP_RTO_MIN = 100;		// normal min rto
const IUINT32 IKCP_RTO_DEF = 200;
const IUINT32 IKCP_RTO_MAX = 60000;
const IUINT32 IKCP_CMD_PUSH = 81;		// cmd: push data
const IUINT32 IKCP_CMD_ACK  = 82;		// cmd: ack
const IUINT32 IKCP_CMD_WASK = 83;		// cmd: window probe (ask)
const IUINT32 IKCP_CMD_WINS = 84;		// cmd: window size (tell)
const IUINT32 IKCP_ASK_SEND = 1;		// need to send IKCP_CMD_WASK
const IUINT32 IKCP_ASK_TELL = 2;		// need to send IKCP_CMD_WINS
const IUINT32 IKCP_WND_SND = 32;
const IUINT32 IKCP_WND_RCV = 128;       // must >= max fragment size 默认的接收窗口大小
const IUINT32 IKCP_MTU_DEF = 1400;
const IUINT32 IKCP_ACK_FAST	= 3;
const IUINT32 IKCP_INTERVAL	= 100;
const IUINT32 IKCP_OVERHEAD = 24; // 是每个 KCP 分片“头部”的固定大小（纯协议开销）
const IUINT32 IKCP_DEADLINK = 20;
const IUINT32 IKCP_THRESH_INIT = 2;
const IUINT32 IKCP_THRESH_MIN = 2;
const IUINT32 IKCP_PROBE_INIT = 5000;		// 7 secs to probe window size
const IUINT32 IKCP_PROBE_LIMIT = 120000;	// up to 120 secs to probe window
const IUINT32 IKCP_FASTACK_LIMIT = 5;		// max times to trigger fastack


//---------------------------------------------------------------------
// encode / decode
//---------------------------------------------------------------------

/* encode 8 bits unsigned int */
static inline char *ikcp_encode8u(char *p, unsigned char c)
{
	*(unsigned char*)p++ = c;
	return p;
}

/* decode 8 bits unsigned int */
static inline const char *ikcp_decode8u(const char *p, unsigned char *c)
{
	*c = *(unsigned char*)p++;
	return p;
}

/* encode 16 bits unsigned int (lsb) */
static inline char *ikcp_encode16u(char *p, unsigned short w)
{
#if IWORDS_BIG_ENDIAN || IWORDS_MUST_ALIGN
	*(unsigned char*)(p + 0) = (w & 255);
	*(unsigned char*)(p + 1) = (w >> 8);
#else
	memcpy(p, &w, 2);
#endif
	p += 2;
	return p;
}

/* decode 16 bits unsigned int (lsb) */
static inline const char *ikcp_decode16u(const char *p, unsigned short *w)
{
#if IWORDS_BIG_ENDIAN || IWORDS_MUST_ALIGN
	*w = *(const unsigned char*)(p + 1);
	*w = *(const unsigned char*)(p + 0) + (*w << 8);
#else
	memcpy(w, p, 2);
#endif
	p += 2;
	return p;
}

/* encode 32 bits unsigned int (lsb) */
static inline char *ikcp_encode32u(char *p, IUINT32 l)
{
#if IWORDS_BIG_ENDIAN || IWORDS_MUST_ALIGN
	*(unsigned char*)(p + 0) = (unsigned char)((l >>  0) & 0xff);
	*(unsigned char*)(p + 1) = (unsigned char)((l >>  8) & 0xff);
	*(unsigned char*)(p + 2) = (unsigned char)((l >> 16) & 0xff);
	*(unsigned char*)(p + 3) = (unsigned char)((l >> 24) & 0xff);
#else
	memcpy(p, &l, 4);
#endif
	p += 4;
	return p;
}

/* decode 32 bits unsigned int (lsb) */
static inline const char *ikcp_decode32u(const char *p, IUINT32 *l)
{
#if IWORDS_BIG_ENDIAN || IWORDS_MUST_ALIGN
	*l = *(const unsigned char*)(p + 3);
	*l = *(const unsigned char*)(p + 2) + (*l << 8);
	*l = *(const unsigned char*)(p + 1) + (*l << 8);
	*l = *(const unsigned char*)(p + 0) + (*l << 8);
#else 
	memcpy(l, p, 4);
#endif
	p += 4;
	return p;
}

static inline IUINT32 _imin_(IUINT32 a, IUINT32 b) {
	return a <= b ? a : b;
}

static inline IUINT32 _imax_(IUINT32 a, IUINT32 b) {
	return a >= b ? a : b;
}

static inline IUINT32 _ibound_(IUINT32 lower, IUINT32 middle, IUINT32 upper) 
{
	return _imin_(_imax_(lower, middle), upper);
}

static inline long _itimediff(IUINT32 later, IUINT32 earlier) 
{
	return ((IINT32)(later - earlier));
}

//---------------------------------------------------------------------
// manage segment
//---------------------------------------------------------------------
typedef struct IKCPSEG IKCPSEG;

static void* (*ikcp_malloc_hook)(size_t) = NULL;
static void (*ikcp_free_hook)(void *) = NULL;

// internal malloc
static void* ikcp_malloc(size_t size) {
	if (ikcp_malloc_hook) 
		return ikcp_malloc_hook(size);
	return malloc(size);
}

// internal free
static void ikcp_free(void *ptr) {
	if (ikcp_free_hook) {
		ikcp_free_hook(ptr);
	}	else {
		free(ptr);
	}
}

// redefine allocator
void ikcp_allocator(void* (*new_malloc)(size_t), void (*new_free)(void*))
{
	ikcp_malloc_hook = new_malloc;
	ikcp_free_hook = new_free;
}

// allocate a new kcp segment
static IKCPSEG* ikcp_segment_new(ikcpcb *kcp, int size)
{
	// 申请一个kcp分片，其中包括kcp结构体本身的字节数以及实际所需要的发送的字节数
	return (IKCPSEG*)ikcp_malloc(sizeof(IKCPSEG) + size);
}

// delete a segment
static void ikcp_segment_delete(ikcpcb *kcp, IKCPSEG *seg)
{
	ikcp_free(seg);
}

// write log
// mask：这条日志属于哪一类（如 IKCP_LOG_IN_ACK）
// fmt, ...：和 printf 一样的格式串 + 可变参数。
void ikcp_log(ikcpcb *kcp, int mask, const char *fmt, ...)
{
	char buffer[1024]; // 构建缓冲区，接收可变参数，并将可变参数重的格式化提前渲染好
	va_list argptr;
	// 类别没被用户开启（按位与为 0），或用户根本没注册回调，立即返回——连参数都不碰。这行是整个机制的“零成本开关”。
	if ((mask & kcp->logmask) == 0 || kcp->writelog == 0) return;
	// C 语言可变参数的标准三步曲
	va_start(argptr, fmt);
	vsprintf(buffer, fmt, argptr);
	va_end(argptr);
	kcp->writelog(buffer, kcp, kcp->user);
}

// check log mask
static int ikcp_canlog(const ikcpcb *kcp, int mask)
{
	if ((mask & kcp->logmask) == 0 || kcp->writelog == NULL) return 0;
	return 1;
}

// output segment
static int ikcp_output(ikcpcb *kcp, const void *data, int size)
{
	// 杜绝缓冲区为空
	assert(kcp);
	assert(kcp->output);
	if (ikcp_canlog(kcp, IKCP_LOG_OUTPUT)) {
		ikcp_log(kcp, IKCP_LOG_OUTPUT, "[RO] %ld bytes", (long)size);
	}
	if (size == 0) return 0;
	// 将数据通过回调函数output发送出去
	return kcp->output((const char*)data, size, kcp, kcp->user);
}

// output queue
void ikcp_qprint(const char *name, const struct IQUEUEHEAD *head)
{
#if 0
	const struct IQUEUEHEAD *p;
	printf("<%s>: [", name);
	for (p = head->next; p != head; p = p->next) {
		const IKCPSEG *seg = iqueue_entry(p, const IKCPSEG, node);
		printf("(%lu %d)", (unsigned long)seg->sn, (int)(seg->ts % 10000));
		if (p->next != head) printf(",");
	}
	printf("]\n");
#endif
}


//---------------------------------------------------------------------
// create a new kcpcb
//---------------------------------------------------------------------
/**
 * 第一个参数 conv是会话编号，同一个会话需要相同
	user参数，用来传递标识，区分端
 */
ikcpcb* ikcp_create(IUINT32 conv, void *user)
{
	// todo 以下每个参数的作用
	ikcpcb *kcp = (ikcpcb*)ikcp_malloc(sizeof(struct IKCPCB));
	if (kcp == NULL) return NULL;
	kcp->conv = conv;
	kcp->user = user;
	kcp->snd_una = 0;
	kcp->snd_nxt = 0;
	kcp->rcv_nxt = 0;
	kcp->ts_recent = 0;
	kcp->ts_lastack = 0;
	kcp->ts_probe = 0;
	kcp->probe_wait = 0;
	kcp->snd_wnd = IKCP_WND_SND;
	kcp->rcv_wnd = IKCP_WND_RCV;
	kcp->rmt_wnd = IKCP_WND_RCV;
	kcp->cwnd = 0;
	kcp->incr = 0;
	kcp->probe = 0;
	kcp->mtu = IKCP_MTU_DEF;
	kcp->mss = kcp->mtu - IKCP_OVERHEAD;
	kcp->stream = 0;

	kcp->buffer = (char*)ikcp_malloc((kcp->mtu + IKCP_OVERHEAD) * 3);
	if (kcp->buffer == NULL) {
		ikcp_free(kcp);
		return NULL;
	}

	iqueue_init(&kcp->snd_queue);
	iqueue_init(&kcp->rcv_queue);
	iqueue_init(&kcp->snd_buf);
	iqueue_init(&kcp->rcv_buf);
	kcp->nrcv_buf = 0;
	kcp->nsnd_buf = 0;
	kcp->nrcv_que = 0;
	kcp->nsnd_que = 0;
	kcp->state = 0;
	kcp->acklist = NULL;
	kcp->ackblock = 0;
	kcp->ackcount = 0;
	kcp->ackedlen = 0;
	kcp->rx_srtt = 0;
	kcp->rx_rttval = 0;
	kcp->rx_rto = IKCP_RTO_DEF;
	kcp->rx_minrto = IKCP_RTO_MIN;
	kcp->current = 0;
	kcp->interval = IKCP_INTERVAL;
	kcp->ts_flush = IKCP_INTERVAL;
	kcp->nodelay = 0;
	kcp->updated = 0;
	kcp->logmask = 0;
	kcp->ssthresh = IKCP_THRESH_INIT;
	kcp->fastresend = 0;
	kcp->fastlimit = IKCP_FASTACK_LIMIT;
	kcp->nocwnd = 0;
	kcp->xmit = 0;
	kcp->dead_link = IKCP_DEADLINK;
	kcp->output = NULL;
	kcp->ccops = NULL;
	kcp->congest = NULL;
	kcp->writelog = NULL;

	return kcp;
}


//---------------------------------------------------------------------
// release a kcpcb
//---------------------------------------------------------------------
void ikcp_release(ikcpcb *kcp)
{
	IKCPSEG *seg;
	assert(kcp);
	if (kcp) {
		if (kcp->ccops && kcp->ccops->release) {
			kcp->ccops->release(kcp);
		}
		while (!iqueue_is_empty(&kcp->snd_buf)) {
			seg = iqueue_entry(kcp->snd_buf.next, IKCPSEG, node);
			iqueue_del(&seg->node);
			ikcp_segment_delete(kcp, seg);
		}
		while (!iqueue_is_empty(&kcp->rcv_buf)) {
			seg = iqueue_entry(kcp->rcv_buf.next, IKCPSEG, node);
			iqueue_del(&seg->node);
			ikcp_segment_delete(kcp, seg);
		}
		while (!iqueue_is_empty(&kcp->snd_queue)) {
			seg = iqueue_entry(kcp->snd_queue.next, IKCPSEG, node);
			iqueue_del(&seg->node);
			ikcp_segment_delete(kcp, seg);
		}
		while (!iqueue_is_empty(&kcp->rcv_queue)) {
			seg = iqueue_entry(kcp->rcv_queue.next, IKCPSEG, node);
			iqueue_del(&seg->node);
			ikcp_segment_delete(kcp, seg);
		}
		if (kcp->buffer) {
			ikcp_free(kcp->buffer);
		}
		if (kcp->acklist) {
			ikcp_free(kcp->acklist);
		}

		kcp->nrcv_buf = 0;
		kcp->nsnd_buf = 0;
		kcp->nrcv_que = 0;
		kcp->nsnd_que = 0;
		kcp->ackcount = 0;
		kcp->buffer = NULL;
		kcp->acklist = NULL;
		ikcp_free(kcp);
	}
}


//---------------------------------------------------------------------
// set output callback, which will be invoked by kcp
//---------------------------------------------------------------------
void ikcp_setoutput(ikcpcb *kcp, int (*output)(const char *buf, int len,
	ikcpcb *kcp, void *user))
{
	kcp->output = output;
}


//---------------------------------------------------------------------
// upper-level recv: returns size, or a negative value for EAGAIN
// 这里的len时啥？ 果然是缓冲区长度
//---------------------------------------------------------------------
int ikcp_recv(ikcpcb *kcp, char *buffer, int len)
{
	struct IQUEUEHEAD *p;
	int ispeek = (len < 0)? 1 : 0; // 如果传入的len为负数，则表示进入 只有不是“只看不取”模式时才执行，不清理接收队列中的数据，peek 模式的用处是“先看看这条消息是什么，再决定怎么处理”，看完之后数据还在
	int peeksize;
	int recover = 0;
	IKCPSEG *seg;
	assert(kcp);

	if (iqueue_is_empty(&kcp->rcv_queue))
		return -1;

	if (len < 0) len = -len;

	// 获取接收到的数据中第一个分片的数据长度
	peeksize = ikcp_peeksize(kcp);

	// 小于0说明还没有完整的消息
	if (peeksize < 0) 
		return -2;

	// 大于len说明缓冲区的长度不足以接收新的分片长度，返回-3，要求增加缓冲区
	if (peeksize > len) 
		return -3;

	// 如果接收包的数量已经超过了接收窗口的大小，可能是要重新调整接收窗口的大小
	if (kcp->nrcv_que >= kcp->rcv_wnd)
		recover = 1; // 设置标识为1

	// merge fragment
	for (len = 0, p = kcp->rcv_queue.next; p != &kcp->rcv_queue; ) {
		// 遍历接收到的分片
		int fragment; // 统计接收分片的序号
		seg = iqueue_entry(p, IKCPSEG, node);
		p = p->next; // 更新指针到下一个包
		
		// 将数据从 buffer 拷贝到 seg->data,
		if (buffer) {
			memcpy(buffer, seg->data, seg->len);
			buffer += seg->len; // 更新缓冲区指针的位置
		}

		// 这个大概是累积接收数据的多少
		len += seg->len;
		fragment = seg->frg;

		if (ikcp_canlog(kcp, IKCP_LOG_RECV)) {
			ikcp_log(kcp, IKCP_LOG_RECV, "recv sn=%lu", (unsigned long)seg->sn);
		}

		if (ispeek == 0) {
			// 刚读走的分片从接收队列里真正删掉
			iqueue_del(&seg->node);
			ikcp_segment_delete(kcp, seg);
			kcp->nrcv_que--;
		}

		// 如果分片的序号等于0表示分片接收完毕了，退出循环
		if (fragment == 0) 
			break;
	}

	assert(len == peeksize);

	// move available data from rcv_buf -> rcv_queue
	// 将数据从 rcv_buf 迁移到 连续按顺序存放的 rcv_queue
	while (! iqueue_is_empty(&kcp->rcv_buf)) {
		seg = iqueue_entry(kcp->rcv_buf.next, IKCPSEG, node);
		if (seg->sn == kcp->rcv_nxt && kcp->nrcv_que < kcp->rcv_wnd) {
			iqueue_del(&seg->node);
			kcp->nrcv_buf--;
			iqueue_add_tail(&seg->node, &kcp->rcv_queue);
			kcp->nrcv_que++;
			kcp->rcv_nxt++;
		}	else {
			break;
		}
	}

	// fast recover
	// 通过上述的操作，说明接收队列空了，可以继续发包了
	// recover 表示之前接收队列是满的无法接受数据
	if (kcp->nrcv_que < kcp->rcv_wnd && recover) {
		// ready to send back IKCP_CMD_WINS in ikcp_flush
		// tell remote my window size
		// 设置这个标识为，到时候在发送数据包时携带接受窗口空余消息
		kcp->probe |= IKCP_ASK_TELL;
	}

	return len;
}


//---------------------------------------------------------------------
// peek data size 返回接收队列里第一条完整消息的字节数，只看不取。应用层用它决定该给 ikcp_recv 传多大的缓冲区。
// 先明确 frg 的含义
// 消息模式下，一条消息被切成几片，每片的 frg 是“这片之后还有几片”，倒数着数：

// 一条消息	各片的 frg
// 只有一片	0
// 切成三片	2、1、0
//---------------------------------------------------------------------
int ikcp_peeksize(const ikcpcb *kcp)
{
	struct IQUEUEHEAD *p;
	IKCPSEG *seg;
	int length = 0;

	assert(kcp);

	// 队列是空的
	if (iqueue_is_empty(&kcp->rcv_queue)) return -1;
	
	// 第一片就是最后一片
	seg = iqueue_entry(kcp->rcv_queue.next, IKCPSEG, node);
	if (seg->frg == 0) return seg->len;

	// 分片还没到齐，数量小于第一个分片的序号，说明还没接收完毕，返回-1
	if (kcp->nrcv_que < seg->frg + 1) return -1;
	
	// 不断的从分片中取出分片的数据长度，然后累积到length中
	for (p = kcp->rcv_queue.next; p != &kcp->rcv_queue; p = p->next) {
		seg = iqueue_entry(p, IKCPSEG, node);
		length += seg->len;
		if (seg->frg == 0) break;
	}

	// 返回接收的一个完整消息的长度
	return length;
}


//---------------------------------------------------------------------
// upper-level send: returns size, or a negative value on error
//---------------------------------------------------------------------
int ikcp_send(ikcpcb *kcp, const char *buffer, int len)
{
	IKCPSEG *seg;
	int count, i;
	int sent = 0;

	assert(kcp->mss > 0);
	if (len < 0) return -1;

	// append to previous segment in streaming mode (if possible)
	// 如果队列末尾有一个还没发出去、且没装满的分片，就把新数据追加进去，而不是另起一个新分片。每少一个分片，就少付一个 24 字节的头。
	if (kcp->stream != 0) {
		if (!iqueue_is_empty(&kcp->snd_queue)) {
			// 取 snd_queue 的队尾，也就是最近放进去的分片。流模式下，队列里除了队尾，其余分片都是装满 mss 的，所以只有队尾可能有空位
			IKCPSEG *old = iqueue_entry(kcp->snd_queue.prev, IKCPSEG, node);
			if (old->len < kcp->mss) { // 计算当前分片还能装多少个字节
				int capacity = kcp->mss - old->len;
				// capacity 是旧分片还剩的空间，extend 是这次能放进去的字节数，取两者较小的
				int extend = (len < capacity)? len : capacity;
				// 新建一个更大的分片，替换旧的
				seg = ikcp_segment_new(kcp, old->len + extend);
				assert(seg);
				if (seg == NULL) {
					return -2;
				}
				// 这里是新分配一块内存，把旧数据和新数据都拷进去，再释放旧的，而不是把旧分片原地扩大。分片的内存在创建时一次性分配定长（sizeof(IKCPSEG) + size），后面没有空间可以扩展，KCP 也只有 malloc 和 free 两个钩子，没有 realloc。
				iqueue_add_tail(&seg->node, &kcp->snd_queue);
				memcpy(seg->data, old->data, old->len);
				if (buffer) {
					memcpy(seg->data + old->len, buffer, extend);
					buffer += extend;
				}
				seg->len = old->len + extend;
				seg->frg = 0;
				len -= extend;
				iqueue_del_init(&old->node);
				ikcp_segment_delete(kcp, old);
				sent = extend;
			}
		}

		// 如果新数据都装到了当前分片下，就回去
		// 看起来当前所谓的send函数仅仅只是将数据放在发送缓冲区中，实际发送依旧是靠flush
		if (len <= 0) {
			return sent;
		}
	}

	if (len <= (int)kcp->mss) count = 1; // 如果要发送的字节数小于分片能够装载的字节数则设置分片数为1
	else count = (len + kcp->mss - 1) / kcp->mss; // 否则则计算分片的数量

	//  ikcp_send 的分片数上限检查：一条消息需要的分片数达到 128，就拒绝发送
	if (count >= (int)IKCP_WND_RCV) {
		// 如果开启了流模式并且sent大于0表示已经发了一部分数据了
		// 则返回实际发送的字节数
		if (kcp->stream != 0 && sent > 0) 
			return sent;
		return -2;  // 返回-2，表示整个消息都被拒绝了
	}

	if (count == 0) count = 1; // 至少为一个分片

	// fragment 处理每一个分片
	for (i = 0; i < count; i++) {
		// 按照实际所需要的字节数申请空间，这里谁短取谁的
		int size = len > (int)kcp->mss ? (int)kcp->mss : len;
		seg = ikcp_segment_new(kcp, size);
		assert(seg);
		if (seg == NULL) {
			return -2;
		}
		// 拷贝一定字节的数据到分片中
		if (buffer && len > 0) {
			memcpy(seg->data, buffer, size);
		}
		seg->len = size; 
		// kcp->stream == 0 表示没有开启流式传输，则需要设置
		// 分片编号
		seg->frg = (kcp->stream == 0)? (count - i - 1) : 0;
		iqueue_init(&seg->node); // 初始化链表的指针
		iqueue_add_tail(&seg->node, &kcp->snd_queue); // 将创建的分片放到队列中
		kcp->nsnd_que++;
		if (buffer) {
			buffer += size; // 移动发送数据缓冲区指针位置
		}
		len -= size; // 减去待发送字节数
		sent += size; // 更新发送的字节数
	}

	return sent; // 返回已经准备好要发送的数据字节数
}


//---------------------------------------------------------------------
// parse ack
//---------------------------------------------------------------------
/**
 * @param rtt : 接收到ACK信号时比预期实际早多少
 * 
 * @brief kcp_update_ack 每收到一个 ACK 就做三件事：取一个往返时间样本，把它平滑进 rx_srtt 和 rx_rttval，再算出新的重传超时 rx_rto
 */
static void ikcp_update_ack(ikcpcb *kcp, IINT32 rtt)
{
	IINT32 rto = 0;
	if (kcp->rx_srtt == 0) { // 首次计算往返时间
		kcp->rx_srtt = rtt; // 将首次的时间直接保存起来
		kcp->rx_rttval = rtt / 2; // 取一半作为抖动振幅波动值
	}	else { // 如果已经有历史值了
		long delta = rtt - kcp->rx_srtt; // 本次rtt和已经记录的值偏差时多少？
		if (delta < 0) delta = -delta;
		kcp->rx_rttval = (3 * kcp->rx_rttval + delta) / 4; // 新的波动值 = 旧值 / 4 * 3 + 新的偏差 / 4
		kcp->rx_srtt = (7 * kcp->rx_srtt + rtt) / 8; // 新的往返时间 = 旧值 * 7 / 8 + 样本 / 8
		if (kcp->rx_srtt < 1) kcp->rx_srtt = 1; // 如果计算出来的时间小于1，则取最小值1
	}
	// 下面来到计算超时重传的时间
	// 平均往返时间，加上“4 倍抖动”和“一个刷新间隔”中较大的那个。抖动越大等得越久，这样不容易把慢一点的包误判成丢失。下限取 interval 是因为定时器只在每次 flush 时检查，至少要留一个检查周期。
	rto = kcp->rx_srtt + _imax_(kcp->interval, 4 * kcp->rx_rttval);
	// 夹在 rx_minrto 和 60000 之间。rx_minrto 默认是 100，开启 nodelay 后是 30
	kcp->rx_rto = _ibound_(kcp->rx_minrto, rto, IKCP_RTO_MAX);
	// 把原始样本交给外挂拥塞控制算法，没装就不做任何事
	if (kcp->ccops && kcp->ccops->on_rtt) {
		kcp->ccops->on_rtt(kcp, rtt);
	}
}

/**
 * snd_buf 的队头会变，但负责删除的两个函数都不更新 snd_una：

	ikcp_parse_una 从队头批量删除序号小于 una 的分片。
	ikcp_parse_ack 删除一个指定序号的分片，它可能在队头，也可能在中间。
	所以 ikcp_input 在每次删除之后都调一次它（ikcp.c:871 和 878）。它只看一眼队头，自己不删除任何东西。
 */
static void ikcp_shrink_buf(ikcpcb *kcp)
{
	// snd_buf 应该是发送待确认的分片
	struct IQUEUEHEAD *p = kcp->snd_buf.next;
	if (p != &kcp->snd_buf) { // send_buf next 节点不为空
		IKCPSEG *seg = iqueue_entry(p, IKCPSEG, node);
		kcp->snd_una = seg->sn; // 取队头的序号
	}	else {
		// 如果 snd_buf 为空，那么说明没有为确认的分片的
		kcp->snd_una = kcp->snd_nxt;
	}
	// snd_una 是“最早的未确认序号”，而 snd_buf 里放的就是所有已发出但还没确认的分片，所以两者本来就应该相等。
}

/**
 * @brief 处理的是单独确认：对方发来的 ACK 点名了一个序号 sn，这个函数就把 snd_buf 里序号正好等于 sn 的那一个分片删掉
 * 
 * @param kcp
 * @param sn 要删除确认的sn序号
 */
static void ikcp_parse_ack(ikcpcb *kcp, IUINT32 sn)
{
	struct IQUEUEHEAD *p, *next;
	IINT32 pkt_rtt;

	// sn 小于 snd_una：这个分片早已被累积确认清掉了，这是迟到的重复 ACK，不用处理。
	// sn 不小于 snd_nxt：这个序号我方从没发过，是无效或伪造的包
	if (_itimediff(sn, kcp->snd_una) < 0 || _itimediff(sn, kcp->snd_nxt) >= 0)
		return;

	for (p = kcp->snd_buf.next; p != &kcp->snd_buf; p = next) {
		IKCPSEG *seg = iqueue_entry(p, IKCPSEG, node);
		next = p->next;
		if (sn == seg->sn) { // 找到对应sn序号的包
			kcp->ackedlen += seg->len; // 
			if (kcp->ccops && kcp->ccops->on_pkt_acked) {
				pkt_rtt = -1;
				if (_itimediff(kcp->current, seg->ts) >= 0) { // 计算往返时间
					pkt_rtt = _itimediff(kcp->current, seg->ts);
				}

				// 如果有外挂拥塞控制算法则将相关的信息传递出去
				kcp->ccops->on_pkt_acked(kcp, seg->sn, seg->ts,
						seg->len, pkt_rtt, seg->xmit);
			}

			// 删除对应的发送包
			iqueue_del(p);
			ikcp_segment_delete(kcp, seg);
			kcp->nsnd_buf--;
			break;
		}

		// 如果遍历到最后没有找到说明已经被曲儿呢过了，所以直接跳出循环
		// 因为发送的包肯定是按照序号大小排列的
		if (_itimediff(sn, seg->sn) < 0) {
			break;
		}
	}
}

// ikcp_parse_una 用对方捎带来的累积确认号 una，把 snd_buf 里已经被对方确认收到的分片批量清掉：序号小于 una 的全删，碰到第一个不小于 una 的就停。
// una 是对方的 rcv_nxt，意思是“对方按顺序收到的下一个序号”。换句话说，序号小于 una 的分片，对方都已经收到了。
static void ikcp_parse_una(ikcpcb *kcp, IUINT32 una)
{
	struct IQUEUEHEAD *p, *next;
	for (p = kcp->snd_buf.next; p != &kcp->snd_buf; p = next) {
		IKCPSEG *seg = iqueue_entry(p, IKCPSEG, node);
		next = p->next; // 切换到下一个节点
		// 如果对方发过来的确认包序号已经大于发送缓存区的对应节点的序号
		// 那么就可以将这个节点的包序号清理掉
		if (_itimediff(una, seg->sn) > 0) {
			kcp->ackedlen += seg->len;
			// 如果设置了外部调用，则通过调用的回调函数通知外部函数
			if (kcp->ccops && kcp->ccops->on_pkt_acked) {
				kcp->ccops->on_pkt_acked(kcp, seg->sn, seg->ts,
						seg->len, -1, seg->xmit);
			}
			// 删除掉已经发送确认的包
			iqueue_del(p);
			ikcp_segment_delete(kcp, seg);
			// 并删除待发送包的数量
			kcp->nsnd_buf--;
		}	else {
			break;
		}
	}
}

// 给 snd_buf 里所有序号小于 sn 的未确认分片的 fastack 计数加 1，也就是记下“它们又被后续的确认跳过了一次”。
// sn 接收到的ack信号中最大的sn序列号，ts表示接收到的确认包中最大的发送时间戳
static void ikcp_parse_fastack(ikcpcb *kcp, IUINT32 sn, IUINT32 ts)
{
	struct IQUEUEHEAD *p, *next;

	// 如果当前接收到的sn号码小于最老未发送的确认序列号（标识已经确认过了）
	// 或者序号大于下一个待发送的序列号（说明还没轮到）
	// 则直接返回
	if (_itimediff(sn, kcp->snd_una) < 0 || _itimediff(sn, kcp->snd_nxt) >= 0)
		return;
	
	// 遍历待发送的数据的缓冲区
	// p != &kcp->snd_buf： 看起来是一个循环队列，会遍历回头指针
	for (p = kcp->snd_buf.next; p != &kcp->snd_buf; p = next) {
		// 从p中提取node成员，类型为IKCPSEG
		IKCPSEG *seg = iqueue_entry(p, IKCPSEG, node);
		next = p->next; // 更新next指针
		if (_itimediff(sn, seg->sn) < 0) {
			// sn 小于seg->sn，表示，都已经处理完毕了，可以退出了
			// 因为传入的sn时代表当前接收缓冲区最大接收的序列包序号
			// 都小于了说明已经处理完毕
			break;
		}
		else if (sn != seg->sn) {
		#ifndef IKCP_FASTACK_CONSERVE
			seg->fastack++;
		#else
			if (_itimediff(ts, seg->ts) >= 0)
				seg->fastack++;
		#endif
		}
	}
}


//---------------------------------------------------------------------
// ack append 收到对方一个数据分片，就存下它的序号 sn 和时间戳 ts，等 flush 时再一起发出去,也就是接收确认ack包发送
//---------------------------------------------------------------------
static void ikcp_ack_push(ikcpcb *kcp, IUINT32 sn, IUINT32 ts)
{
	IUINT32 newsize = kcp->ackcount + 1; // 如果要加入一个新的ack包那么最新的缓冲区要多大
	IUINT32 *ptr;
	
	// 如果ACK包的缓冲区长度不够，则申请新的缓冲区
	if (newsize > kcp->ackblock) {
		IUINT32 *acklist;
		IUINT32 newblock;

		for (newblock = 8; newblock < newsize; newblock <<= 1); // 看起来这边申请新的缓冲区是*2倍的方式上涨
		acklist = (IUINT32*)ikcp_malloc(newblock * sizeof(IUINT32) * 2); // 申请新的缓冲区，这里以及上面之所以要乘以2是因为要同时存储sn包序列号以及这个包发送的时间戳
		
		// 防御性编程，申请失败
		if (acklist == NULL) {
			assert(acklist != NULL);
			abort();
		}

		if (kcp->acklist != NULL) {
			IUINT32 x;
			// 将旧缓冲区的数据拷贝到新缓冲区
			for (x = 0; x < kcp->ackcount; x++) {
				acklist[x * 2 + 0] = kcp->acklist[x * 2 + 0];
				acklist[x * 2 + 1] = kcp->acklist[x * 2 + 1];
			}
			// 释放旧空间
			ikcp_free(kcp->acklist);
		}
		
		// 记录新的缓冲区位置以及缓冲区长度
		kcp->acklist = acklist;
		kcp->ackblock = newblock;
	}

	// 取出最新空闲的地址空间，放置最新的ack包信息
	ptr = &kcp->acklist[kcp->ackcount * 2];
	ptr[0] = sn;
	ptr[1] = ts;
	kcp->ackcount++;
}

/**
 * ikcp_ack_get 是对“待发 ACK 列表”的读取接口：把第 p 条记录的两个字段——包序号 sn 和时间戳 ts——取出来。它和 ikcp_ack_push（写入）配对，一个在收到数据时存，一个在 flush 时取
 */
static void ikcp_ack_get(const ikcpcb *kcp, int p, IUINT32 *sn, IUINT32 *ts)
{
	if (sn) sn[0] = kcp->acklist[p * 2 + 0]; // 取第 p 条的 sn
	if (ts) ts[0] = kcp->acklist[p * 2 + 1]; // 取第 p 条的 ts
}


//---------------------------------------------------------------------
// parse data 这里应该是处理接收到的包，先放到非正式接收缓冲区，然后按顺序禁止空洞的方式放到正式接收缓冲区
//---------------------------------------------------------------------
void ikcp_parse_data(ikcpcb *kcp, IKCPSEG *newseg)
{
	struct IQUEUEHEAD *p, *prev;
	IUINT32 sn = newseg->sn;
	int repeat = 0; // 序列号是否已经处理过了
	
	// 如果sn序号大于rcv_nxt+rcv_wnd，说明接收缓冲区不够接收数据
	// 或者sn小于rcv_nxt说明已经被处理过了
	// 那么丢弃当前的数据包newseg
	if (_itimediff(sn, kcp->rcv_nxt + kcp->rcv_wnd) >= 0 ||
		_itimediff(sn, kcp->rcv_nxt) < 0) {
		ikcp_segment_delete(kcp, newseg);
		return;
	}


	for (p = kcp->rcv_buf.prev; p != &kcp->rcv_buf; p = prev) {
		// 遍历接收缓冲区每一个数据包
		IKCPSEG *seg = iqueue_entry(p, IKCPSEG, node);
		prev = p->prev;

		// 如果序列号等于当前的序列号，说明已经处理过了
		if (seg->sn == sn) {
			repeat = 1;
			break;
		}

		// 序列号大于当前遍历的序列包，说明无需继续遍历了，因为缓冲区是按照sn序列号排序的
		// 如果找到sn大于遍历到的缓冲区位置，说明找到了合适的放置位置
		if (_itimediff(sn, seg->sn) > 0) {
			break;
		}
	}

	if (repeat == 0) { 
		// 如果repeat等于0，说明缓冲区没有该数据包，可以放入到接收缓冲区
		iqueue_init(&newseg->node); // 初始化一个节点
		iqueue_add(&newseg->node, p); // 添加到缓冲区
		kcp->nrcv_buf++; // 更新接收缓冲区的包数量
	}	else {
		// 说明已经接收到了，就删除掉重复的缓冲区，说明该数据包时重复发送接收到的
		ikcp_segment_delete(kcp, newseg);
	}

#if 0
	ikcp_qprint("rcvbuf", &kcp->rcv_buf);
	printf("rcv_nxt=%lu\n", kcp->rcv_nxt);
#endif

	// move available data from rcv_buf -> rcv_queue
	// 循环把 rcv_buf 里已经能按顺序交出去的分片搬到 rcv_queue，是接收方“乱序到达”变成“按序交付”的关键一步
	// 
	while (! iqueue_is_empty(&kcp->rcv_buf)) {
		// 从接收缓冲区中每一个next节点提取node成员，类型为 ICKPSEG
		IKCPSEG *seg = iqueue_entry(kcp->rcv_buf.next, IKCPSEG, node);
		// 如果当前遍历的节点sn号码等于kcp目前最新接收到的包的序列号（说明前面的包都收到并放到正式接收缓冲区的队列中）并且正式接收队列的序号小于接收缓冲区的大小（说明可以接收）
		if (seg->sn == kcp->rcv_nxt && kcp->nrcv_que < kcp->rcv_wnd) {
			iqueue_del(&seg->node); // 从乱序接收缓冲区删除
			kcp->nrcv_buf--; // 更新乱序接收缓冲区的包数量
			// 加入到正式接收缓冲区中
			iqueue_add_tail(&seg->node, &kcp->rcv_queue);
			kcp->nrcv_que++;
			kcp->rcv_nxt++;
		}	else {
			// 否则跳出，因为安按顺序接收排列的缓冲区禁止空洞
			break;
		}
	}

#if 0
	ikcp_qprint("queue", &kcp->rcv_queue);
	printf("rcv_nxt=%lu\n", kcp->rcv_nxt);
#endif

#if 1
//	printf("snd(buf=%d, queue=%d)\n", kcp->nsnd_buf, kcp->nsnd_que);
//	printf("rcv(buf=%d, queue=%d)\n", kcp->nrcv_buf, kcp->nrcv_que);
#endif
}


//---------------------------------------------------------------------
// input data 当前函数是处理接收到的数据
//---------------------------------------------------------------------
int ikcp_input(ikcpcb *kcp, const char *data, long size)
{
	IUINT32 prev_una = kcp->snd_una;
	IUINT32 prev_nsnd_buf = kcp->nsnd_buf;
	IUINT32 acked_segs, prior_in_flight;
	IUINT32 maxack = 0, latest_ts = 0; // maxack 接收打ack包的最大sn序号，latest_ts 接收到对应sn序号包的确认时间
	int flag = 0;

	kcp->ackedlen = 0;

	if (ikcp_canlog(kcp, IKCP_LOG_INPUT)) {
		ikcp_log(kcp, IKCP_LOG_INPUT, "[RI] %d bytes", (int)size);
	}

	// 防御性编程，检测输入的缓冲数据是否正常
	if (data == NULL || (int)size < (int)IKCP_OVERHEAD) return -1;

	while (1) {
		IUINT32 ts, sn, len, una, conv;
		IUINT16 wnd;
		IUINT8 cmd, frg;
		IKCPSEG *seg;
		
		// 如果接收的数据小于KCP本身的数据头的长度，那么
		// 说明数据接收不完全，需要退出重新接收
		if (size < (int)IKCP_OVERHEAD) break;

		//从接收数据中提取conv
		data = ikcp_decode32u(data, &conv);
		if (conv != kcp->conv) return -1;
		
		// 以下类似，不断的从缓冲区提取数据
		data = ikcp_decode8u(data, &cmd);
		data = ikcp_decode8u(data, &frg);
		data = ikcp_decode16u(data, &wnd);
		data = ikcp_decode32u(data, &ts);
		data = ikcp_decode32u(data, &sn);
		data = ikcp_decode32u(data, &una);
		data = ikcp_decode32u(data, &len);
		
		// 提取完成后减去kcp数据头的长度
		size -= IKCP_OVERHEAD;
		
		// 判断是不是接收完成了
		if ((long)size < (long)len || (int)len < 0) return -2;

		if (cmd != IKCP_CMD_PUSH && cmd != IKCP_CMD_ACK &&
			cmd != IKCP_CMD_WASK && cmd != IKCP_CMD_WINS) 
			return -3;
		
		// 存储更新目前对方接收窗口的大小
		kcp->rmt_wnd = wnd;
		// 更新已经发送数据包
		ikcp_parse_una(kcp, una);
		// 刷新未确认的序号
		ikcp_shrink_buf(kcp);

		if (cmd == IKCP_CMD_ACK) {
			if (_itimediff(kcp->current, ts) >= 0) { // 比预期的时间更好接收到ACK信号
				// 更新往返之间rtt以及相关的值
				ikcp_update_ack(kcp, _itimediff(kcp->current, ts));
			}
			// 收到ack信号，将指定sn序号的包清理一下
			ikcp_parse_ack(kcp, sn);
			// 刷新未确认的最老序号
			ikcp_shrink_buf(kcp);
			if (flag == 0) { // 如果是首次接收到ack包
				flag = 1;
				maxack = sn;
				latest_ts = ts;
			}	else { // 如果不是首次接收到ack包
				if (_itimediff(sn, maxack) > 0) { // 如果接收到包的序号大于已经接收包的最大序号
				#ifndef IKCP_FASTACK_CONSERVE
					maxack = sn;
					latest_ts = ts;
				#else
					// 并切接收到的包往返时间大于最近一次记录的时间
					if (_itimediff(ts, latest_ts) > 0) {
						// 更新下相关的信息
						maxack = sn; 
						latest_ts = ts;
					}
				#endif
				}
			}

			// 记录日志
			if (ikcp_canlog(kcp, IKCP_LOG_IN_ACK)) {
				ikcp_log(kcp, IKCP_LOG_IN_ACK, 
					"input ack: sn=%lu rtt=%ld rto=%ld", (unsigned long)sn, 
					(long)_itimediff(kcp->current, ts),
					(long)kcp->rx_rto);
			}
		}
		else if (cmd == IKCP_CMD_PUSH) { // 这条应该是有数据要来了
			if (ikcp_canlog(kcp, IKCP_LOG_IN_DATA)) {
				ikcp_log(kcp, IKCP_LOG_IN_DATA, 
					"input psh: sn=%lu ts=%lu", (unsigned long)sn, (unsigned long)ts);
			}

			// 如果当前的接收窗口能够接收新的数据包
			if (_itimediff(sn, kcp->rcv_nxt + kcp->rcv_wnd) < 0) {
				ikcp_ack_push(kcp, sn, ts); // 先将接收确认ack放到发送缓冲区，然后再处理接收到的数据
				if (_itimediff(sn, kcp->rcv_nxt) >= 0) { // 这里就是简单的判断当前的sn序列号的包是否已经处理过了，tcp时序列流
					// 构建一个空间处理接收到的包
					seg = ikcp_segment_new(kcp, len);
					seg->conv = conv;
					seg->cmd = cmd;
					seg->frg = frg;
					seg->wnd = wnd;
					seg->ts = ts;
					seg->sn = sn;
					seg->una = una;
					seg->len = len;
					
					// 这里表示如果这个包携带数据，则数据也一起考呗寄来
					if (len > 0) {
						memcpy(seg->data, data, len);
					}

					ikcp_parse_data(kcp, seg);
				}
			}
		}
		else if (cmd == IKCP_CMD_WASK) {
			// ready to send back IKCP_CMD_WINS in ikcp_flush
			// tell remote my window size
			// 设置标识位，说明要更新
			kcp->probe |= IKCP_ASK_TELL;
			if (ikcp_canlog(kcp, IKCP_LOG_IN_PROBE)) {
				ikcp_log(kcp, IKCP_LOG_IN_PROBE, "input probe");
			}
		}
		else if (cmd == IKCP_CMD_WINS) {
			// do nothing
			if (ikcp_canlog(kcp, IKCP_LOG_IN_WINS)) {
				ikcp_log(kcp, IKCP_LOG_IN_WINS,
					"input wins: %lu", (unsigned long)(wnd));
			}
		}
		else {
			return -3;
		}

		data += len; // 根据处理的数据长度，将指针更新到对应的位置
		size -= len; // 更新待处理的数据长度
	}

	if (flag != 0) {
		// 标识至少能处理过一次ACK信号
		ikcp_parse_fastack(kcp, maxack, latest_ts);
	}

	// 这次处理对方的包之后，对方连续确认了我们发出的一部分数据，而且数量有前进
	// 可以试着把发送窗口放大一点
	if (_itimediff(kcp->snd_una, prev_una) > 0) {
		acked_segs = kcp->snd_una - prev_una; // 两者相减确认要发送的ack包数
		prior_in_flight = prev_nsnd_buf; // 获取对应prev_una发送缓冲区 时的发送缓冲区的成员数
		if (kcp->ccops && kcp->ccops->on_ack) { // 如果外部有设置监听则发送给外挂的拥塞算法处理
			kcp->ccops->on_ack(kcp, acked_segs, kcp->ackedlen, 
					prior_in_flight);
		}
		else {
			// 否则就用内置的拥塞算法处理
			if (kcp->cwnd < kcp->rmt_wnd) { // 对方的接收窗口余量大于你的接收窗口，可以尝试继续往上加
				IUINT32 mss = kcp->mss; 
				if (kcp->cwnd < kcp->ssthresh) { // 慢慢的尝试增加拥塞窗口的阈值
					kcp->cwnd++; // 仅+1
					kcp->incr += mss; // 仅加mss
				}	else { // 如果拥塞窗口的大小大于慢启动阈值
					if (kcp->incr < mss) kcp->incr = mss; // 累加器至少要有一个分片那么大。一方面是兜底，防止除数为 0，另一方面防止累加器太小导致后面加得太猛。
					kcp->incr += (mss * mss) / kcp->incr + (mss / 16); // 窗口越大，incr 越大，这个量越小。窗口大，每次确认给它涨的份额就小，这就是“避免太快加”的核心。mss / 16：一个很小的固定量。只靠前一项的话，窗口很大时涨得极慢甚至原地不动，加一点固定量保证它一直在前进。
					if ((kcp->cwnd + 1) * mss <= kcp->incr) { // 攒的字节数够到下一个分片了。
					#if 1
						kcp->cwnd = (kcp->incr + mss - 1) / ((mss > 0)? mss : 1); // 把字节数折算回分片数，向上取整。incr 不归零，剩下的零头留在累加器里继续攒。
					#else
						kcp->cwnd++;
					#endif
					}
				}

				// 不能超过指定的最大接收窗口大小
				if (kcp->cwnd > kcp->rmt_wnd) {
					kcp->cwnd = kcp->rmt_wnd;
					kcp->incr = kcp->rmt_wnd * mss;
				}
			}
		}
	}

	return 0;
}


//---------------------------------------------------------------------
// ikcp_encode_seg 这里貌似就是将要发松的数据通过强制类型转换字节提取放到缓冲区
//---------------------------------------------------------------------
static char *ikcp_encode_seg(char *ptr, const IKCPSEG *seg)
{
	ptr = ikcp_encode32u(ptr, seg->conv);
	ptr = ikcp_encode8u(ptr, (IUINT8)seg->cmd);
	ptr = ikcp_encode8u(ptr, (IUINT8)seg->frg);
	ptr = ikcp_encode16u(ptr, (IUINT16)seg->wnd);
	ptr = ikcp_encode32u(ptr, seg->ts);
	ptr = ikcp_encode32u(ptr, seg->sn);
	ptr = ikcp_encode32u(ptr, seg->una);
	ptr = ikcp_encode32u(ptr, seg->len);
	return ptr;
}

/**
 * 用来判断接收窗口还能有多少剩余位置
 */
static int ikcp_wnd_unused(const ikcpcb *kcp)
{
	if (kcp->nrcv_que < kcp->rcv_wnd) {
		return kcp->rcv_wnd - kcp->nrcv_que;
	}
	return 0;
}


//---------------------------------------------------------------------
// ikcp_flush
// ① 发累积的 ACK  →  ② 处理零窗口探测  →  ③ 发探测/告知包
// →  ④ 算发送窗口  →  ⑤ snd_queue 搬进 snd_buf  →  ⑥ 发送/重传数据
// →  ⑦ 根据结果调整拥塞窗口
//---------------------------------------------------------------------
void ikcp_flush(ikcpcb *kcp)
{
	IUINT32 current = kcp->current;
	char *buffer = kcp->buffer;
	char *ptr = buffer; // 写入游标：已用到哪了
	int count, size, i;
	IUINT32 resent, cwnd;
	IUINT32 rtomin;
	IUINT32 prior_cwnd;
	IUINT32 eff_cwnd, cur_inflight;
	IINT32 pacing_budget = -1;
	struct IQUEUEHEAD *p;
	int change = 0; // 本轮发生快速重传的次数（⑦用）
	int lost = 0; // 本轮是否发生超时重传（⑦用）
	IKCPSEG seg; // 栈上的"包头模板"（后面讲） todo

	// 'ikcp_update' hasn't been called yet. 
	// 如果不是通过 ikcp_update 调用 则直接返回，不执行
	// 主要是如果不通过 ikcp_update 调用，那么就会kcp内部的时间就会乱
	if (kcp->updated == 0) return;

	// 拥塞控制on_tick 让 CC 算法每轮心跳先更新自己的状态
	if (kcp->ccops && kcp->ccops->on_tick) {
		kcp->ccops->on_tick(kcp);
	}

	if (kcp->ccops && kcp->ccops->pacing_rate) {
		// pacing_rate 返回“本周期最多发多少字节”，存进 pacing_budget，后面⑥发数据时逐包扣减，超预算就停
		//防止拥塞窗口放开后瞬间突发一整窗。没装 CC 时 pacing_budget = -1 表示“无限制”。
		pacing_budget = (IINT32)kcp->ccops->pacing_rate(kcp);
	}

	prior_cwnd = kcp->cwnd;

	seg.conv = kcp->conv;
	seg.cmd = IKCP_CMD_ACK;
	seg.frg = 0;
	seg.wnd = ikcp_wnd_unused(kcp); // 我的接收窗口还剩多少空位
	seg.una = kcp->rcv_nxt; // 我已连续收到第几个包累积确认——“小于这个序号的包我全收齐了”。它也捎带在每个包上。哪怕单个 ACK 全丢了，只要后续任何一个包到达，对方就能靠 una 把已确认的分片全部清掉。这是对 ACK 丢失的冗余保险。
	seg.len = 0;
	seg.sn = 0;
	seg.ts = 0;

	// flush acknowledges
	// 将待发送的ack确认包全部发出去
	count = kcp->ackcount;
	for (i = 0; i < count; i++) {
		size = (int)(ptr - buffer); // 计算总共处理了多少字节数
		if (size + (int)IKCP_OVERHEAD > (int)kcp->mtu) {
			ikcp_output(kcp, buffer, size); // 把攒满的一批交给下层（UDP）
			ptr = buffer; // 游标归零，重新攒
		}
		// 这里是获取待发送包的序列号和时间
		ikcp_ack_get(kcp, i, &seg.sn, &seg.ts);
		// ikcp_encode_seg 是 KCP 的序列化函数：把一个分片结构体 IKCPSEG 的 8 个头部字段，按协议规定的固定顺序和宽度写进字节缓冲区（即 24 字节的 KCP 头），并返回写完后的新位置
		ptr = ikcp_encode_seg(ptr, &seg);
	}

	kcp->ackcount = 0;

	// probe window size (if remote window size equals zero)
	// 零窗口探测定时器：它回答一个生死攸关的问题——当对方窗口满、我被迫停发之后，怎么知道什么时候能重新发？ 答案：定期发一个 24 字节的探测包（WASK）去问，而且越问间隔越长（指数退避）
	// 对方发来的每一个包（不管 ACK/数据/探测）的头部都捎带它的接收窗口余量 wnd，收到时无条件更新：kcp->rmt_wnd = wnd
	if (kcp->rmt_wnd == 0) { // 这就表示对方的接收窗口满了
		if (kcp->probe_wait == 0) { // 0 表示“当前不在探测模式” 刚进入零窗口，启动探测模式
			kcp->probe_wait = IKCP_PROBE_INIT; // 开始进入探测模式，将探测的时间间隔设置为7s
			kcp->ts_probe = kcp->current + kcp->probe_wait; // 根据当前时刻设置下次探测的绝对时刻
			// 只定闹钟，本轮不发 WASK（没置 ASK_SEND）。刚被限流就立刻去问毫无意义——给对方 5 秒喘息时间。
		}	
		else {
			// 当前时刻大雨探测设置的启动时刻
			if (_itimediff(kcp->current, kcp->ts_probe) >= 0) { 
				// 兜底，间隔时间不能低于 IKCP_PROBE_INIT
				if (kcp->probe_wait < IKCP_PROBE_INIT) 
					kcp->probe_wait = IKCP_PROBE_INIT;
				kcp->probe_wait += kcp->probe_wait / 2; // 间隔时间逐渐增加，对方窗口满了，说明它已经消化不动；问得越勤只会给它添乱。但完全不问又会死锁。于是“越问越懒”——这就是指数退避，和 TCP 的 persistent timer（×2 退避到约 5 分钟）思想相同，KCP 只是更温和（×1.5、上限 2 分钟）。
				if (kcp->probe_wait > IKCP_PROBE_LIMIT) // 封顶探测间隔时长
					kcp->probe_wait = IKCP_PROBE_LIMIT;
				// 更新下次探测的时间
				kcp->ts_probe = kcp->current + kcp->probe_wait;
				kcp->probe |= IKCP_ASK_SEND; // 设置标志位，后面会根据这个标志位在本轮 flush 发一个 WASK
			}
		}
	}	else {
		// 如果收到的对方接收窗口不为0，说明对方可以接收
		// 那么将探测模式关闭
		// todo 具体在哪里发送探测包？
		kcp->ts_probe = 0;
		kcp->probe_wait = 0;
	}

	// flush window probing commands
	// 检测是否有开启探测模式，并且已经到达探测时间
	if (kcp->probe & IKCP_ASK_SEND) {
		// 发送探测包
		// 是不是所有要发送的包在 buffer中？
		// 是的，flush 发出去的一切都必须先序列化进 kcp->buffer，没有任何例外。 发送路径只有一条：
		seg.cmd = IKCP_CMD_WASK;
		size = (int)(ptr - buffer);
		if (size + (int)IKCP_OVERHEAD > (int)kcp->mtu) {
			ikcp_output(kcp, buffer, size);
			ptr = buffer;
		}
		// 这里就是将探测包放到buffer中
		// 探测包没有数据体，ikcp_encode_seg 写下的 24 字节头就是完整的包——写完它，这个 WINS/WASK 包就算“发出去了”（进了 buffer，等着批量冲刷）
		ptr = ikcp_encode_seg(ptr, &seg);
	}

	// flush window probing commands
	if (kcp->probe & IKCP_ASK_TELL) { // 要求"告知窗口"大小，才发
		seg.cmd = IKCP_CMD_WINS; // // ① 模板换脸：ACK → WINS，其余字段不动，对于wnd字段的信息，本身就维护在消息的头部中，所以没必要单独的维护设置，直接将现有的数据包发出去即可
		size = (int)(ptr - buffer); // // ② 当前批次已攒多少字节
		if (size + (int)IKCP_OVERHEAD > (int)kcp->mtu) { // ③ 再塞 24 字节头会超 MTU？
			ikcp_output(kcp, buffer, size); //  会 → 先把这一批发出去
			ptr = buffer; //    游标归零
		}
		ptr = ikcp_encode_seg(ptr, &seg); // ④ 把 24 字节 WINS 头追加进 buffer
	}

	kcp->probe = 0; // 将标识置零 

	// calculate window size
	cwnd = _imin_(kcp->snd_wnd, kcp->rmt_wnd); // 第一道：流控上限
	// 如果用户配置了自定义的拥塞控制算法或者nocwnd == 0：没有外挂 CC 的前提下，内置拥塞控制没被关掉
	// 那就将内部更新的拥塞控制的窗口大小和流动上限做比较谁更小就用谁
	if (kcp->ccops != NULL || kcp->nocwnd == 0) cwnd = _imin_(kcp->cwnd, cwnd);

	// move data from snd_queue to snd_buf
	// 发给它序号、装上重传定时器，从此纳入协议的发送管理。它是“应用数据 → 协议在途数据”的分界线
	// old_string 又出现了乱拼（已知的生成层风险），且 new_string 里混入了占位符——幸好没写入。改用小步多次追加（与 writing-cjk-longdocs 经验一致）
	while (_itimediff(kcp->snd_nxt, kcp->snd_una + cwnd) < 0) { // 如果还没达到拥塞窗口的大小限制，则继续增加要发送的数据
		IKCPSEG *newseg;
		if (iqueue_is_empty(&kcp->snd_queue)) break; // 如果没有待发送数据，则跳出循环

		// 从 kcp->snd_queue.next，将其转换为 IKCPSEG，从中取出 node
		// 取队列头部
		newseg = iqueue_entry(kcp->snd_queue.next, IKCPSEG, node);

		iqueue_del(&newseg->node); // 使用链表的删除数据的方式将取出的数据从队列中删除
		iqueue_add_tail(&newseg->node, &kcp->snd_buf); // 添加都发送缓冲区的队尾
		// 更新两个缓冲区的成员数量
		kcp->nsnd_que--;
		kcp->nsnd_buf++;
		
		// 更新下发送的头部信息，此时已经添加到了 snd_buf，通过指针直接修改
		newseg->conv = kcp->conv;
		newseg->cmd = IKCP_CMD_PUSH; // 数据分片 类型
		newseg->wnd = seg.wnd; // 从模板/现场捎带	流控信息 + 累积确认，每个包必带
		newseg->ts = current; // 发送时刻	对方 ACK 回传它 → 我方算 RTT
		newseg->sn = kcp->snd_nxt++; // 此处才分配序号	后自增：先用旧值再推进；序号按提升顺序严格递增
		newseg->una = kcp->rcv_nxt;
		newseg->resendts = current; // “立即到期”	配合⑥：首次发送走 xmit==0 分支，不需要等定时
		newseg->rto = kcp->rx_rto; // 当前 RTO 估计	首发时⑥还会再刷一次
		newseg->fastack = 0; // 被跳过次数 0	快速重传的计数器清零
		newseg->xmit = 0; // 发送次数 0	⑥据此识别“这是首发”
	}

	// check on_app_limited
	// 当出现“应用受限（app-limited）”状态时，通知外挂的 CC 算法。所谓应用受限，一句话：网络明明还能装得下更多数据，但应用没有数据可发了——瓶颈在应用，不在网络。
	if (kcp->ccops && kcp->ccops->on_app_limited) { // 外部有算法在监听
		if (iqueue_is_empty(&kcp->snd_queue)) {
			// 从发送窗口、对方的接收窗口、待发送缓冲区大小，三者最小值作为一个有效窗口值
			eff_cwnd = _imin_(kcp->snd_wnd, kcp->rmt_wnd);
			eff_cwnd = _imin_(kcp->cwnd, eff_cwnd);
			cur_inflight = kcp->nsnd_buf;
			if (cur_inflight < eff_cwnd) { // 这个就说明发送缓冲区的数据量不足以填满整个发送窗口，处于 能发而不发，因为应用没供给。这正是 app-limited 的定义
				kcp->ccops->on_app_limited(kcp, cur_inflight); 
			}
		}
	}

	// calculate resent
	resent = (kcp->fastresend > 0)? (IUINT32)kcp->fastresend : 0xffffffff;
	rtomin = (kcp->nodelay == 0)? (kcp->rx_rto >> 3) : 0;

	// flush data segments
	for (p = kcp->snd_buf.next; p != &kcp->snd_buf; p = p->next) {
		// 传入发送缓冲区的地址头，发送缓冲区实际的数据类型，获取数据类型的成员
		// 从缓冲区切出IKCPSEG，然后让指针移动到下一个地址
		IKCPSEG *segment = iqueue_entry(p, IKCPSEG, node);
		int needsend = 0; // 表示该包是否需要发送
		if (segment->xmit == 0) { // 表示该数据包之前没有发送过
			needsend = 1;
			segment->xmit++; // todo 在哪里判断使用？
			segment->rto = kcp->rx_rto; // 用最新的 RTO 估计刷新
			segment->resendts = current + segment->rto + rtomin; // 排重传定时，这个标识就是该包下一次重传的时间
		}
		else if (_itimediff(current, segment->resendts) >= 0) { // 进入 发过，重传定时器到点了
			needsend = 1;
			segment->xmit++; // 发送的次数更新
			kcp->xmit++;
			if (kcp->nodelay == 0) { // 启用延迟
				segment->rto += _imax_(segment->rto, (IUINT32)kcp->rx_rto); // 选取最大的延迟时间作为最新的重传时间，因为多次重传采用时间翻倍的策略
			}	else {
				// 如果不启用延迟，逐渐降低延迟时间或不改变延迟i时间
				IINT32 step = (kcp->nodelay < 2)? 
					((IINT32)(segment->rto)) : kcp->rx_rto;
				segment->rto += step / 2;
			}
			segment->resendts = current + segment->rto; // 更新最新的重传时间
			lost = 1; // 发生了重传，标识，准备重罚
		}
		else if (segment->fastack >= resent) { // 被后续 ACK“跳过”太多次
			if ((int)segment->xmit <= kcp->fastlimit || 
				kcp->fastlimit <= 0) { // 重传次数未超过上限
				needsend = 1; // 需要重传
				segment->xmit++; // 更新发送的次数
				segment->fastack = 0; // 跳过清零，重新激素和
				segment->resendts = current + segment->rto; // 设置下次重传的时间
				change++; // 快速重传，轻罚
			}
		}

		if (needsend) { // 如果需要重传，则进行重传
			int need;
			segment->ts = current;
			segment->wnd = seg.wnd;
			segment->una = kcp->rcv_nxt;
			
			// pacing 预算不足 → 整轮发送到此为止
			// 条件的本意不是“预算 ≤ 0 才停”，而是“剩余预算买不起下一个分片了”。关键在 pacing_budget < segment->len 这半句——只要剩余额度不足以支付下一个分片的完整长度，就得停，哪怕账上还剩着钱
			if (pacing_budget >= 0 && pacing_budget < (IINT32)segment->len) {
				break;
			}
			
			// 通过回调，(5) 通知 CC"这个包发出去了"
			if (kcp->ccops && kcp->ccops->on_pkt_sent) {
				kcp->ccops->on_pkt_sent(kcp, segment->sn, current,
						segment->len, kcp->nsnd_buf, segment->xmit);
			}

			size = (int)(ptr - buffer);
			need = IKCP_OVERHEAD + segment->len;
			
			// 攒批发送：老规矩，24字节头 + len 数据，装不下先冲一批
			if (size + need > (int)kcp->mtu) {
				ikcp_output(kcp, buffer, size);
				ptr = buffer;
			}

			ptr = ikcp_encode_seg(ptr, segment);

			if (segment->len > 0) {
				memcpy(ptr, segment->data, segment->len);
				ptr += segment->len; // 将指针头移动到下一个空位地址
			}
			
			// 扣减发送预算
			if (pacing_budget >= 0) {
				pacing_budget -= (IINT32)segment->len;
			}

			// todo 死链判定一个分片发了 dead_link（默认 20）次还没确认 → state = -1。它不停止任何发送，只是立一块墓碑——应用层该定期检查 kcp->state，发现 -1 就该放弃这条会话了。
			if (segment->xmit >= kcp->dead_link) {
				kcp->state = (IUINT32)-1;
			}
		}
	}

	// flash remaining segments
	// 判断是否还有残留的待发数据，进行发送
	size = (int)(ptr - buffer);
	if (size > 0) {
		ikcp_output(kcp, buffer, size);
	}

	// update ssthresh
	if (change) { // 发生过快速重传
		if (kcp->ccops && kcp->ccops->on_fast_retransmit) { //这条会话有没有装外挂的拥塞控制算法？这个算法有没有提供“快速重传”这个回调？ 两个都为真，才把本轮的快速重传事件交给算法处理，否则走 KCP 内置的那套
			kcp->ccops->on_fast_retransmit(kcp, (IUINT32)change, 
					kcp->nsnd_buf, prior_cwnd); // 将快速重传的信息交付给外部拥塞控制算法
		}
		else { // 如果没有外部拥塞控制算法，那么就启用内部拥塞控制算法
			// 这五行是内置拥塞控制对“本轮发生了快速重传”的回应：把发送目标减半，并让之后的发送直接进入缓慢增长阶段。它只在没装外挂算法（或算法没实现 on_fast_retransmit）时执行。
			IUINT32 inflight = kcp->snd_nxt - kcp->snd_una; // 在途分片数：已分配序号但还没被确认的分片个数，等于 snd_buf 的长度
			// 这里把它设为在途数的一半，意思是“刚才同时发了这么多，结果丢了包，网络大概撑不住这个量”。整数除法向下取整，所以再兜一个下限 2。
			kcp->ssthresh = inflight / 2;
			if (kcp->ssthresh < IKCP_THRESH_MIN)
				kcp->ssthresh = IKCP_THRESH_MIN;
			kcp->cwnd = kcp->ssthresh  + resent;// 新窗口比阈值略大一点。能走到这里说明快速重传确实触发了，所以 resent 的实际取值就是 fastresend
			kcp->incr = kcp->cwnd * kcp->mss; // incr 是把 cwnd 换算成字节后的值，拥塞避免的增长公式按字节在它上面累加。窗口改小后必须同步它，否则下一个确认到来时，公式会发现字节数已经远超新窗口，窗口立刻弹回原值
		}
	}
	// 内置拥塞控制对“本轮有分片重传超时”的回应：把慢启动阈值设成本轮开始时窗口的一半，再把窗口直接降到 1。
	if (lost) { // 结构和上面的快速重传分支相同：装了算法就交给 on_timeout，否则用大括号里的内置策略
		if (kcp->ccops && kcp->ccops->on_timeout) {
			kcp->ccops->on_timeout(kcp, prior_cwnd);
		}
		else {
			// 以本轮 flush 开始时的窗口 prior_cwnd 为基准减半，作为之后增长的上限，最低保留 2。
			kcp->ssthresh = prior_cwnd / 2;
			if (kcp->ssthresh < IKCP_THRESH_MIN)
				kcp->ssthresh = IKCP_THRESH_MIN;
			// 窗口降到 1 个分片，incr 同步成 1 个分片的字节数
			kcp->cwnd = 1;
			kcp->incr = kcp->mss;
		}
	}
	
	// 保证窗口至少有1，否则会导致无法接收
	if (kcp->cwnd < 1) {
		kcp->cwnd = 1;
		kcp->incr = kcp->mss;
	}
}


//---------------------------------------------------------------------
// update state (call it repeatedly, every 10ms-100ms), or you can ask
// ikcp_check when to call it again (if no ikcp_input/_send calls occur).
// 'current' - current timestamp in milliseconds. ikcp.c 协议内部禁止任何系统调用，不能自己开定时器、不能自己看时钟。所以时间必须由外部喂进来——调用方每隔一段时间（注释建议 10ms~100ms）调用
// 拿到“现在几点”之后，替 KCP 完成“定时器”该做的工作。你甚至可以把它理解成：KCP 把操作系统定时器的活儿外包给了调用者，ikcp_update 是交接窗口
//---------------------------------------------------------------------
void ikcp_update(ikcpcb *kcp, IUINT32 current)
{
	IINT32 slap;

	kcp->current = current; // 记录当前时间

	if (kcp->updated == 0) {
		// 首次调用时把 ts_flush（“下次该 flush 的时刻”）设为现在。这样 slap 算出来是 0，第一次调用就会立即触发一次 flush——会话从第一刻起就是活跃的。
		kcp->updated = 1; // 标志还有个配套检查在 ikcp_flush 开头（ikcp.c:996）：没被 update 过就拒绝 flush。两道保险，防止跳过 update 直接 flush 的错误用法。
		kcp->ts_flush = kcp->current;
	}

	// 首次调用时把 ts_flush（“下次该 flush 的时刻”）设为现在。这样 slap 算出来是 0，第一次调用就会立即触发一次 flush——会话从第一刻起就是活跃的。
	// slap = current - ts_flush，即当前时间比预定 flush 时刻晚了多少：

	// 	slap >= 0：到点（或已经晚了），该干活；
	// 	slap < 0：还没到点，还差 -slap 毫秒。
	slap = _itimediff(kcp->current, kcp->ts_flush);

	// 算“迟到了多久”
	// 时钟跳变防护（±10 秒）
	/*
	如果当前时间和预定时刻的偏差超过 ±10 秒，说明发生了异常：进程被挂起（笔记本合盖、断点调试）、或者时钟本身跳了（回忆 test.h 的 iclock 基于 gettimeofday，是墙钟，NTP 校时能让它往回跳）。

	这时不做任何“补课”，直接把基准重置为现在。为什么必须防护：

	时钟往回跳 30 秒 → slap 是大负数 → 接下来 30 秒内永远 slap < 0 → flush 一次都不跑，协议“假死”；
	时钟往前跳很多 → 状态混乱。
	重置后 slap = 0，立刻恢复心跳。这是一个典型的防御式编程：调度器必须假设外部时间不可信。
	*/
	if (slap >= 10000 || slap < -10000) {
		kcp->ts_flush = kcp->current;
		slap = 0;
	}

	// 到点就 flush + 重新排程
	if (slap >= 0) {
		/*
		排程语句一：ts_flush += interval（正常情况）
		下一次 flush 时刻 = 原定时刻 + interval，而不是“现在 + interval”。这两者有微妙但重要的区别：

		+= interval（固定节拍）：flush 时刻锚定在 1000, 1100, 1200… 这样均匀的格子上。就算某次实际执行晚了 8ms（比如 1108 才跑），下次仍然定在 1200。偶尔的抖动不会累积成系统性的漂移。
		= current + interval（每次顺延）：每次执行晚了多久，下次就被推后多久，误差会不断累积，长期平均周期 > interval。
		*/
		kcp->ts_flush += kcp->interval;
		if (_itimediff(kcp->current, kcp->ts_flush) >= 0) {
			/*
			如果 += interval 之后发现 ts_flush 还是 ≤ 现在（说明我们已经落后了不止一个周期——比如进程卡了 300ms 而 interval 只有 10ms），继续追旧格子没有意义（追也追不上，还会造成连环立即 flush）。这时干脆放弃旧日程，从现在重新开始。
			*/
			kcp->ts_flush = kcp->current + kcp->interval;
		}
		// update 只是闹钟，flush 才是起床后的事：发累积的 ACK、发窗口探测包、按拥塞窗口把 snd_queue 搬进 snd_buf、发送/重传数据分片、更新 ssthresh/cwnd。
		ikcp_flush(kcp);
	}
}


//---------------------------------------------------------------------
// Determines when you should invoke ikcp_update next:
// returns the timestamp (in milliseconds) at which you should call
// ikcp_update, assuming no ikcp_input/_send calls occur in between.
// You can call ikcp_update at that time instead of calling it repeatedly.
// Important for reducing unnecessary ikcp_update invocations. Use it to
// schedule ikcp_update (e.g., implementing an epoll-like mechanism,
// or optimizing ikcp_update when handling massive kcp connections).
//---------------------------------------------------------------------
IUINT32 ikcp_check(const ikcpcb *kcp, IUINT32 current)
{
	IUINT32 ts_flush = kcp->ts_flush;
	IINT32 tm_flush = 0x7fffffff;
	IINT32 tm_packet = 0x7fffffff;
	IUINT32 minimal = 0;
	struct IQUEUEHEAD *p;

	if (kcp->updated == 0) {
		return current;
	}

	if (_itimediff(current, ts_flush) >= 10000 ||
		_itimediff(current, ts_flush) < -10000) {
		ts_flush = current;
	}

	if (_itimediff(current, ts_flush) >= 0) {
		return current;
	}

	tm_flush = _itimediff(ts_flush, current);

	for (p = kcp->snd_buf.next; p != &kcp->snd_buf; p = p->next) {
		const IKCPSEG *seg = iqueue_entry(p, const IKCPSEG, node);
		IINT32 diff = _itimediff(seg->resendts, current);
		if (diff <= 0) {
			return current;
		}
		if (diff < tm_packet) tm_packet = diff;
	}

	minimal = (IUINT32)(tm_packet < tm_flush ? tm_packet : tm_flush);
	if (minimal >= kcp->interval) minimal = kcp->interval;

	return current + minimal;
}



int ikcp_setmtu(ikcpcb *kcp, int mtu)
{
	char *buffer;
	if (mtu < 50 || mtu < (int)IKCP_OVERHEAD) 
		return -1;
	buffer = (char*)ikcp_malloc((mtu + IKCP_OVERHEAD) * 3);
	if (buffer == NULL) 
		return -2;
	kcp->mtu = mtu;
	kcp->mss = kcp->mtu - IKCP_OVERHEAD;
	ikcp_free(kcp->buffer);
	kcp->buffer = buffer;
	return 0;
}

int ikcp_interval(ikcpcb *kcp, int interval)
{
	if (interval > 5000) interval = 5000;
	else if (interval < 10) interval = 10;
	kcp->interval = interval;
	return 0;
}

int ikcp_nodelay(ikcpcb *kcp, int nodelay, int interval, int resend, int nc)
{
	if (nodelay >= 0) {
		kcp->nodelay = nodelay; // todo 这是什么
		// todo 这是在做什么
		if (nodelay) {
			kcp->rx_minrto = IKCP_RTO_NDL;	
		}	
		else {
			kcp->rx_minrto = IKCP_RTO_MIN;
		}
	}

	// todo 后面看这里
	if (interval >= 0) {
		if (interval > 5000) interval = 5000;
		else if (interval < 10) interval = 10;
		kcp->interval = interval;
	}
	if (resend >= 0) {
		kcp->fastresend = resend;
	}
	if (nc >= 0) {
		kcp->nocwnd = nc;
	}
	return 0;
}

/**
 * 设置收发窗口的大小 todo 这里的大小指的是什么？
 * 同时接收窗口无法无限制设置，最大只能是 IKCP_WND_RCV
 */
int ikcp_wndsize(ikcpcb *kcp, int sndwnd, int rcvwnd)
{
	if (kcp) {
		if (sndwnd > 0) {
			kcp->snd_wnd = sndwnd;
		}
		if (rcvwnd > 0) {   // must >= max fragment size
			kcp->rcv_wnd = _imax_(rcvwnd, IKCP_WND_RCV);
		}
	}
	return 0;
}

int ikcp_waitsnd(const ikcpcb *kcp)
{
	return kcp->nsnd_buf + kcp->nsnd_que;
}


// read conv
IUINT32 ikcp_getconv(const void *ptr)
{
	IUINT32 conv;
	ikcp_decode32u((const char*)ptr, &conv);
	return conv;
}


//---------------------------------------------------------------------
// install congestion control
//---------------------------------------------------------------------
int ikcp_setcc(ikcpcb *kcp, const struct IKCPOPS *ops)
{
	assert(kcp);
	if (kcp->ccops && kcp->ccops->release) {
		kcp->ccops->release(kcp);
	}
	kcp->congest = NULL;
	kcp->ccops = ops;
	if (ops) {
		if (ops->init) {
			if (ops->init(kcp) < 0) {
				kcp->ccops = NULL;
				kcp->congest = NULL;
				if (kcp->cwnd < 1) kcp->cwnd = 1;
				kcp->incr = kcp->cwnd * kcp->mss;
				return -1;
			}
		}
	}
	else {
		if (kcp->cwnd < 1) kcp->cwnd = 1;
		kcp->incr = kcp->cwnd * kcp->mss;
		if (kcp->incr < kcp->mss) kcp->incr = kcp->mss;
	}
	return 0;
}



