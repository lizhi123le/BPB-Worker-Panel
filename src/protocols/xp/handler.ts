import { createSignatureGate, envNumber, safeErrorMessage, createSessionWatchdog, WATCHDOG_INTERVAL_MS, type SessionWatchdog } from '@common';
import { logger, writeBackendLog, type ScopedLogFn } from '@logger';
import {
    envConnectionLimit,
    handleTCPOutBound,
    runWsCleanupHooks,
    safeCloseTcpSocket,
    WS_READY_STATE_OPEN
} from '@protocols/websocket/common';
import {
    buildWsLocal204Response,
    handleUDPOutBound,
    isSpeedTestSite,
    parseVlHeader,
    probePrivacyPadding,
    type PrivacyProbe
} from '@protocols/websocket/unified';

/**
 * XHTTP 入站（HTTP POST / stream-one）。
 *
 * 语义上它是「把 WS 那条双向连接换成一次 HTTP POST 的双向流」：request body 是上行、
 * response body 是下行，首包仍是 VLESS 头（cmd=1 TCP / cmd=2 UDP-DNS）。
 * 出站策略（反代池 / 官方直连池 / 上游代理 / NAT64 / 回退阶梯）**完全复用** WS 的实现
 * （handleTCPOutBound + remoteSocketToWS），而不是另写一套：两条入站若各有一份决策逻辑，
 * 用户改一次面板设置就会得到两种不同的出口行为，且回退阶梯的细节差异极难被发现。
 *
 * 实现手法：造一个「假 WebSocket」（只实现 send / close / readyState），交给
 * handleTCPOutBound；它内部所有 `webSocket.send()` 都变成往 response 的 ReadableStream
 * 里 enqueue，`webSocket.close()` 变成关闭 response body。于是下行管道（含 VL 响应头前置、
 * 批量发送、socket.closed 时关连接）与 WS 逐字同源。
 *
 * 与 cfnew 的差异（刻意为之，见 unified.ts:85-95 的既有裁决）：
 *  - 不校验、也不回写 UUID 派生的填充头：回写会把 UUID 的 12 个 hex 泄露给未认证调用方，
 *    长度校验则会变成 UUID 校验 oracle；本实现只做 0xED7F 填充剥离（复用 WS 的跨帧状态机）。
 *  - Content-Type 用 application/octet-stream，不用参考压缩版里的 application/grpc（历史值）。
 */

/** 并发上限默认值：按业主指定取 66（参考实现是 32）。超出直接 429，避免单个 isolate 被大量长连接抽干 */
const XP_MAX_CONNECTIONS_DEFAULT = 66;
/** 首包（VLESS 头）安全上限：合法头最长约 1+16+1+255+1+2+1+255 ≈ 532 字节，8KB 只用来兜畸形/恶意包 */
const XP_HEADER_LIMIT = 8 * 1024;
/** 首包到达超时：客户端只建连接不发头时，不能让配额被无限占用（DoSing 本 isolate 的并发槽位，默认 128） */
const XP_HEADER_TIMEOUT_MS = 30_000;
/**
 * 空闲超时默认值（秒）：两个方向都无数据即主动断开（按业主指定取 39s；参考实现也是 39s）。
 * env `XP_IDLE_TIMEOUT_S` 可覆盖，**显式 0 = 关闭空闲断流**（长暂停/长缓冲的播放器需要）。
 */
const XP_IDLE_TIMEOUT_S_DEFAULT = 39;
/**
 * 下行排队上限默认值（MB）：**兜底那一层**，不是主防线。
 *
 * 背压开启（默认）时，队列在 {@link XP_BACKPRESSURE_WINDOW_KB_DEFAULT} 附近就被拦住了，
 * 正常情况下压根涨不到这里；这条闸的实战位置是「背压被显式关掉」的部署
 * （`XP_DOWNLINK_BACKPRESSURE=0`），以及背压自身的兜底 —— send() 的返回值本来就可能
 * 没人 await（合批器那条同步 flush 就是这种调用方）。宁可断一个慢客户端，
 * 也不让 isolate 内存被拖爆。
 * env `XP_MAX_QUEUED_MB` 可覆盖，**显式 0 = 关闭该保护**。
 */
const XP_MAX_QUEUED_MB_DEFAULT = 8;
/**
 * 积压容忍窗口默认值（秒）：**先限速、后断流**。
 * 下行已经过 WS 侧同一个令牌桶（WS_DOWNLINK_BPS）限速，所以"客户端比上限慢"时队列仍会涨。
 * 旧行为是一越过上限立刻 terminate（短时抖动也断）；现在要求**持续超限**超过这个窗口才断。
 * 按业主指定取 1s（只吸收同一秒级别的抖动，不做长窗口容忍 —— 实测 12s 效果不佳）。
 * 注意：背压（`XP_DOWNLINK_BACKPRESSURE`）开启时队列根本涨不到上限，这个窗口只在
 * 背压被关掉（或不走背压的调用方，如合批器的同步 flush）时才真正参与决策。
 * env `XP_QUEUE_GRACE_S` 覆盖，0 = 立即断（旧行为）。
 */
const XP_QUEUE_GRACE_S_DEFAULT = 1;
/** 下行流的排队策略上限：desiredSize 按字节计，send() 用它判断积压。
 *  背压开启时这个值被 `XP_DOWNLINK_BACKPRESSURE` 的窗口取代（见下），它退化成关闭态的默认值。 */
const XP_STREAM_HIGH_WATER = 64 * 1024;

/**
 * ===== 下行背压（env `XP_DOWNLINK_BACKPRESSURE`，**默认开启**）=====
 *
 * 为什么 XHTTP 能这么做而 WS 不能：WS 的 `send()` 返回 `void`、`WebSocket` 没有
 * `bufferedAmount`，「客户端还收得动吗」这个信号在 WS 侧根本不存在，只能用一个
 * 猜测出来的速率上限（`WS_DOWNLINK_BPS`）当替代品。XHTTP 的响应体是本 isolate 里的
 * `ReadableStream` —— `desiredSize` 就是那个缺失的信号，`pull()` 就是「客户端读走了一部分」
 * 的通知。所以这里不需要猜：客户端读多快，后端 socket 就被读多快。
 *
 * 交付顺序刻意是「**先 enqueue、再等**」：
 *   - enqueue 必须同步完成，否则合批器 flush 里那条不被 await 的 `send()` 会和主循环的
 *     大块直发**交错**，字节顺序直接颠倒（这是数据损坏，不是性能问题）；
 *   - 等待通过**返回值**表达 —— `remoteSocketToWS` 的 `sendAndWaitIfPossible` 会 await 它
 *     （common.ts），于是「谁在等」自然落到下行泵的下一次 `read()` 上：不读，后端 socket
 *     就不再收，TCP 窗口关上，背压一路回到源站。
 *
 * 三条硬约束（改动前务必读懂）：
 *   ① `pull()` **必须返回一个未决 Promise**。返回 `undefined` 或已决 Promise 时，规范里的
 *      `CallPullIfNeeded` 会因为 `desiredSize > 0` 反复重入 pull —— 一个纯微任务自旋，
 *      直接把 CPU 打满（这正是本功能要省的东西）。
 *   ② 每次 enqueue 之后必须**放开**上一轮 pull（见 releasePull）。不放开，运行时永远不会
 *      再向我们要数据；一旦用户把队列读空，两边互等 —— 死锁到空闲看门狗来收尸。
 *   ③ pull 迟迟不来时**不能**提前放开（理由见 `XP_DRAIN_STALL_LOG_MS`）：活性交给空闲看门狗。
 *
 * 窗口（= 响应流的 highWaterMark）默认 {@link XP_BACKPRESSURE_WINDOW_KB_DEFAULT}：
 * 它同时是「允许积压多少」和「窗口多大」。太小会退化成停等式传输（每块都要等一次客户端的
 * 读取事件），太大就回到「队列涨到内存出事」。1024KiB 相对 `XP_MAX_QUEUED_MB`（8MB）那条
 * 断流线仍有 8 倍余量，又足够吸收客户端侧几十毫秒的抖动。
 */
const XP_BACKPRESSURE_WINDOW_KB_DEFAULT = 1024;
/** 窗口钳制区间（KiB）：下界 64 与旧 highWaterMark 相同（不能小于一个读块），上界只作笔误护栏 */
const XP_BACKPRESSURE_WINDOW_KB_MIN = 64;
const XP_BACKPRESSURE_WINDOW_KB_MAX = 4096;
/**
 * 卡住多久打一行诊断（毫秒）。
 *
 * **只诊断，不放开**：客户端缓冲满（TCP 层背压）与「运行时没给 pull 信号」在这里
 * 无法区分，而「提前放开」会把正常的缓冲暂停变成「积压涨到上限再断流」的回归。
 * 唯一的活性兜底是空闲看门狗（`XP_IDLE_TIMEOUT_S`）：卡住时两个方向都不再 touch()，
 * 到点会干净收口，客户端重连。该看门狗默认**开启**（`XP_IDLE_TIMEOUT_S_DEFAULT = 39`）；
 * 设 `XP_IDLE_TIMEOUT_S=0` 关掉它，则「一直等」就是本功能本身的行为（客户端恢复读取即恢复传输，没人来收尸）。
 */
const XP_DRAIN_STALL_LOG_MS = 3000;

/** 「生效值只在变化时打一行」的闸门（与 WS 侧连接上限共用同一实现） */
const backpressureGate = createSignatureGate();

/**
 * 解析 env `XP_DOWNLINK_BACKPRESSURE`，返回**窗口字节数**，0 = 关闭（回到旧行为）。
 *
 * 数值语义一律交给 `envNumber`（全仓唯一实现），本函数只补它不做的两件事：
 *   - **默认开启，显式 0 = 关闭**：默认值是 1024KiB 而不是 0，所以「未设」与「显式 0」必须
 *     分开（`zeroMeansOff`）—— 这是本仓所有旋钮的统一语法（`WS_DOWNLINK_BPS=0`、
 *     `XP_MAX_QUEUED_MB=0` 同款），不另造一套词表；
 *   - 钳制 + 越界告警：窗口 × 并发上限就是 isolate 的最坏内存。默认 1024KiB ×
 *     `XP_MAX_CONNECTIONS` 66 = 66MiB，低于 isolate 的 128MB 上限 —— 即使 66 条同时
 *     顶满窗口也仍有余量；但再调大窗口或并发数时必须重新算这个乘积。
 * 未设 / 非数字 / 负数 → 默认窗口（fail-closed：写错了不能静默变成「关闭保护」）。
 */
function downlinkBackpressureWindowBytes(): number {
    const kb = Math.floor(envNumber('XP_DOWNLINK_BACKPRESSURE', XP_BACKPRESSURE_WINDOW_KB_DEFAULT, true));
    if (kb <= 0) return 0;                      // 显式 0：关闭
    const clamped = Math.min(XP_BACKPRESSURE_WINDOW_KB_MAX, Math.max(XP_BACKPRESSURE_WINDOW_KB_MIN, kb));
    if (clamped !== kb && backpressureGate.isNew(String(kb))) {
        logger.warn(`[xp] XP_DOWNLINK_BACKPRESSURE=${kb}KiB 超出 ${XP_BACKPRESSURE_WINDOW_KB_MIN}~${XP_BACKPRESSURE_WINDOW_KB_MAX}KiB 安全范围，按 ${clamped}KiB 处理`);
    }
    return clamped * 1024;
}

const XP_RESPONSE_HEADERS = {
    'X-Accel-Buffering': 'no',
    'Cache-Control': 'no-store',
    'Content-Type': 'application/octet-stream'
};

/** 模块级并发计数：与参考实现一样按 isolate 统计（不是全局配额，跨 isolate 无法共享） */
let activeXpConnections = 0;

/** VLESS 头解析成功后需要的字段（用于跨 chunk 累积判据，不重复实现一份协议解析） */
interface ParsedVlessHeader {
    addressRemote: string;
    portRemote: number;
    rawDataIndex: number;
    isUDP: boolean;
}

/**
 * 计算「要完整解析这个 VLESS 头，当前还至少需要多少字节」。
 * 返回 -1 表示已能确定是非法头（地址类型不在 1/2/3 内），不必再等更多字节。
 *
 * 为什么需要它：request body 的 chunk 边界与 VLESS 头边界无关，头可能被拆到多个 chunk；
 * 直接调 parseVlHeader 会把「还没收全」误判成「非法头 → 400」。
 * 这里只做「长度拼图」，协议字段的合法性仍完全交给 parseVlHeader 判定。
 */
function requiredVlHeaderLength(bytes: Uint8Array): number {
    // version(1) + uuid(16) + addonLen(1) 都不够时，只能先按协议最小头长度等
    if (bytes.byteLength < 18) return 24;

    const optLength = bytes[17];
    const commandIndex = 18 + optLength;
    const portIndex = commandIndex + 1;
    const addressIndex = portIndex + 2;
    if (bytes.byteLength < addressIndex + 1) return Math.max(24, addressIndex + 1);

    const addressType = bytes[addressIndex];
    if (addressType === 1) return Math.max(24, addressIndex + 5);
    if (addressType === 3) return Math.max(24, addressIndex + 17);
    if (addressType === 2) {
        if (bytes.byteLength < addressIndex + 2) return Math.max(24, addressIndex + 2);
        return Math.max(24, addressIndex + 2 + bytes[addressIndex + 1]);
    }
    return -1;
}

/** 把流读到的 chunk 规整成「byteOffset=0 且 buffer 长度精确」的 ArrayBuffer，
 *  这样后续累积/解析拿到的偏移语义就是数组下标，不会踩到宿主给的分片视图 */
function toExactArrayBuffer(value: Uint8Array): ArrayBuffer {
    if (value.byteOffset === 0 && value.byteLength === value.buffer.byteLength) {
        return value.buffer as ArrayBuffer;
    }
    return value.slice().buffer;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(a.byteLength + b.byteLength);
    out.set(a, 0);
    out.set(b, a.byteLength);
    return out;
}

/**
 * B-17：从缓冲里切出所有**完整**的 `[2B len][payload]` 帧逐一交给 emit，返回没凑够的残片
 * （半帧、或只有一个字节的长度前缀）。返回的残片可能是原缓冲的引用（未切出任何帧时零拷贝）。
 *
 * 为什么帧长含前缀本身：VLESS UDP 的长度字段只计 payload，帧的物理长度是 len + 2；
 * 这样 `[lenHi][lenLo]` 与后续 payload 一起被写进 DNS 上游，不用再做一次拼装。
 */
async function drainUdpFrames(
    buffer: Uint8Array,
    emit: (frame: ArrayBuffer) => Promise<void>
): Promise<Uint8Array> {
    let offset = 0;
    while (offset + 2 <= buffer.byteLength) {
        const frameLength = ((buffer[offset] << 8) | buffer[offset + 1]) + 2;
        if (offset + frameLength > buffer.byteLength) break;   // 半帧：等下一块
        // slice 得到独立副本：emit 会持有它到写完，不能引用下一次拼接会替换掉的缓冲
        await emit(buffer.slice(offset, offset + frameLength).buffer as ArrayBuffer);
        offset += frameLength;
    }
    return offset ? buffer.slice(offset) : buffer;
}

function badRequest(): Response {
    return new Response('Bad Request', { status: 400 });
}

/**
 * 每请求解析一次的生效阈值（env 可调；非法值回退默认，显式 0 按各自语义处理）。
 *
 * 注意 env **前缀是 `XP_`** 而不是 `XP_`：环境变量名会原样出现在面板/部署文档上，
 * 不该把传输名写进部署面。内部常量仍叫 `XP_*_DEFAULT`（代码标识符会被混淆器改名，
 * 不需要跟着改）。**不要"顺手改回" XP_ 前缀 —— 对外约定的名字一旦发布就不能再变。**
 */
function xpLimits(): {
    maxConnections: number;
    idleTimeoutMs: number;
    maxQueuedBytes: number;
    graceMs: number;
    /** 下行背压窗口（字节）：0 = 关闭（回到「只按积压断流」的旧行为） */
    backpressureBytes: number;
} {
    const { value: maxConnections } = envConnectionLimit('XP_MAX_CONNECTIONS', XP_MAX_CONNECTIONS_DEFAULT);
    const idleTimeoutSec = envNumber('XP_IDLE_TIMEOUT_S', XP_IDLE_TIMEOUT_S_DEFAULT, true);
    const queuedMb = envNumber('XP_MAX_QUEUED_MB', XP_MAX_QUEUED_MB_DEFAULT, true);
    const graceSec = envNumber('XP_QUEUE_GRACE_S', XP_QUEUE_GRACE_S_DEFAULT, true);
    return {
        maxConnections,
        idleTimeoutMs: idleTimeoutSec > 0 ? Math.floor(idleTimeoutSec * 1000) : 0,
        maxQueuedBytes: queuedMb > 0 ? Math.floor(queuedMb * 1024 * 1024) : 0,
        graceMs: Math.floor(graceSec * 1000),
        backpressureBytes: downlinkBackpressureWindowBytes()
    };
}

/**
 * XHTTP 入站唯一入口。
 *
 * 前置条件（由 worker.ts 保证，勿在此重复推导）：
 *   init() → initHttp() → 路径白名单 → initWs(env) → setSettings() → prepareWsRuntimeConfig()
 * 已执行，因此 globalThis.globalConfig / settings / wsConfig 都是本次请求的最新值。
 */
export async function handleXp(request: Request, _env: Env): Promise<Response> {
    const limits = xpLimits();
    if (activeXpConnections >= limits.maxConnections) {
        logger.warn(`[xp] 已达并发上限 ${limits.maxConnections} 条，拒绝新连接`);
        return new Response('Too many connections', { status: 429 });
    }

    activeXpConnections++;
    // 配额释放必须幂等：成功/失败/客户端断开/空闲超时都可能触发，重复释放会把别人的额度扣掉
    let released = false;
    const release = () => {
        if (released) return;
        released = true;
        activeXpConnections = Math.max(0, activeXpConnections - 1);
    };

    const log: ScopedLogFn = (info, event, level = 'info') => {
        writeBackendLog(level, `[xp] ${info}`, event || '');
    };
    const logDebug = (info: string, event?: string) => log(info, event, 'debug');
    const logWarn = (info: string, event?: string) => log(info, event, 'warning');
    const logError = (info: string, event?: string) => log(info, event, 'error');

    let terminated = false;
    let watchdog: SessionWatchdog | null = null;
    let controllerRef: ReadableStreamDefaultController<Uint8Array> | null = null;
    let uplinkReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let uplinkWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
    let uplinkWriterSocket: Socket | null = null;
    const remoteSocketRef: { value: Socket | null } = { value: null };
    let readyState: number = WS_READY_STATE_OPEN;
    /** 下行积压首次越过上限的时刻（0 = 当前未超限）；配合 graceMs 实现"持续超限才断" */
    let overflowSince = 0;

    /** 记活动：看门狗未装（XP_IDLE_TIMEOUT_S=0）时是 no-op */
    const touch = () => { watchdog?.touch(); };

    // ===== 下行背压状态（策略与不变式见文件头的 XP_BACKPRESSURE 注释块）=====
    /** 当前这轮 pull：promise 交给运行时，release 由 releasePull 调用。
     *  两者是同一状态的两面，合成一个对象 —— 分成两个变量就得手工保持同步。 */
    let pendingPull: { promise: Promise<void>; release: () => void } | null = null;
    /** 被背压拦住、正在等「运行时下次 pull」的发送者（下行泵 + 合批器同步 flush，至多两条） */
    const drainWaiters = new Set<() => void>();
    /** 「卡住」诊断只打一行，避免一个慢连接刷屏 */
    let drainStallLogged = false;

    /** 放行全部等待者（pull 到达 = 队列回到水位以下；连接收口 = 让泵链路退出） */
    function wakeDrainWaiters(): void {
        if (!drainWaiters.size) return;
        // 先复制再回调：finish 会从集合里删自己，边遍历边删虽然合法但阅读成本更高
        for (const wake of [...drainWaiters]) wake();
    }

    /** 取当前这轮 pull 的 Promise（没有就新建）。规范保证同一时刻只有一轮 pull 在飞，
     *  所以不会覆盖掉一个还没放开的句柄。 */
    function takePull(): Promise<void> {
        if (pendingPull) return pendingPull.promise;
        let release!: () => void;
        const promise = new Promise<void>((resolve) => { release = resolve; });
        pendingPull = { promise, release };
        return promise;
    }

    /** 放开当前这轮 pull：告诉运行时「可以再向我要一次数据了」。
     *  不放开就会出现约束 ② 的互等死锁（队列被读空，但运行时永远停在上一轮 pull 上）。 */
    function releasePull(): void {
        if (!pendingPull) return;
        const pull = pendingPull;
        pendingPull = null;
        pull.release();
    }

    /** 等一次 pull（= 客户端读走了一部分）。终止时由 terminate() 统一放行。
     *  下面那条定时器**只打诊断、不放行**，理由见 {@link XP_DRAIN_STALL_LOG_MS}。 */
    function waitForDrain(): Promise<void> {
        return new Promise<void>((resolve) => {
            let settled = false;
            const finish = () => {
                if (settled) return;
                settled = true;
                drainWaiters.delete(finish);
                resolve();
            };
            drainWaiters.add(finish);
            const timer = setTimeout(() => {
                if (drainStallLogged) return;
                drainStallLogged = true;
                logWarn(`downlink backpressure: no pull for ${XP_DRAIN_STALL_LOG_MS}ms (client buffering or no pull signal), still waiting`);
            }, XP_DRAIN_STALL_LOG_MS);
            // 测试桩（Node）里要能正常退出：一个挂住的等待不该把进程拖住；workerd 里是 no-op
            (timer as unknown as { unref?: () => void })?.unref?.();
        });
    }

    /** 统一的收口：关 socket、关下行流、跑连接级清理钩子（UDP 的 DNS socket）、释放配额。
     *  所有退出路径都必须走到这里 —— 参考实现曾因建连失败漏释放配额，32 次失败后该路径恒 429。 */
    function terminate(): void {
        if (terminated) return;
        terminated = true;
        if (watchdog) {
            watchdog.stop();
            watchdog = null;
        }
        if (uplinkReader) {
            // 客户端断开/超时后让挂在 read() 上的上行泵立即退出。
            // 不同运行时对「取消挂起的 read()」表现不同：可能返回 done，也可能以取消错误结束。
            // 后者是本侧收口/客户端断开的回声，上行泵按 teardown 只记 debug，不当成服务端错误。
            try { void uplinkReader.cancel().catch(() => { /* 流可能已关闭 */ }); } catch { /* ignore */ }
        }
        if (uplinkWriter) {
            try { uplinkWriter.releaseLock(); } catch { /* 有未决写时释放会抛，socket 即将关闭 */ }
            uplinkWriter = null;
            uplinkWriterSocket = null;
        }
        safeCloseTcpSocket(remoteSocketRef.value);
        remoteSocketRef.value = null;
        try { controllerRef?.close(); } catch { /* 已经 close/errored */ }
        controllerRef = null;
        // 3 = WebSocket.CLOSED：safeCloseWebSocket 只在 OPEN/CLOSING 时才再调 close()，这里先落终态防递归
        readyState = 3;
        // handleUDPOutBound 把 DNS socket 的清理登记进了 WS teardown 钩子表；
        // XHTTP 没有真正的 WS 事件，必须手动排空，否则 UDP-DNS 复用连接会半开残留。
        runWsCleanupHooks(fakeWebSocket as unknown as WebSocket);
        // 被背压拦住的发送者也要放行，否则下行泵会永远停在那个 await 上（幂等，收口路径可能重入）
        wakeDrainWaiters();
        release();
    }

    // 假 WebSocket：handleTCPOutBound / handleUDPOutBound 只用到这三个成员。
    // 用 unknown 双重断言交给 WS 类型，是为了**零改动**复用那两条已审计的出站/下行管道；
    // 与其复制一份决策逻辑，让类型在这里退一步是更小的风险。
    // send() 的返回类型是 `void | Promise<void>`：背压开启且队列已满时返回一个 Promise，
    // remoteSocketToWS 的 sendAndWaitIfPossible 会 await 它（不 await 也不影响正确性，
    // 因为数据已经在返回前 enqueue 完了 —— 见下方「先 enqueue、再等」）。
    const fakeWebSocket: { readyState: number; send(payload: ArrayBuffer | Uint8Array): void | Promise<void>; close(code?: number, reason?: string): void } = {
        get readyState() {
            return readyState;
        },
        send(payload: ArrayBuffer | Uint8Array): void | Promise<void> {
            if (terminated || readyState !== WS_READY_STATE_OPEN || !controllerRef) return;
            const data = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
            if (!data.byteLength) return;
            // 积压兜底（背压关闭时它才是唯一防线）：
            // 这是同步 API，没法在此 await 背压 —— 所以策略是「先限速（WS 侧令牌桶已在压）
            // + 容忍短暂尖峰，持续超限才断」：只要队列在 graceMs 内回到水位以下就继续跑，
            // 避免 seek / 切集 / GC 抖动直接断流。
            const desired = controllerRef.desiredSize;
            if (limits.maxQueuedBytes > 0 && desired !== null && desired < -limits.maxQueuedBytes) {
                if (!overflowSince) overflowSince = Date.now();
                if (Date.now() - overflowSince >= limits.graceMs) {
                    logWarn(`downlink backlog exceeded ${limits.maxQueuedBytes} bytes for ${limits.graceMs}ms, closing`);
                    terminate();
                    return;
                }
            } else if (overflowSince) {
                overflowSince = 0;   // 已回到水位以下：重新计时
            }
            touch();
            try {
                // 这里必须拷贝：WS 入站的下行缓冲是「交出后隔一代复用」的池缓冲，
                // 而 enqueue 进响应流的数据要等到 HTTP body 真正被消费者读走才失效 ——
                // 等待时间不受控（可能几十帧之后），一代的复用间隔不足以保证安全。
                controllerRef.enqueue(data.slice());
            } catch {
                terminate();
                return;
            }
            // 交付完成 → 放开这轮 pull：让运行时在有余额时能再要一次数据
            releasePull();
            // 背压：先交付、再用**返回值**表达「等客户端读走再说」。
            // 顺序不能反 —— 先等再 enqueue 会让合批器那条同步 flush 与主循环的大块直发交错，
            // 字节顺序颠倒（见文件头约束的最重要一条）。
            if (!limits.backpressureBytes) return;
            const room = controllerRef.desiredSize;
            if (room !== null && room <= 0) return waitForDrain();
        },
        close(_code?: number, _reason?: string) {
            if (terminated) return;
            terminate();
        }
    };

    /**
     * 下行响应流。
     *
     * 背压关闭时不注册 `pull`，与改动前逐字等价（只剩积压断流那条路）。
     * 背压开启时 `pull` 只做两件事：放行上一轮等待者、交出一个**未决** Promise ——
     * 永远不要在这里 enqueue（数据是后端 socket 推过来的，不是拉出来的）。
     */
    const streamSource: UnderlyingDefaultSource<Uint8Array> = {
        start(controller) {
            controllerRef = controller;
        },
        cancel() {
            // 客户端中途取消（断流/关页面）：下行流 cancel 是唯一能观测到的信号
            terminate();
        }
    };
    if (limits.backpressureBytes > 0) {
        streamSource.pull = () => {
            // 运行时要数据 = 客户端读走了一部分 = 队列回到水位以下 → 放行被拦住的发送者
            wakeDrainWaiters();
            // 交出的必须是**未决** Promise（约束 ①）
            return takePull();
        };
    }
    const readable = new ReadableStream<Uint8Array>(
        streamSource,
        // 窗口即排队策略水位：背压开启时它同时决定「允许积压多少」与「何时放行」
        new ByteLengthQueuingStrategy({
            highWaterMark: limits.backpressureBytes || XP_STREAM_HIGH_WATER
        })
    );

    const fetcher = (request as any).fetcher;
    const userID = globalThis.globalConfig?.userID || '';

    if (!request.body) {
        terminate();
        return badRequest();
    }
    uplinkReader = request.body.getReader();
    const reader = uplinkReader;

    // 首包阶段单独设一次性超时：连接建立后客户端迟迟不发 VLESS 头时，配额不能被空占
    const headerTimer = setTimeout(() => {
        logWarn(`no VLESS header within ${XP_HEADER_TIMEOUT_MS}ms, aborting`);
        try { void reader.cancel().catch(() => { /* ignore */ }); } catch { /* ignore */ }
    }, XP_HEADER_TIMEOUT_MS);

    let headerBytes = new Uint8Array(0);
    let vlHeader: ParsedVlessHeader | null = null;
    let paddingResolved = false;
    const paddingProbe: PrivacyProbe = { pending: null };

    try {
        while (!vlHeader) {
            const { done, value } = await reader.read();
            if (done) break;
            touch();

            let chunk = toExactArrayBuffer(value);
            // 与 WS 同一条裁决：0xED7F 填充只在首包上判定/剥离一次。probePrivacyPadding 是
            // 跨帧累积状态机，正好覆盖「request body 把填充头也切开」的情形，故复用而非复制。
            if (!paddingResolved) {
                const resolved = probePrivacyPadding(chunk, paddingProbe);
                if (resolved === null) continue; // 头部不足，等下一个 chunk
                paddingResolved = true;
                chunk = resolved;
            }
            if (!chunk.byteLength) continue;

            headerBytes = concatBytes(headerBytes, new Uint8Array(chunk));
            if (headerBytes.byteLength > XP_HEADER_LIMIT) {
                logWarn(`VLESS header exceeds ${XP_HEADER_LIMIT} bytes`);
                clearTimeout(headerTimer);
                terminate();
                return badRequest();
            }

            const required = requiredVlHeaderLength(headerBytes);
            if (required < 0) {
                clearTimeout(headerTimer);
                terminate();
                return badRequest();
            }
            if (headerBytes.byteLength < required) continue;

            const candidate = parseVlHeader(headerBytes.buffer as ArrayBuffer, userID);
            if (candidate.hasError) {
                // 拒绝原因只进服务端日志：回给未认证调用方会重新引入 UUID / 口令 oracle
                logWarn(`invalid VLESS header: ${String(candidate.message)}`);
                clearTimeout(headerTimer);
                terminate();
                return badRequest();
            }
            vlHeader = candidate as unknown as ParsedVlessHeader;
        }
    } catch (error) {
        clearTimeout(headerTimer);
        logError(`reading VLESS header failed: ${safeErrorMessage(error)}`);
        terminate();
        return badRequest();
    }
    clearTimeout(headerTimer);

    if (!vlHeader) {
        logWarn('request body ended before VLESS header completed');
        terminate();
        return badRequest();
    }

    const { addressRemote, portRemote, rawDataIndex, isUDP } = vlHeader;
    // 首包剩余载荷（VLESS 头之后的字节）：TCP 要写进 socket，UDP 是第一条 DNS 帧
    const rawClientData = headerBytes.slice(rawDataIndex).buffer as ArrayBuffer;
    // F-18：响应版本字节归一为 0，不回显客户端版本（与 parseVlHeader 的既有裁决一致）
    const vlResponseHeader = new Uint8Array([0, 0]);

    // ===== cmd=2：UDP 只支持 DNS（port 53）=====
    if (isUDP) {
        if (portRemote !== 53) {
            logWarn(`UDP is only supported for DNS (53), got ${portRemote}`);
            terminate();
            return badRequest();
        }
        try {
            // 假 WebSocket 的 send 直接写 response body，于是 UDP 帧格式/缓存完全由 WS 侧实现决定
            const { write } = await handleUDPOutBound(
                fakeWebSocket as unknown as WebSocket,
                vlResponseHeader,
                log,
                'vless',
                fetcher
            );
            // B-17：首包残余（VLESS 头之后的字节）是第一条 UDP 帧的开头，可能只有半帧。
            // 先切出其中**完整**的帧立即写（失败仍走本 try 的 500），残余交给上行泵与新字节一起重组。
            const leftover = await drainUdpFrames(new Uint8Array(rawClientData), write);
            void pumpUdpUplink(reader, write, leftover);
            startWatchdog();
            return new Response(readable, { headers: XP_RESPONSE_HEADERS });
        } catch (error) {
            logError(`UDP DNS setup failed: ${safeErrorMessage(error)}`);
            terminate();
            return new Response('Internal Server Error', { status: 500 });
        }
    }

    // ===== 测速拦截：无上游代理时本地 204（与 WS 分支同判据）=====
    // 注意响应体仍是「VL 头 + 原始 HTTP 响应字节」：XHTTP 客户端在隧道内跑的是完整 HTTP 请求，
    // 直接回一个外层 204 会被当成隧道结束而不是测速响应。
    if (isSpeedTestSite(addressRemote) && !globalThis.settings?.upstreamProxy) {
        log(`local speed-test 204 for ${addressRemote}`);
        terminate();
        // buildWsLocal204Response 的返回类型是泛型 Uint8Array（ArrayBufferLike），
        // 这里作为 BodyInit 使用需要明确是 ArrayBuffer 支撑的视图
        const body = buildWsLocal204Response(vlResponseHeader) as Uint8Array<ArrayBuffer>;
        return new Response(body, {
            status: 200,
            headers: XP_RESPONSE_HEADERS
        });
    }

    // ===== cmd=1：TCP，出站完全交给 WS 的出站实现 =====
    try {
        await handleTCPOutBound(
            remoteSocketRef,
            addressRemote,
            portRemote,
            rawClientData,
            fakeWebSocket as unknown as WebSocket,
            vlResponseHeader,
            log,
            fetcher
        );
    } catch (error) {
        // 走到这里说明出站实现自己抛了（建连/回退阶梯异常），按网关失败收口
        logError(`TCP dial failed: ${safeErrorMessage(error)}`);
        terminate();
        return new Response('Bad Gateway', { status: 502 });
    }

    // handleTCPOutBound 内部吞掉大部分失败（它按 WS 语义 close() 假 WS），
    // 所以「没有拿到任何 socket」就等价于全部出站策略失败。
    // terminated 也要检查：首包超时可能已经先一步收口，避免这里再启动一条无人管的管道。
    if (terminated || !remoteSocketRef.value) {
        safeCloseTcpSocket(remoteSocketRef.value);
        terminate();
        return new Response('Bad Gateway', { status: 502 });
    }

    void pumpTcpUplink(reader, remoteSocketRef);
    startWatchdog();
    return new Response(readable, { headers: XP_RESPONSE_HEADERS });

    /** 空闲看门狗：两个方向（上行 chunk / 下行 send）都算活动，静默超时才断开。
     *  **默认开启**（`XP_IDLE_TIMEOUT_S_DEFAULT = 39`）：设 `XP_IDLE_TIMEOUT_S=0` 时
     *  createSessionWatchdog 返回空实现（不装定时器），长暂停/长缓冲的播放器因此不会被断流。 */
    function startWatchdog(): void {
        // 轮询间隔跟随超时自适应：设 2s 却 5s 才检测是没意义的
        watchdog = createSessionWatchdog({
            idleMs: limits.idleTimeoutMs,
            // 短超时按 timeout/2 自适应，避免"设 2s 却 5s 才检测"；上限与 WS 侧共用同一常量
            intervalMs: Math.max(200, Math.min(WATCHDOG_INTERVAL_MS, Math.floor(limits.idleTimeoutMs / 2))),
            onExpire: () => {
                log(`idle for ${limits.idleTimeoutMs}ms, closing`);
                terminate();
            }
        });
    }

    /** 读取客户端上行 chunk。读流被取消/读取失败只说明客户端不再上传（或本侧已收口），
     *  不属于服务端错误：最多记一条 debug，并返回 null 让泵按「连接已结束」退出。 */
    async function readUplink(
        label: string,
        source: ReadableStreamDefaultReader<Uint8Array>
    ): Promise<ReadableStreamReadResult<Uint8Array> | null> {
        try {
            return await source.read();
        } catch (error) {
            if (terminated) logDebug(`${label} read stopped during teardown: ${safeErrorMessage(error)}`);
            else logDebug(`${label} closed by client: ${safeErrorMessage(error)}`);
            return null;
        }
    }

    /** 上行泵写远端失败的统一日志口径（TCP/UDP 共用）：收口期间的回声只记 debug，
     *  仍在传输时的真实写失败才保留 error。原始错误文案不变，便于已有检索/告警匹配。 */
    function logUplinkPipeError(label: string, error: unknown): void {
        if (terminated) logDebug(`${label} pipe stopped during teardown: ${safeErrorMessage(error)}`);
        else logError(`${label} pipe error: ${safeErrorMessage(error)}`);
    }

    /** 上行泵（TCP）：把 request body 的后续 chunk 写进当前出站 socket。
     *  不能在 await handleTCPOutBound 之前启动：它会在拨号期写掉 rawClientData，
     *  早启动会让同一批字节写两遍。 */
    async function pumpTcpUplink(
        source: ReadableStreamDefaultReader<Uint8Array>,
        socketRef: { value: Socket | null }
    ): Promise<void> {
        try {
            for (;;) {
                const result = await readUplink('uplink', source);
                if (!result) return;
                const { done, value } = result;
                if (done) break;
                if (!value?.byteLength) continue;
                touch();

                const socket = socketRef.value;
                if (!socket) throw new Error('remote socket is not available');
                // 回退阶梯会在首字节超时后换 socket；旧 writer 绑着已关闭的 socket，
                // 写前校验并重建，否则回退后的数据永远写不出去（WS 侧同一约束）。
                if (!uplinkWriter || uplinkWriterSocket !== socket) {
                    try { uplinkWriter?.releaseLock(); } catch { /* already released */ }
                    uplinkWriter = socket.writable.getWriter();
                    uplinkWriterSocket = socket;
                }
                await uplinkWriter.write(new Uint8Array(toExactArrayBuffer(value)));
            }
        } catch (error) {
            // 走到这里的只剩写远端 socket / 取 writer 的失败（读客户端已由 readUplink 单独归类）。
            logUplinkPipeError('uplink', error);
        } finally {
            // request body 结束 = 客户端不再发数据；与参考实现一致，任一方向结束就收口整条连接
            terminate();
        }
    }

    /** 上行泵（UDP）：按 [2B len][payload] 重组后逐帧交给 WS 的 UDP 写入器。
     *
     *  B-17：request body 是**字节流**，chunk 边界与 UDP 帧边界无关。原实现把每个 chunk 都当成
     *  一整帧交给 write()（它会砍掉前 2 字节当长度前缀），于是「一帧被切开」时后半个 chunk 的
     *  头两字节被当成新帧的长度前缀吃掉 → DNS 报文间歇性损坏且无日志。
     *  这里做与 unified.ts 的 pumpTcpDnsMessages 同型的两字节长度前缀重组：不够一帧就缓存残余。
     *  `initial` 是首包（VLESS 头之后）切完完整帧剩下的残余，可能非空。 */
    async function pumpUdpUplink(
        source: ReadableStreamDefaultReader<Uint8Array>,
        write: (chunk: ArrayBuffer) => Promise<void>,
        initial: Uint8Array
    ): Promise<void> {
        let pending = initial;
        try {
            for (;;) {
                const result = await readUplink('UDP uplink', source);
                if (!result) return;   // 客户端取消：直接收口，不把残帧当成正常结束的 dropped 告警
                const { done, value } = result;
                if (done) break;
                if (!value?.byteLength) continue;
                touch();
                // 无残余时不拼接（零拷贝直通），有残余才 concat —— 稳态下两条分支都不会反复复制
                pending = pending.byteLength
                    ? concatBytes(pending, new Uint8Array(toExactArrayBuffer(value)))
                    : new Uint8Array(toExactArrayBuffer(value));
                pending = await drainUdpFrames(pending, write);
            }
            if (pending.byteLength) {
                // 客户端结束时留下残帧：只可能是被截断的查询，丢弃并留一条可检索的日志
                logWarn(`UDP uplink: ${pending.byteLength}B trailing bytes dropped`);
            }
        } catch (error) {
            // 这里只剩重组后的远端写入（dnsUpstream.write）等失败（读客户端已由 readUplink 单独归类）。
            logUplinkPipeError('UDP uplink', error);
        } finally {
            terminate();
        }
    }
}
