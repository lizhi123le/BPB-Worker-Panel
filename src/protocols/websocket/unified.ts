import {
    safeCloseTcpSocket,
    handleTCPOutBound,
    makeReadableWebSocketStream,
    registerWsCleanup,
    startWsSessionGuard,
    sendAndWaitIfPossible,
    envConnectionLimit,
    CONNECTION_LIMIT_RANGE,
    WS_READY_STATE_OPEN
} from './common';
import { envNumber, evictOldest, safeErrorMessage, createSignatureGate, connectTCP } from '@common';
import { logger, isLogLevelEnabled, writeBackendLog, type BackendLogLevel, type ScopedLogFn } from '@logger';

// 对齐 cfnew c0eb20c（明文源吗 L33-40）：隐私增强 —— 智能剥离随机填充前缀
// 客户端首包可能携带 [0xED 0x7F][2 字节 padLen][padLen 字节随机填充]，若不剥离直接做
// 协议检测，0xED 0x7F 会被 parseVlHeader 当成版本号、填充被当成 UUID，检测必失败。
// 幂等：无魔数或 padLen 异常时原样返回；仅由 write() 在本次连接的首个数据块起调用
// （见 paddingStripped 标志），一旦判定完成即转直通，已建连后的数据块不再剥离。
// V-02：首包可能被客户端拆成多个 WS 帧 —— 第 1 帧不足 4 字节（判不了魔数），或只含
// [魔数][长度] 而不含全部填充，此时第 2 帧起是纯随机填充，逐帧剥离必然失败。故在
// 「尚未判定是否含填充」的这段头部上做跨帧累积，直到能给出确定结论再一次性交给后续流程。
// H15 — 冻结，不作卖点：魔数 0xED7F 与 padLen ∈ [64,2048] 仍是客户端侧的固定常量，服务端只做剥离、
// 既不校验也不回写，因此这条填充链路只对 cfnew 系客户端生效，且不构成任何抗指纹增益。
// 不要把它当成隐私卖点，也不要据此单方面推进「客户端约定」（需客户端与订阅侧同步改）；
// 本次明确按「不作卖点」冻结，魔数与上界保持现状。
const PRIVACY_MAGIC = 0xED7F;
const PRIVACY_PAD_MIN = 64;
const PRIVACY_PAD_MAX = 2048;

// 上行合批（阶段 2）：握手完成后的数据帧是纯字节，攒批直写后端 TCP，减少逐帧 write 调用。
// 32KiB 与 socket 写批次对齐；2ms 是为了「最后一帧发完就等响应」的场景不至于卡在缓冲里。
const UPLINK_BATCH_SIZE = 32 * 1024;
const UPLINK_BATCH_DELAY_MS = 2;
// 等待态允许保留的字节上限：判定所需的头部最长就是 [魔数 2][长度 2][填充 2048] = 2052。
// 超过它只会来自畸形/恶意帧，直接判为无填充交回，放任缓冲增长就是内存放大面。
const PRIVACY_PROBE_LIMIT = 4 + PRIVACY_PAD_MAX;
// 跨帧累积状态：pending === null 表示「未在等待」，此时无缓冲、无额外拷贝（热路径直通）。
// 导出给 XHTTP 入站复用：XHTTP 的首包同样被 request body 的 chunk 边界切开，需要完全同一套
// 「攒够再判定」的跨帧状态机，复制一份必然与 WS 侧逐渐分叉。
export type PrivacyProbe = { pending: Uint8Array | null };

/**
 * 判定并剥离首包 0xED7F 填充（跨帧安全，取代 V-02 之前的单块 stripPrivacyPadding）。
 * 返回 null：当前字节不足以判定（头部已累积进 state.pending），调用方应丢弃本帧、等后续帧补齐；
 * 返回 ArrayBuffer：判定完成 —— 有填充则已剥离，无填充则按原字节序交回（未进入等待态时是同一个对象，零拷贝）。
 */
export function probePrivacyPadding(chunk: ArrayBuffer, state: PrivacyProbe): ArrayBuffer | null {
    let buf: ArrayBuffer;
    if (state.pending) {
        // 只有等待态才发生拷贝：把上一帧留下的头部与当前帧按序拼成一个块再次判定
        const pending = state.pending;
        const merged = new Uint8Array(pending.byteLength + chunk.byteLength);
        merged.set(pending, 0);
        merged.set(new Uint8Array(chunk), pending.byteLength);
        state.pending = null;
        buf = merged.buffer;
    } else {
        buf = chunk; // 无填充客户端的首帧：零拷贝直通，与改动前逐字节一致
    }

    const bytes = new Uint8Array(buf);

    // ① 连魔数都判不了（<2 字节）→ 继续等：至多 1 字节，不可能触上限
    if (bytes.byteLength < 2) {
        state.pending = bytes;
        return null;
    }

    // ② 前 2 字节不是魔数 → 判定为无填充，原样一次性交回
    if (((bytes[0] << 8) | bytes[1]) !== PRIVACY_MAGIC) return buf;

    // ③ 是魔数但长度字段未收全（2 或 3 字节）→ 继续等：至多 3 字节，不可能触上限
    if (bytes.byteLength < 4) {
        state.pending = bytes;
        return null;
    }

    const padLen = (bytes[2] << 8) | bytes[3];
    // ④ padLen 不在 [64,2048] → 判为无填充，原样交回
    if (padLen < PRIVACY_PAD_MIN || padLen > PRIVACY_PAD_MAX) return buf;

    // ⑤ 填充没收全 → 继续累积到 4 + padLen 再剥离
    if (bytes.byteLength < 4 + padLen) {
        // 结构性防御：本分支内 bytes.byteLength < 4 + padLen ≤ PRIVACY_PROBE_LIMIT，
        // 等待态在现有常量下不可能超限；保留判断以防将来放宽上界后失去内存保护。
        if (bytes.byteLength > PRIVACY_PROBE_LIMIT) return buf;
        state.pending = bytes;
        return null;
    }

    // ⑥ 已收满 [魔数][长度][填充] → 剥离，交回真实协议头
    return buf.slice(4 + padLen);
}

// ===== xPadding 抗指纹（对齐 cfnew 52143dccb，参考 cmliu/edgetunnel）=====
// UUID 派生隐蔽的填充头名/键名，订阅链接据此生成 extra 约定（跨组冻结接口，勿改名/删除）。
// 服务端不再对入站填充做任何校验，也不在 101 响应里回写填充头，理由见下：
//   1. 校验可被零成本绕过（不发送填充即放行），却把“非法填充 → 400”变成一个可区分响应，
//      攻击者用“猜测的 UUID 算出的头名 + 非法长度填充”即可区分 400 与放行 → UUID 校验 oracle；
//   2. 101 响应回写 UUID 派生头会把 UUID 的 12 个 hex 字符泄露给未认证调用方。

// 从 UUID 派生隐蔽的头名/键名，与订阅侧 extra 约定一致。
// 实现已下沉到 @utils（xray JSON / raw URI / XHTTP 入站共用同一份派生规则）。
// D-08：此处原有的 `export { getXPaddingIdentifier } from '@utils'` 再导出已删除 ——
// 全仓（含 tools/ 测试）对 `@unified#getXPaddingIdentifier` 零引用，真正的消费方
// （cores/xp.ts、clash/outbounds.ts）都直接从 @utils 导入。保留再导出等于给
// 「派生规则只有一份」这条约定开了第二个入口。

/**
 * 每 isolate 的活动 WS 连接上限。
 *
 * 为什么按「连接数」而不是「请求数」限量：一条 WS 连接是长连接，可以承载几个 GB，
 * 用请求数计量对它没有意义。真正的约束是 isolate 的内存 —— 每条连接的**稳态**缓冲是：
 *   下行 BYOB 池 1~3 × 64KiB（按需分配；只做小块的连接只用 1 块，4K 这类大块流会用满 3 槽 = 192KiB）
 * + 下行合批缓冲 1~2 × 24~40KiB（首次 flush 才分配第二块）
 * + 上行合批缓冲 1~2 × 32KiB
 * 典型 ≈ 136KiB，最坏 ≈ 336KiB（三条都吃满），默认 128 条约 17MiB ~ 42MiB。
 * 上行积压另有 isolate 级预算（见下方 WS_UPLINK_ISOLATE_MB_DEFAULT，按建连时的活动连接数折算），
 * 因此"每连接有界、整体无界"这个漏洞已经堵住（注意：折算是**建连时一次性的**，
 * 不是实时总账，见 uplinkIsolateCap 的说明）；剩下的是缓冲本身。
 *
 * 这个值**可用 env `WS_MAX_CONNECTIONS` 调整**（默认 128，钳制到 1~1024）：
 * 128 是按业主指定的取值 —— 「每连接缓冲最坏 336KiB」合计约 42MiB，
 * 相对 isolate 的 128MB 上限仍给伪装缓存（12MB）与其余运行时开销留有余量；
 * 确实需要更多并发时请同步观察 Memory 指标
 * （Workers 的 exceededMemory 不会提前告警）。
 * 高于默认值会打一条 warn（**只在 env 变化时打一次**），因为上限写错一个零就是把 isolate 打死。
 *
 * 超限时直接 429，不 accept 服务端 socket、不分配任何缓冲 —— 成本几乎为零。
 * 批量开 WS 是常见探测手法，上限把它的内存占用钉死（对齐 XHTTP 的 XP_MAX_CONNECTIONS 思路）。
 * 名额在 close / error / 流 cancel 三条路径上释放：复用 registerWsCleanup 的清理钩子，
 * 那条路径已经覆盖全部退出方式，不需要再挂 close 监听。
 *
 * 注意口径：计数是**每 isolate** 的（同一 isolate 内共享，不同 isolate 各自记账），
 * 所以它不是全局并发上限；env 设 `0` 或非法值都回退默认值（永不表示"禁止连接"）。
 */
const WS_MAX_CONNECTIONS_DEFAULT = 66;
/** 「连接上限只在 env 变化时打一条」的闸门（与伪装熔断预算、会话看门狗共用同一实现） */
const connLimitGate = createSignatureGate();

/** 生效的连接上限；env 越界时按边界钳制并 warn 一次（同一签名只打一条，不刷日志） */
function wsMaxConnections(): number {
    const { raw, value } = envConnectionLimit('WS_MAX_CONNECTIONS', WS_MAX_CONNECTIONS_DEFAULT);
    if (!connLimitGate.isNew(`${raw}|${value}`)) return value;
    if (value !== raw) {
        logger.warn(`[WS 连接上限] WS_MAX_CONNECTIONS=${raw} 超出 ${CONNECTION_LIMIT_RANGE} 安全范围，按 ${value} 处理`);
    }
    return value;
}
/**
 * isolate 级上行积压总预算（按活动连接数折算成每连接上限），单位 MB。
 * env `WS_UPLINK_ISOLATE_MB` 可覆盖：运维可据此在"内存紧"和"允许更慢的后端"之间取舍，
 * 测试也用它把阈值压到可触发的小值。非法值回退默认，绝不放行成无上限。
 *
 * ⚠️ 已知近似（不是实时总账）：折算发生在**建连那一刻**，之后每个连接按自己的静态上限运行。
 * 因此「N MiB 总预算」只在建连瞬间成立 —— 早建的连接保留较大额度，且每连接下限 256KiB
 * 会让并发超过 `N × 4` 条后总额度超出预算。默认 16MiB + 默认 128 条连接时，
 * 每条只能分到 128KiB（低于 256KiB 下限，下限全程生效），
 * 真正的天花板变成 `WS_MAX_CONNECTIONS × 256KiB`（默认 128 条 = 32MiB）。
 * 要真正做成 isolate 总账，得改成按帧共享计数器计费/退还。
 */
const WS_UPLINK_ISOLATE_MB_DEFAULT = 16;
const WS_UPLINK_PER_CONN_FLOOR = 256 * 1024;

function uplinkIsolateCap(): number {
    const raw = envNumber('WS_UPLINK_ISOLATE_MB', WS_UPLINK_ISOLATE_MB_DEFAULT);
    return Math.max(WS_UPLINK_PER_CONN_FLOOR, Math.floor(raw * 1024 * 1024));
}
let activeWsConnections = 0;

export async function UnifiedWSHandler(request: Request): Promise<Response> {
    // 对齐 cfnew d4b2b7f：优先用请求绑定的 fetcher 建连（新版 Workers 运行时可能缺全局 connect）
    const fetcher = request.fetcher;
    const webSocketPair = new WebSocketPair();
    const [client, webSocket] = Object.values(webSocketPair);

    // 先抢名额再 accept：超限时连 socket 都不接，直接回 429（与 XHTTP 的同名响应保持一致）
    const maxConnections = wsMaxConnections();
    if (activeWsConnections >= maxConnections) {
        logger.warn(`[WS 连接上限] 已达 ${maxConnections} 条，拒绝新连接`);
        return new Response('Too many connections', { status: 429 });
    }
    activeWsConnections++;
    // 名额随连接生命周期释放；release 幂等（清理钩子只跑一次，且计数不会降到负）
    let slotReleased = false;
    const releaseSlot = () => {
        if (slotReleased) return;
        slotReleased = true;
        if (activeWsConnections > 0) activeWsConnections--;
    };
    registerWsCleanup(webSocket, releaseSlot);

    let address = "";
    let portWithRandomLog = "";
    let protocolType: 'vless' | 'trojan' | null = null;

    const logWith = (level: BackendLogLevel, info: string, event?: string) => {
        // S-04：默认（logLevel=warning）**不**打 `[目标主机:端口]` 前缀 —— 那是用户的浏览历史，
        // 而这条 log 被 handleTCPOutBound / 反代拨号等路径复用，等于把「谁在什么时间访问了哪个域名」
        // 逐连接写进 Workers Logs。只有在面板 Log Level = debug 时才带前缀（排障正需要它）。
        const prefix = isLogLevelEnabled('debug')
            ? `[${address}:${portWithRandomLog}] `
            : '[WS] ';
        writeBackendLog(level, `${prefix}${info}`, event || "");
    };
    const log: ScopedLogFn = (info, event, level = 'info') => logWith(level, info, event);
    const logWarn = (info: string, event?: string) => logWith('warning', info, event);
    const logError = (info: string, event?: string) => logWith('error', info, event);

    // 诊断日志：仅当面板「Log Level」设为 debug 时才输出。
    // 协议识别是每条连接都会命中的细节，且它揭示客户端用的是 VLESS 还是 Trojan —— 不该进常规 Worker 日志。
    // 排查首包/填充/early-data 问题时，把面板 Log Level 改成 debug 再复现即可看到。
    const logDebug = (info: string) => {
        logWith('debug', info);
    };

    // B-15：额度释放只挂在 WS 清理钩子上，而钩子要到 makeReadableWebSocketStream 里才注册
    // （message/close/error/cancel 四条路径）。`accept()` 到那之前若抛异常（101 永不交付），
    // 计数就只增不减 —— 本 isolate 内会一直少一条额度，累计到上限后全部 429 且不会自愈。
    // 触发窗口很窄（accept/binaryType/看门狗/流构造几乎不抛），但后果不可逆，所以用 try 兜住。
    let readableWebSocketStream: ReturnType<typeof makeReadableWebSocketStream>;

    try {
        webSocket.accept();
        webSocket.binaryType = 'arraybuffer';

        // 空闲超时 / 最长存活看门狗：比平台的 ~20 分钟 loadShed 窗口更早、更可控地换连接
        //（现场依据见 common.ts 的 startWsSessionGuard 注释与 §10）
        startWsSessionGuard(webSocket, log);

        const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
        // 上行积压上限按 isolate 预算折算：N 条连接各 8MiB 会让"每连接有界、整体无界"
        const perConnUplinkCap = Math.max(
            WS_UPLINK_PER_CONN_FLOOR,
            Math.floor(uplinkIsolateCap() / Math.max(1, activeWsConnections))
        );
        readableWebSocketStream = makeReadableWebSocketStream(webSocket, earlyDataHeader, log, perConnUplinkCap);
    } catch (error) {
        releaseSlot();
        throw error;
    }

    // 后端 socket 的纳管容器：**赋值即注册关闭钩子**。
    //
    // 为什么不用「在 teardown 里读 remoteSocketWrapper.value 再关」：common.ts 里有 9 处
    // `remoteSocket.value = ...`，而直连竞速那条路径是**先写完首包、返回后才赋值**的 ——
    // 一旦在此之前发生 teardown，钩子读到 null 就漏关了。用 setter 挂上去，
    // 任何赋值路径都自动获得"连接结束时关掉自己"的保证，且不依赖赋值时机。
    //
    // 主路径仍然是 controller.error() → 上行泵 read() 抛错 → failUplink 里关 socket；
    // 这里兜的是「泵正卡在 await write() 上、failUplink 永远跑不到」那种情况
    //（积压只可能在写不出去时累积，所以那时 socket 一定已经赋值过）。
    let remoteSocketValue: Socket | null = null;
    /**
     * 后端 socket 的纳管容器。
     *
     *  - `value`：当前**代表本连接**的 socket（回退阶梯会换掉它）。赋值时自动登记关闭钩子。
     *  - `track(socket)`：只登记、不认领。给竞速拨号用 —— 竞速会并发建多条候选 socket，
     *    它们都需要在 teardown 时被关掉（否则写卡住时泄漏），但**只有胜者**才是 `value`。
     *    早期版本让候选直接赋值 `value`，语义上把"当前 socket"指向了可能落败的候选，
     *    是一处会随代码演进变成真 bug 的隐患。
     */
    const trackBackendSocket = (socket: Socket | null): void => {
        if (socket) registerWsCleanup(webSocket, () => safeCloseTcpSocket(socket));
    };
    const remoteSocketWrapper: { value: Socket | null; track: (socket: Socket | null) => void } = {
        get value() { return remoteSocketValue; },
        set value(socket: Socket | null) {
            remoteSocketValue = socket;
            trackBackendSocket(socket);
        },
        track: trackBackendSocket
    };
    let remoteWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
    let remoteWriterSocket: Socket | null = null; // remoteWriter 绑定的 socket，回退换 socket 后据此重建
    let paddingStripped = false; // 每连接一次：0xED7F 隐私填充只在首包上判定/剥离一次，判定完成即转直通
    const paddingProbe: PrivacyProbe = { pending: null }; // V-02：填充头部被拆帧时的跨帧累积态
    let udpStreamWrite: any = null;
    let isDns = false;
    // 阶段 2 标记：首包握手完成（write() 里 socket 可直写的那一帧）后置位，
    // 置位后上行泵不再逐帧穿过 sink，改为攒批直写（见文件末尾的上行泵与切换点注释）。
    let byteStreamMode = false;

    // ===== WS 本地测速模式（对齐 cfnew L4538-4542）=====
    let wsLocalSpeedTestMode = false;
    let wsLocalSpeedTestSocket: WebSocket | null = null;
    let wsLocalSpeedTestBuffer = new Uint8Array(0);
    let wsLocalSpeedTestFirstHeader: Uint8Array | null = null;
    const WS_LOCAL_SPEED_TEST_MAX = 64 * 1024;

    // ===== WS 本地测速模式（对齐 cfnew L4593-4631）=====
    const findHttpHeaderEnd = (data: Uint8Array): number => {
        for (let i = 0; i <= data.byteLength - 4; i++) {
            if (data[i] === 0x0d && data[i + 1] === 0x0a && data[i + 2] === 0x0d && data[i + 3] === 0x0a) return i + 4;
        }
        return -1;
    };

    const sendWsLocalSpeedTestResponse = async () => {
        if (!wsLocalSpeedTestSocket) return;
        const respHeader = wsLocalSpeedTestFirstHeader;
        wsLocalSpeedTestFirstHeader = null;
        await sendAndWaitIfPossible(wsLocalSpeedTestSocket, buildWsLocal204Response(respHeader));
    };

    const processWsLocalSpeedTestData = async (data: ArrayBuffer): Promise<void> => {
        const chunk = new Uint8Array(data);
        if (!chunk.byteLength) return;
        if (wsLocalSpeedTestBuffer.byteLength + chunk.byteLength > WS_LOCAL_SPEED_TEST_MAX) throw new Error('WS local speed-test request is too large');
        const newBuf = new Uint8Array(wsLocalSpeedTestBuffer.byteLength + chunk.byteLength);
        newBuf.set(wsLocalSpeedTestBuffer);
        newBuf.set(chunk, wsLocalSpeedTestBuffer.byteLength);
        wsLocalSpeedTestBuffer = newBuf;
        while (wsLocalSpeedTestBuffer.byteLength) {
            const headerEnd = findHttpHeaderEnd(wsLocalSpeedTestBuffer);
            if (headerEnd === -1) return;
            const headerText = new TextDecoder().decode(wsLocalSpeedTestBuffer.subarray(0, headerEnd));
            const contentLengthMatch = headerText.match(/(?:^|\r\n)content-length\s*:\s*(\d+)/i);
            const contentLength = contentLengthMatch ? Number(contentLengthMatch[1]) : 0;
            const requestLength = headerEnd + contentLength;
            if (!Number.isSafeInteger(contentLength) || requestLength > WS_LOCAL_SPEED_TEST_MAX) throw new Error('WS local speed-test request body is too large');
            if (wsLocalSpeedTestBuffer.byteLength < requestLength) return;
            wsLocalSpeedTestBuffer = wsLocalSpeedTestBuffer.slice(requestLength);
            await sendWsLocalSpeedTestResponse();
        }
    };

    const enableWsLocalSpeedTestMode = async (webSocket: WebSocket, respHeader: Uint8Array | null, firstData?: ArrayBuffer): Promise<void> => {
        wsLocalSpeedTestMode = true;
        wsLocalSpeedTestSocket = webSocket;
        wsLocalSpeedTestBuffer = new Uint8Array(0);
        wsLocalSpeedTestFirstHeader = respHeader;
        if (firstData && firstData.byteLength > 0) await processWsLocalSpeedTestData(firstData);
    };

    // ===== 首包非法的主动收口（H5 残留）=====
    // 首包已到达却无法建连（既非合法 VLESS 也非合法 Trojan，或协议已认出但头畸形）时统一收口。
    // 此前只有 write() 抛错，WS 关闭完全依赖上行泵在目标流 write 失败后隐式触发的 source.cancel()
    // → common.ts 的 safeCloseWebSocket（不带 code → 客户端看到 1005），且日志与「管道异常」混在一起。
    // 现在显式 close(1008)：客户端立刻拿到确定的关闭码，日志也能区分「首包非法」与「管道异常」。
    // 只在「已判定首包非法」时调用（调用点全部在 write() 内、非空帧、协议识别之后）：
    // 首包未到达（write 未被调用 / 空帧）根本走不到这些行，不会误关。
    // close reason 固定用通用文案：invalid user / password 之类的拒绝原因只写服务端日志，
    // 回给未认证调用方会重新引入 UUID / 口令 oracle。
    const closeInvalidFirstPacket = (reason: string) => {
        logWarn(`invalid first packet: ${reason}, closing WS 1008`);
        try {
            webSocket.close(1008, 'Invalid protocol or authentication failed');
        } catch (_) { /* 已关闭或正在关闭，忽略 */ }
    };

    /**
     * 首包（隐私填充已剥离）的协议处理 —— 原先这里有两份调用路径 × 两个协议共四段复制粘贴：
     * 「协议已锁定」路径与「首包探测」路径各写了一份 VLESS / Trojan 处理，本函数是唯一实现。
     *  - buffer：两条路径传的是同一个值，只是变量名不同（chunk / firstChunk）；
     *  - onInvalid：探测路径额外把「首包非法」显式收口（close 1008 + 服务端日志），
     *    已锁定协议那条只抛错（由上行泵的取消/中止路径关掉，行为与改动前一致）；
     *  - preParsed：探测路径已经解析过一次的结果（tryParse* 的返回值）。传进来就复用，
     *    不再解析第二遍 —— Trojan 的 SHA-224 是纯 JS 实现，二次解析等于白算一次 56 字节哈希；
     *  - 函数内的 return 只结束本函数：两条调用路径在调用点之后都没有尾部代码，
     *    因此与原先直接 return 出 write() 等价。
     */
    const handleFirstPacket = async (
        protocol: 'vless' | 'trojan',
        buffer: ArrayBuffer,
        onInvalid?: (reason: string) => void,
        preParsed?: ReturnType<typeof parseVlHeader> | Awaited<ReturnType<typeof parseTrHeader>>
    ): Promise<void> => {
        const { userID, TrPass } = globalThis.globalConfig;

        if (protocol === 'vless') {
            const {
                hasError,
                message,
                portRemote = 443,
                addressRemote = "",
                rawDataIndex,
                VLVersion = new Uint8Array([0, 0]),
                isUDP,
            } = (preParsed as ReturnType<typeof parseVlHeader> | undefined) ?? parseVlHeader(buffer, userID!);

            address = addressRemote;
            portWithRandomLog = `${portRemote}--${Math.random()} ${isUDP ? "udp " : "tcp "} `;

            if (hasError) {
                onInvalid?.(`vless header: ${String(message)}`);
                // 只有「无人负责收口」时才抛（协议已锁定那条路径）—— 由上行泵的取消/中止路径关掉。
                // 探测路径已把 onInvalid 传进来（close 1008 + 一行 invalid first packet），此时再抛
                // 会让同一次畸形首包在上行泵里**再**记一行 "pipeTo error: <原因>"：
                // 运维看到的是「管道异常」，与「首包畸形」这个真实原因对不上（B-18 的收口本意就是去掉这条噪音）。
                if (!onInvalid) throw new Error(message);
                return;
            }

            const VLResponseHeader = new Uint8Array([VLVersion[0], 0]);
            const rawClientData = buffer.slice(rawDataIndex);

            if (isUDP) {
                if (portRemote === 53) {
                    isDns = true;
                    const { write } = await handleUDPOutBound(webSocket, VLResponseHeader, log, 'vless', fetcher);
                    udpStreamWrite = write;
                    await udpStreamWrite(rawClientData);
                    return;
                } else {
                    throw new Error("UDP proxy only enable for DNS which is port 53");
                }
            }

            // 测速拦截：无上游代理时本地 204 响应（对齐 cfnew L4679-4681）
            if (isSpeedTestSite(addressRemote) && !globalThis.settings?.upstreamProxy) {
                await enableWsLocalSpeedTestMode(webSocket, VLResponseHeader, rawClientData);
                return;
            }

            await handleTCPOutBound(
                remoteSocketWrapper,
                addressRemote,
                portRemote,
                rawClientData,
                webSocket,
                VLResponseHeader,
                log,
                fetcher
            );
            return;
        }

        const {
            hasError,
            message,
            portRemote = 443,
            addressRemote = "",
            rawClientData,
            trAddrHeader,
            isUDP,
        } = (preParsed as Awaited<ReturnType<typeof parseTrHeader>> | undefined) ?? await parseTrHeader(buffer, TrPass!);

        address = addressRemote;
        portWithRandomLog = `${portRemote}--${Math.random()} tcp`;

        if (hasError) {
            onInvalid?.(`trojan header: ${String(message)}`);
            // 同 VLESS 侧：带了 onInvalid 就已干净收口，不再往上报成「管道异常」
            if (!onInvalid) throw new Error(message);
            return;
        }

        if (isUDP) {
            if (portRemote === 53) {
                isDns = true;
                const { write } = await handleUDPOutBound(webSocket, null, log, 'trojan', fetcher, trAddrHeader);
                udpStreamWrite = write;
                await udpStreamWrite(rawClientData);
                return;
            } else {
                throw new Error("UDP proxy only enable for DNS which is port 53");
            }
        }

        // 测速拦截：无上游代理时本地 204 响应（对齐 cfnew L4703-4705）
        if (isSpeedTestSite(addressRemote) && !globalThis.settings?.upstreamProxy) {
            await enableWsLocalSpeedTestMode(webSocket, null, rawClientData);
            return;
        }

        await handleTCPOutBound(
            remoteSocketWrapper,
            addressRemote,
            portRemote,
            rawClientData,
            webSocket,
            null,
            log,
            fetcher
        );
    };

    // 回退阶梯（common.ts handleRetryConnection）可能替换 remoteSocketWrapper.value，
    // 旧 writer 仍绑着已关闭的 socket；写前必须校验并重建，否则回退路径永远写不出去。
    // sink 的逐帧写入与上行泵的合批写入共用这一处，避免两份实现漂移。
    const ensureRemoteWriter = (): WritableStreamDefaultWriter<Uint8Array> | null => {
        const socket = remoteSocketWrapper.value;
        if (!socket) return null;
        if (!remoteWriter || remoteWriterSocket !== socket) {
            if (remoteWriter) {
                try { remoteWriter.releaseLock(); } catch (_) { /* already released */ }
            }
            remoteWriter = socket.writable.getWriter();
            remoteWriterSocket = socket;
        }
        return remoteWriter;
    };

    // socket 存在时 ensureRemoteWriter 必然返回 writer；集中在这里报错，调用点不再各自判空
    // （此前 write() 与合批路径各写了一次同样的判空 + 同样的错误文案）。
    const writerOrThrow = (): WritableStreamDefaultWriter<Uint8Array> => {
        const writer = ensureRemoteWriter();
        if (!writer) throw new Error('remote socket is not available');
        return writer;
    };

    const writableStream = new WritableStream({
        async write(chunk) {
            // 对齐 cfnew c0eb20c：0xED7F 魔数+随机填充只在本次连接的首包上判定/剥离一次。
            // 若对每个数据块都剥离，任一后续块首 2 字节恰为 0xED7F 且 padLen ∈ [64,2048] 时会被静默截断/丢弃。
            // 空帧（客户端可发零长度 WS 消息）不消耗这次机会，否则真首包将不再被剥离。
            // V-02：判定未完成时 probePrivacyPadding 返回 null（填充头被拆帧），本帧不下发、继续等下一帧；
            // 一旦判定完成 paddingStripped=true，后续数据块零缓冲、零拷贝直通（不进这个分支）。
            if (!paddingStripped && chunk.byteLength) {
                const resolved = probePrivacyPadding(chunk, paddingProbe);
                if (resolved === null) return;
                paddingStripped = true;
                chunk = resolved;
            }

            // 测速拦截：WS 本地测速模式下直接处理请求（对齐 cfnew L4641-4644）
            if (wsLocalSpeedTestMode) {
                await processWsLocalSpeedTestData(chunk);
                return;
            }

            if (isDns && udpStreamWrite) {
                return udpStreamWrite(chunk);
            }

            if (remoteSocketWrapper.value) {
                await writerOrThrow().write(chunk);
                // ===== 两阶段切换点（阶段 1 → 阶段 2）=====
                // 不变量：能走到这里说明填充判定已结束（paddingStripped）、协议已识别（protocolType）、
                // 后端 TCP 已建立且这一帧写成功；DNS / 本地测速分支都在前面 return，到不了这里。
                // 从下一帧起帧边界不再有意义，交给上行泵攒批直写，不再逐帧穿过本 sink。
                byteStreamMode = true;
                return;
            }

            const { userID, TrPass } = globalThis.globalConfig;

            if (protocolType === 'vless') {
                await handleFirstPacket('vless', chunk);
            } else if (protocolType === 'trojan') {
                await handleFirstPacket('trojan', chunk);
            } else {
                // 零长度帧不构成首包（客户端可发零长度 WS 消息），更不构成「非法首包」：
                // 忽略并继续等待，避免把「首包尚未到达」误判为非法而主动断开。
                if (!chunk.byteLength) return;

                const firstChunk = chunk;

                const vlResult = tryParseVlHeader(firstChunk, userID!);
                if (vlResult) {
                    protocolType = 'vless';
                    logDebug('protocol detected: VLESS');
                    // 判据里已经解析过一次，结果直接复用（preParsed），不再解析第二遍
                    await handleFirstPacket('vless', firstChunk, closeInvalidFirstPacket, vlResult);
                    return;
                }

                const trResult = await tryParseTrHeader(firstChunk, TrPass!);
                if (trResult) {
                    protocolType = 'trojan';
                    logDebug('protocol detected: Trojan');
                    // 同上：口令 SHA-224 已经算过一次，parseTrHeader 复用该哈希
                    await handleFirstPacket('trojan', firstChunk, closeInvalidFirstPacket, trResult);
                    return;
                }

                // H5 残留：首包既不是合法 VLESS 也不是合法 Trojan —— 已判定非法，主动收口。
                closeInvalidFirstPacket('neither VLESS nor Trojan');
                throw new Error('Invalid protocol or authentication failed');
            }
        },
        close() {
            if (remoteWriter) {
                try { remoteWriter.releaseLock(); } catch (_) { /* already released */ }
                remoteWriter = null;
                remoteWriterSocket = null;
            }
            safeCloseTcpSocket(remoteSocketWrapper.value);
        },
        abort(reason) {
            log(`readableWebSocketStream is abort`, JSON.stringify(reason));
        },
    });

    // ===== 上行泵（替代 readableWebSocketStream.pipeTo(writableStream)）=====
    // 两阶段：
    //   阶段 1（握手期）：逐帧交给 writableStream，由它完成填充剥离、测速拦截、DNS 分流、协议识别；
    //   阶段 2（byteStreamMode）：sink 判定后端 TCP 可直写后，后续帧是纯字节流，
    //     由泵攒批（32KiB / 2ms）后直接写 remoteWriter，不再逐帧穿过 sink。
    // 背压：主循环在每次读新帧前 await 上一批写；内存上界约一批 32KiB（缓冲按需分配，只走阶段 1 的连接不占）。
    // 收尾：两个阶段结束都仍走 uplinkWriter.close()，由 sink 的 close() 解绑 writer 并关 TCP；
    //   任一侧出错 → cancel 源 + abort 目标，并关掉出站 socket。
    // 日志文案保持 "readableWebSocketStream pipeTo error" 不变，避免影响既有排障习惯。
    const uplinkReader = readableWebSocketStream.getReader();
    const uplinkWriter = writableStream.getWriter();

    let batchBuffer: Uint8Array<ArrayBuffer> | null = null;
    // 写完成后回收的缓冲：flush 交出整块，下一批优先复用它（避免每批一次分配）
    let spareBuffer: Uint8Array<ArrayBuffer> | null = null;
    let batchOffset = 0;
    let batchTimer: ReturnType<typeof setTimeout> | null = null;
    let activeFlush: Promise<void> | null = null;
    let uplinkFailed = false;

    const clearBatchTimer = () => {
        if (batchTimer) { clearTimeout(batchTimer); batchTimer = null; }
    };

    const writeRemote = (chunk: Uint8Array): Promise<void> => writerOrThrow().write(chunk);

    // 唯一收口：同一笔 flush 失败可能同时被 2ms 定时器与主循环观察到（两者拿到的是同一个 rejection），
    // first-wins 保证只记一条日志、只关一次 socket。
    const failUplink = (error: unknown): void => {
        if (uplinkFailed) return;
        uplinkFailed = true;
        logError("readableWebSocketStream pipeTo error", safeErrorMessage(error));
        safeCloseTcpSocket(remoteSocketWrapper.value);
    };

    /**
     * 刷批：把当前缓冲**整块交出**给后端写，后续帧改用另一块。
     *
     * 旧实现是 `subarray(0, length).slice()` —— 每 32KiB 多一次 memcpy 加一次新分配，
     * 只为「缓冲可以立即复用」。现在改成「交出 + 写完成后回收」：在途写持有的是
     * 上一轮那块缓冲，本轮之后新分配的/回收的那块不会被它读到半截数据，
     * 因此拷贝可以完全省掉（安全前提与 batcher 一致：交出后不再写入同一块）。
     */
    const flushBatch = (): Promise<void> => {
        clearBatchTimer();
        if (!batchOffset || !batchBuffer) return activeFlush ?? Promise.resolve();
        const length = batchOffset;
        const used = batchBuffer;
        batchOffset = 0;
        batchBuffer = null;
        const pending = writeRemote(used.subarray(0, length));
        activeFlush = pending;
        // 成功即清空并回收这块缓冲；失败保留 activeFlush，让主循环拿到同一个 rejection 走 failUplink 统一收口。
        pending.then(
            () => {
                if (activeFlush === pending) activeFlush = null;
                if (!spareBuffer) spareBuffer = used;
            },
            () => { /* 保留 activeFlush，异常由定时器或主循环收口 */ }
        );
        return pending;
    };

    const scheduleFlush = () => {
        if (batchTimer) return;
        batchTimer = setTimeout(() => {
            batchTimer = null;
            // 定时器路径无人 await：失败就地交给 failUplink（幂等），避免连接半死不活。
            flushBatch().catch(failUplink);
        }, UPLINK_BATCH_DELAY_MS);
    };

    const writeBatched = async (value: ArrayBuffer): Promise<void> => {
        const chunk = new Uint8Array(value);
        // 大帧直写：不进 32KiB 缓冲，省掉一次拷贝。
        if (chunk.byteLength >= UPLINK_BATCH_SIZE) {
            await flushBatch();
            await writeRemote(chunk);
            return;
        }
        if (batchOffset + chunk.byteLength > UPLINK_BATCH_SIZE) await flushBatch();
        // 缓冲按需分配：优先复用上一次写完成后回收的那块；只走阶段 1 的连接
        //（DNS / 本地测速 / 握手失败）不占这 32KiB。
        let buffer = batchBuffer;
        if (!buffer) {
            buffer = spareBuffer ?? new Uint8Array(UPLINK_BATCH_SIZE);
            spareBuffer = null;
            batchBuffer = buffer;
        }
        buffer.set(chunk, batchOffset);
        batchOffset += chunk.byteLength;
        if (batchOffset >= UPLINK_BATCH_SIZE) await flushBatch();
        else scheduleFlush();
    };

    void (async () => {
        try {
            for (;;) {
                if (activeFlush) await activeFlush;
                const { done, value } = await uplinkReader.read();
                if (done) break;
                if (!value?.byteLength) continue;
                if (!byteStreamMode) {
                    // 阶段 1；byteStreamMode 可能在本帧的 write() 内被置位，下一帧生效（首包保持单帧）。
                    await uplinkWriter.write(value);
                    continue;
                }
                await writeBatched(value);
            }
            await flushBatch();
            await uplinkWriter.close();
        } catch (error) {
            failUplink(error);
            try { await uplinkReader.cancel(error); } catch (_) { /* 流已关闭/已取消 */ }
            try { await uplinkWriter.abort(error); } catch (_) { /* 流已关闭/已中止 */ }
        } finally {
            clearBatchTimer();
            try { uplinkReader.releaseLock(); } catch (_) { /* 已释放 */ }
            try { uplinkWriter.releaseLock(); } catch (_) { /* 已释放 */ }
        }
    })();

    // 自定义头泄露修复：不再回写 UUID 派生的填充头。
    // 旧实现用 getXPaddingIdentifier(uuid) 的头名/键名回写随机填充，等于把 UUID 的 12 个 hex 字符
    // 送给未认证调用方（48 bit 可枚举），故 101 响应不设任何头。
    return new Response(null, {
        status: 101,
        webSocket: client,
    });
}

// 导出给 XHTTP 入站复用：VLESS 头解析只有这一份实现，WS / XHTTP 必须共用，
// 否则两条入站对「什么算合法首包」的判定会各自漂移（尤其 F-17/F-18 的边界与版本归一）。
export function parseVlHeader(VLBuffer: ArrayBuffer, userID: string) {
    if (VLBuffer.byteLength < 24) {
        return { hasError: true, message: "invalid data" };
    }

    // F-18：VLESS 响应版本字节按规范固定回 0，不再原样回显客户端输入（原实现把入站字节回写进响应头）。
    // 入站版本不做拒绝：拒绝只会在握手主路径上新增一个可区分的失败面，而鉴权完全由 UUID 保证，
    // 非 0 版本不放大攻击面（审计结论），故取「归一为 0 再回显」而非「拒绝」。
    const version = new Uint8Array([0]);
    const slicedBuffer = new Uint8Array(VLBuffer.slice(1, 17));
    const slicedBufferString = stringify(slicedBuffer);
    const isValidUser = slicedBufferString === userID;

    if (!isValidUser) {
        return { hasError: true, message: "invalid user" };
    }

    const optLength = new Uint8Array(VLBuffer.slice(17, 18))[0];
    const command = new Uint8Array(VLBuffer.slice(18 + optLength, 18 + optLength + 1))[0];

    // D-08：原来写成 `if (command === 1) {} else if (command === 2) {…} else {…}`，那个空分支
    // 极易被读成「TCP 的处理被删掉了」。改成前置否定判断，判据与拒绝文案逐字不变
    // （与 tryParseVlHeader 的 `command !== 1 && command !== 2` 现在完全同形）。
    if (command !== 1 && command !== 2) {
        return { hasError: true, message: `command ${command} is not supported, command 01-tcp,02-udp,03-mux` };
    }
    const isUDP = command === 2;

    const portIndex = 18 + optLength + 1;
    // F-17：optLength 可达 255，读端口前必须校验边界，否则 DataView.getUint16 抛 RangeError
    // （同文件 tryParseVlHeader 已有同型校验）
    if (VLBuffer.byteLength < portIndex + 2) {
        return { hasError: true, message: "invalid data" };
    }
    const portBuffer = VLBuffer.slice(portIndex, portIndex + 2);
    const portRemote = new DataView(portBuffer).getUint16(0);

    let addressIndex = portIndex + 2;
    const addressBuffer = new Uint8Array(VLBuffer.slice(addressIndex, addressIndex + 1));
    const addressType = addressBuffer[0];
    let addressLength = 0;
    let addressValueIndex = addressIndex + 1;
    let addressValue = "";

    // B-18：地址段边界校验。端口处已有校验（见上方 F-17），地址段此前**一条都没有**：
    //  · ATYP=3（16 字节 IPv6）截断时 `DataView.getUint16` 抛 RangeError（未捕获 → close(1006)
    //    加一行 "pipeTo error"，而不是既有的 1008 收口）；
    //  · ATYP=1/2 截断则把残字节拼成 "9.9" 这类伪地址，直接交给拨号。
    // 与 parseTrHeader 的逐 ATYP 校验对齐。前提：能走到这里说明 UUID 已通过（见 :695-699）。
    if (addressType < 1 || addressType > 3) {
        return { hasError: true, message: `invalid addressType is ${addressType}` };
    }
    const minAddressBytes = addressType === 1 ? 4 : addressType === 2 ? 1 : 16;
    if (VLBuffer.byteLength < addressValueIndex + minAddressBytes) {
        return { hasError: true, message: "invalid data" };
    }

    switch (addressType) {
        case 1:
            addressLength = 4;
            addressValue = new Uint8Array(VLBuffer.slice(addressValueIndex, addressValueIndex + addressLength)).join(".");
            break;

        case 2:
            addressLength = new Uint8Array(VLBuffer.slice(addressValueIndex, addressValueIndex + 1))[0];
            addressValueIndex += 1;
            // 长度前缀之后还得真的有这么多字节，否则 slice 会静默截短
            if (VLBuffer.byteLength < addressValueIndex + addressLength) {
                return { hasError: true, message: "invalid data" };
            }
            addressValue = new TextDecoder().decode(VLBuffer.slice(addressValueIndex, addressValueIndex + addressLength));
            break;

        case 3: {
            addressLength = 16;
            const dataView = new DataView(VLBuffer.slice(addressValueIndex, addressValueIndex + addressLength));
            const ipv6 = [];
            for (let i = 0; i < 8; i++) {
                ipv6.push(dataView.getUint16(i * 2).toString(16));
            }
            addressValue = ipv6.join(":");
            break;
        }
        // 这里刻意没有 default：ATYP 越界已在上方（B-18 的前置范围检查）连同文案一起拒绝，
        // 再写一条 `default: return invalid addressType` 是一个**不可达**分支，
        // 只会让读者以为「范围检查之外还有一条兜底」。判据只有一处，改动时也只改那一处。
    }

    if (!addressValue) {
        return { hasError: true, message: `addressValue is empty, addressType is ${addressType}` };
    }

    return {
        hasError: false,
        addressRemote: addressValue,
        portRemote,
        rawDataIndex: addressValueIndex + addressLength,
        VLVersion: version,
        isUDP,
    };
}

/**
 * VLESS 首包探测：判据与原先**逐字一致**（长度 / UUID / command / addressType 范围），
 * 判据成立时把 `parseVlHeader` 的**完整解析结果**一并返回 —— 探测路径因此不必再解析第二遍。
 *
 * 判据刻意比 parseVlHeader 的成功条件宽（例如 domain 长度为 0 时判据成立而 parse 报 hasError）：
 * 那种包今天就是「先认出 VLESS → 再由 handleFirstPacket 报头畸形」，合并后行为不变。
 * parse 调用放在 try 之外：与改动前一样，解析期的异常照旧向 write() 冒泡，不被这里的 catch 吞掉。
 */
function tryParseVlHeader(VLBuffer: ArrayBuffer, userID: string): ReturnType<typeof parseVlHeader> | null {
    if (VLBuffer.byteLength < 24) return null;

    try {
        const slicedBuffer = new Uint8Array(VLBuffer.slice(1, 17));
        const slicedBufferString = stringify(slicedBuffer);
        if (slicedBufferString !== userID) return null;

        const optLength = new Uint8Array(VLBuffer.slice(17, 18))[0];
        const command = new Uint8Array(VLBuffer.slice(18 + optLength, 18 + optLength + 1))[0];
        if (command !== 1 && command !== 2) return null;

        const portIndex = 18 + optLength + 1;
        if (VLBuffer.byteLength < portIndex + 2) return null;

        const addressIndex = portIndex + 2;
        if (VLBuffer.byteLength < addressIndex + 1) return null;
        const addressType = new Uint8Array(VLBuffer.slice(addressIndex, addressIndex + 1))[0];
        if (addressType < 1 || addressType > 3) return null;
    } catch {
        return null;
    }

    return parseVlHeader(VLBuffer, userID);
}

// D-08：`offset` 形参是死参数（全仓唯一调用点 parseVlHeader 恒传 0）。删掉它要连带改下面
// 16 处 `arr[offset + n]`，改动面与收益不成比例，故**保留并在此注明**，不要再当它是活参数。
function stringify(arr: Uint8Array, offset = 0) {
    const byteToHex: string[] = [];
    for (let i = 0; i < 256; ++i) {
        byteToHex.push((i + 256).toString(16).slice(1));
    }
    return (
        byteToHex[arr[offset + 0]] +
        byteToHex[arr[offset + 1]] +
        byteToHex[arr[offset + 2]] +
        byteToHex[arr[offset + 3]] +
        "-" +
        byteToHex[arr[offset + 4]] +
        byteToHex[arr[offset + 5]] +
        "-" +
        byteToHex[arr[offset + 6]] +
        byteToHex[arr[offset + 7]] +
        "-" +
        byteToHex[arr[offset + 8]] +
        byteToHex[arr[offset + 9]] +
        "-" +
        byteToHex[arr[offset + 10]] +
        byteToHex[arr[offset + 11]] +
        byteToHex[arr[offset + 12]] +
        byteToHex[arr[offset + 13]] +
        byteToHex[arr[offset + 14]] +
        byteToHex[arr[offset + 15]]
    ).toLowerCase();
}

async function parseTrHeader(chunk: ArrayBuffer, password: string, precomputedHash?: string) {
    if (chunk.byteLength < 56) {
        return { hasError: true, message: "invalid trojan data - too short" };
    }

    const bytes = new Uint8Array(chunk);
    if (bytes[56] !== 0x0d || bytes[57] !== 0x0a) {
        return { hasError: true, message: "invalid trojan header format (missing CR LF)" };
    }

    // 探测路径（tryParseTrHeader）已经把哈希算过一次，这里复用，不再重复计算纯 JS SHA-224
    const passwordHash = precomputedHash ?? await hashPassword(password);
    const receivedPassword = new TextDecoder().decode(bytes.subarray(0, 56));
    if (receivedPassword !== passwordHash) {
        return { hasError: true, message: "invalid trojan password" };
    }

    const data = bytes.subarray(58);
    // F-16：协议最小请求体 = CMD(1) + ATYP(1) + IPv4(4) + PORT(2) = 8 字节（原写 6，6 字节体读端口会抛 RangeError）
    if (data.byteLength < 8) {
        return { hasError: true, message: "invalid trojan request data" };
    }

    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const cmd = view.getUint8(0);
    const isUDP = cmd === 3;
    if (cmd !== 1 && cmd !== 3) {
        return { hasError: true, message: "unsupported command, only TCP/UDP is allowed" };
    }

    const addrType = view.getUint8(1);
    let addressIndex = 2;
    let address = "";

    switch (addrType) {
        case 1:
            if (data.byteLength < addressIndex + 4) return { hasError: true, message: "invalid data" };
            address = new Uint8Array(data.subarray(addressIndex, addressIndex + 4)).join(".");
            addressIndex += 4;
            break;
        case 3:
            if (data.byteLength < addressIndex + 1) return { hasError: true, message: "invalid data" };
            const addrLen = data[addressIndex++];
            if (data.byteLength < addressIndex + addrLen) return { hasError: true, message: "invalid data" };
            address = new TextDecoder().decode(data.subarray(addressIndex, addressIndex + addrLen));
            addressIndex += addrLen;
            break;
        case 4:
            if (data.byteLength < addressIndex + 16) return { hasError: true, message: "invalid data" };
            const ipv6 = [];
            for (let i = 0; i < 8; i++) {
                ipv6.push(view.getUint16(addressIndex + i * 2).toString(16));
            }
            address = ipv6.join(":");
            addressIndex += 16;
            break;
        default:
            return { hasError: true, message: `invalid addressType is ${addrType}` };
    }

    if (!address) {
        return { hasError: true, message: `address is empty, addressType is ${addrType}` };
    }

    // F-16：读端口前校验 addressIndex + 2 <= len
    if (data.byteLength < addressIndex + 2) return { hasError: true, message: "invalid data" };
    const port = view.getUint16(addressIndex);

    return {
        hasError: false,
        addressRemote: address,
        portRemote: port,
        // F-12：请求头里的地址头（ATYP + ADDR + PORT），供 Trojan UDP 首包缺地址头时补齐响应帧
        trAddrHeader: data.slice(1, addressIndex + 2),
        rawClientData: data.slice(addressIndex + 2).buffer,
        isUDP,
    };
}

/**
 * Trojan 首包探测：判据与原先**逐字一致**（长度 / CRLF / 口令 SHA-224 比对 / 数据下限 / CMD / ATYP 范围）。
 * 口令哈希与改动前一样在 try 之外计算（异常照旧冒泡），判据成立后把它交给 parseTrHeader 复用 ——
 * 原来 parseTrHeader 会**再算一遍** 56 字节的纯 JS SHA-224，这条路径上等于白算。
 */
async function tryParseTrHeader(chunk: ArrayBuffer, password: string): Promise<Awaited<ReturnType<typeof parseTrHeader>> | null> {
    if (chunk.byteLength < 56) return null;

    const passwordHash = await hashPassword(password);

    try {
        const bytes = new Uint8Array(chunk);
        if (bytes[56] !== 0x0d || bytes[57] !== 0x0a) return null;

        const receivedPassword = new TextDecoder().decode(bytes.subarray(0, 56));
        if (receivedPassword !== passwordHash) return null;

        const data = bytes.subarray(58);
        // F-16：与 parseTrHeader 保持一致的下限（协议最小 8 字节），避免「检出 trojan 却解析失败」
        if (data.byteLength < 8) return null;

        const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
        const cmd = view.getUint8(0);
        if (cmd !== 1 && cmd !== 3) return null;

        const addrType = view.getUint8(1);
        if (addrType < 1 || addrType > 4) return null;
    } catch {
        return null;
    }

    return await parseTrHeader(chunk, password, passwordHash);
}

// Pure JS SHA-224 (SHA-256 core + SHA-224 IVs, output truncated to first 7 state words).
// WebCrypto's crypto.subtle.digest does NOT support SHA-224 in Cloudflare Workers (workerd),
// so implement it manually to stay compatible with real Trojan clients (56-char hex).
const SHA224_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA224_H = new Uint32Array([
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
]);

function sha224(data: Uint8Array): string {
    // Message padding: append 0x80, then zeros until total length ≡ 0 (mod 64)
    // with room for the final 8 bytes of big-endian bit length (two 32-bit words).
    const bitLen = data.byteLength * 8;
    const total = (data.byteLength + 1 + 8 + 63) & ~63;

    const msg = new Uint8Array(total);
    msg.set(data);
    msg[data.byteLength] = 0x80;

    const view = new DataView(msg.buffer);
    const bitLenHigh = Math.floor(bitLen / 0x100000000);
    const bitLenLow = bitLen >>> 0;
    view.setUint32(total - 8, bitLenHigh, false);
    view.setUint32(total - 4, bitLenLow, false);

    const h = SHA224_H.slice();
    const w = new Uint32Array(64);

    function rotr(x: number, n: number): number {
        return (x >>> n) | (x << (32 - n));
    }

    for (let i = 0; i < total; i += 64) {
        for (let t = 0; t < 16; t++) {
            w[t] = view.getUint32(i + t * 4, false);
        }
        for (let t = 16; t < 64; t++) {
            const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
            const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
            w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
        }

        let a = h[0], b = h[1], c = h[2], d = h[3];
        let e = h[4], f = h[5], g = h[6], hh = h[7];

        for (let t = 0; t < 64; t++) {
            const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const ch = (e & f) ^ (~e & g);
            const t1 = (hh + S1 + ch + SHA224_K[t] + w[t]) >>> 0;
            const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) >>> 0;

            hh = g;
            g = f;
            f = e;
            e = (d + t1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (t1 + t2) >>> 0;
        }

        h[0] = (h[0] + a) >>> 0;
        h[1] = (h[1] + b) >>> 0;
        h[2] = (h[2] + c) >>> 0;
        h[3] = (h[3] + d) >>> 0;
        h[4] = (h[4] + e) >>> 0;
        h[5] = (h[5] + f) >>> 0;
        h[6] = (h[6] + g) >>> 0;
        h[7] = (h[7] + hh) >>> 0;
    }

    // SHA-224 output: first 7 state words (28 bytes) as 56 lowercase hex chars.
    let hex = '';
    for (let i = 0; i < 7; i++) {
        hex += h[i].toString(16).padStart(8, '0');
    }
    return hex;
}

async function hashPassword(password: string): Promise<string> {
    const encoder = new TextEncoder();
    const data = encoder.encode(password);
    return sha224(data);
}

// ===== 测速站点检测 + 本地 204 响应（对齐 cfnew L4974-5008）=====

export function isSpeedTestSite(hostname: string): boolean {
    const speedTestDomains = ['speed.cloudflare.com', 'cp.cloudflare.com'];
    hostname = hostname.toLowerCase();
    return speedTestDomains.some(domain => hostname === domain || hostname.endsWith('.' + domain));
}

export function buildWsLocal204Response(respHeader: Uint8Array | null): Uint8Array {
    const wsLocal204 = new TextEncoder().encode(
        'HTTP/1.1 204 No Content\r\n' +
        'Content-Length: 0\r\n' +
        'Connection: keep-alive\r\n' +
        '\r\n'
    );
    if (!respHeader || respHeader.byteLength === 0) return wsLocal204;
    const response = new Uint8Array(respHeader.byteLength + wsLocal204.byteLength);
    response.set(respHeader, 0);
    response.set(wsLocal204, respHeader.byteLength);
    return response;
}

function parseDNSQueryInfo(packet: Uint8Array): { domain: string; qtype: number; qclass: number } | null {
    if (packet.length < 12) return null;
    let offset = 12; // skip DNS header
    let domain = '';
    while (offset < packet.length) {
        const labelLen = packet[offset];
        if (labelLen === 0) { offset++; break; }
        if ((labelLen & 0xC0) === 0xC0) { offset += 2; break; } // compression pointer
        offset++;
        if (offset + labelLen > packet.length) return null;
        if (domain) domain += '.';
        domain += String.fromCharCode(...packet.slice(offset, offset + labelLen));
        offset += labelLen;
    }
    if (offset + 4 > packet.length) return null;
    const qtype = (packet[offset] << 8) | packet[offset + 1];
    const qclass = (packet[offset + 2] << 8) | packet[offset + 3];
    return { domain, qtype, qclass };
}

function parseDNSResponseTTL(packet: Uint8Array): number {
    if (packet.length < 12) return 300;
    let offset = 12;
    const qdcount = (packet[4] << 8) | packet[5];
    const ancount = (packet[6] << 8) | packet[7];
    // Skip question section
    for (let i = 0; i < qdcount; i++) {
        while (offset < packet.length && packet[offset] !== 0) {
            if ((packet[offset] & 0xC0) === 0xC0) { offset += 2; break; }
            offset += packet[offset] + 1;
        }
        if (offset < packet.length && packet[offset] === 0) offset++;
        offset += 4; // qtype + qclass
    }
    // Parse answer section — find min TTL
    let minTTL = 86400;
    for (let i = 0; i < ancount; i++) {
        if (offset >= packet.length) break;
        if ((packet[offset] & 0xC0) === 0xC0) offset += 2;
        else { while (offset < packet.length && packet[offset] !== 0) offset += packet[offset] + 1; offset++; }
        if (offset + 10 > packet.length) break;
        offset += 2; // type
        offset += 2; // class
        const ttl = (packet[offset] << 24) | (packet[offset + 1] << 16) | (packet[offset + 2] << 8) | packet[offset + 3];
        if (ttl > 0) minTTL = Math.min(minTTL, ttl);
        offset += 4; // ttl
        const rdlength = (packet[offset] << 8) | packet[offset + 1];
        offset += 2 + rdlength;
    }
    return minTTL;
}

// ===== 模块级 DNS 响应缓存（对齐 cfnew 域名系统缓存映射）=====
interface DNSCacheEntry {
    response: Uint8Array;
    expiresAt: number;
}
const globalDNSCache = new Map<string, DNSCacheEntry>();
const DNS_CACHE_MAX = 1024;

function setDNSCache(dnsPayload: Uint8Array) {
    const ancount = (dnsPayload[6] << 8) | dnsPayload[7];
    if (ancount === 0) return; // NXDOMAIN or empty — don't cache
    const cacheInfo = parseDNSQueryInfo(dnsPayload);
    if (cacheInfo && dnsPayload.length >= 2) {
        const key = `${cacheInfo.domain}|${cacheInfo.qtype}|${cacheInfo.qclass}`;
        // 插入前腾位置（传 MAX-1），插入后不超过 DNS_CACHE_MAX
        evictOldest(globalDNSCache, DNS_CACHE_MAX - 1);
        const ttl = parseDNSResponseTTL(dnsPayload);
        const expiresAt = Date.now() + Math.min(86400, Math.max(60, ttl)) * 1000;
        globalDNSCache.set(key, { response: dnsPayload, expiresAt });
    }
}

function getDNSCache(dnsQueryPacket: Uint8Array): Uint8Array | null {
    const info = parseDNSQueryInfo(dnsQueryPacket);
    if (!info) return null;
    const key = `${info.domain}|${info.qtype}|${info.qclass}`;
    const cached = globalDNSCache.get(key);
    if (cached && Date.now() < cached.expiresAt) {
        // 对齐 cfnew L5425：复制缓存响应并将事务 ID 替换为当前查询的 ID
        const resp = new Uint8Array(cached.response.length);
        resp.set(cached.response);
        if (dnsQueryPacket.length >= 2) {
            resp[0] = dnsQueryPacket[0];
            resp[1] = dnsQueryPacket[1];
        }
        return resp;
    }
    if (cached) {
        globalDNSCache.delete(key);
    }
    return null;
}

/**
 * 建立 DNS-over-TCP 上游（8.8.4.4:53），含 5s 建连超时。
 *
 * B-16：抽成函数是为了让「socket 被上游关掉后重建」复用同一段建连+超时+失败清理逻辑 ——
 * 否则 VLESS/Trojan × 首次/重建 = 四份逐字重复的建连代码。失败时先就地关闭再抛：
 * 此时这条 socket 还没登记清理钩子（WS 也没关），不关就是半开残留（F-11）。
 */
async function connectDnsUpstream(label: 'VLESS' | 'Trojan', log: ScopedLogFn, fetcher?: any): Promise<Socket> {
    const socket = connectTCP({ hostname: '8.8.4.4', port: 53 }, fetcher);
    try {
        await Promise.race([
            socket.opened,
            new Promise((_, reject) => setTimeout(() => reject(new Error('DNS connect timeout')), 5000))
        ]);
    } catch (connectError) {
        // F-11：建连超时/失败时这条 socket 还没登记清理钩子（WS 也没关），必须就地关闭，否则残留半开连接
        safeCloseTcpSocket(socket);
        throw connectError;
    }
    log(`${label} DNS TCP connected to 8.8.4.4:53`, '', 'debug');
    return socket;
}

/**
 * DNS-over-TCP 响应泵（VLESS / Trojan 共用）：按 2 字节大端长度前缀拆包 → 交 onMessage 构造响应帧 →
 * 写全局 DNS 缓存 → 裁剪残余缓冲。协议差异（帧格式、是否首次带 VL 头）全部由 onMessage 承担。
 *
 * 逐字对齐原两份实现的细节，别顺手简化：
 *  - 溢出（> 64KB）时打日志并退出循环，残余缓冲不清理（连接即将被关）；
 *  - 拆包只处理完整的长度前缀帧，半包留在 dnsBuffer 里等下一块；
 *  - onMessage 在写缓存**之前**调用 —— 帧发送顺序与缓存写入顺序维持原样；
 *  - reader 由调用方取得并传入（两侧获取时机不同，保持在原处）；
 *  - 全程 fire-and-forget（调用方不 await），异常只记日志，finally 里 releaseLock。
 *  - `onClosed` 是 B-16 的挂点：上游 `done` 时回调一次，调用方据此打「socket 已死」标记。
 */
async function pumpTcpDnsMessages(
    reader: ReadableStreamDefaultReader<Uint8Array>,
    label: 'VLESS' | 'Trojan',
    log: ScopedLogFn,
    onMessage: (dnsPayload: Uint8Array) => void,
    onClosed?: () => void
): Promise<void> {
    let dnsBuffer = new Uint8Array(0);
    const DNS_MAX_BUF = 65536;

    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) {
                // B-16：上游 idle 超时/重置会把这条 DNS TCP 连接关掉。改动前这里静默 break，
                // 于是下一次 write 直接抛「不可写」并被上行泵当成隧道级失败 → 整条 WS 被杀。
                // 这行日志是「为什么下一个查询会重新建连」的唯一线索。
                log(`${label} DNS upstream closed by peer`);
                onClosed?.();
                break;
            }

            const chunk = value as Uint8Array;
            if (dnsBuffer.length + chunk.length > DNS_MAX_BUF) {
                log(`${label} DNS buffer overflow`, '', 'warning');
                // B-16：泵就此退出、socket 却还活着 —— 后续查询会被静默黑洞（写成功、永无响应）。
                // 标死它，让下一次写触发重建，而不是留一条「能写不能读」的上游。
                onClosed?.();
                break;
            }

            // Reassemble
            const newBuffer = new Uint8Array(dnsBuffer.length + chunk.length);
            newBuffer.set(dnsBuffer);
            newBuffer.set(chunk, dnsBuffer.length);
            dnsBuffer = newBuffer;

            // Parse TCP DNS messages (2-byte length prefix)
            let offset = 0;
            while (offset + 2 <= dnsBuffer.length) {
                const dnsLength = (dnsBuffer[offset] << 8) | dnsBuffer[offset + 1];
                const dnsStart = offset + 2;
                const dnsEnd = dnsStart + dnsLength;

                if (dnsEnd > dnsBuffer.length) break; // incomplete message

                const dnsPayload = dnsBuffer.slice(dnsStart, dnsEnd);

                onMessage(dnsPayload);

                // Save to global DNS cache
                setDNSCache(dnsPayload);

                offset = dnsEnd;
            }

            // Keep remaining buffer
            if (offset < dnsBuffer.length) {
                dnsBuffer = dnsBuffer.slice(offset);
            } else {
                dnsBuffer = new Uint8Array(0);
            }
        }
    } catch (e) {
        // B-16：读错误（RST / 半开）与干净 EOF 一样让上游 socket 失效。原实现只记一行日志 →
        // 下一次 write 会抛进上行泵，被当成**隧道级**错误把整条 WS 杀掉 —— 正是本条要消灭的现象，
        // 而 RST 并不比空闲 EOF 少见。标记失效后下一次查询会自动重建（见 openDnsUpstream）。
        log(`${label} DNS response error: ` + e, '', 'warning');
        onClosed?.();
    } finally {
        // F-11：teardown 由外部 close 驱动，此时 reader 已无未决读；仍包 try/catch 以防重复释放
        try { reader.releaseLock(); } catch { /* already released */ }
    }
}

/**
 * R-09：UDP-DNS 上游（TCP 8.8.4.4:53）的**唯一**一份生命周期管理。
 *
 * VLESS 与 Trojan 两个分支此前各写一份「holder + dnsSocketDead + 清理钩子 + openDnsUpstream 外壳」，
 * 12 行逐字相同、只有 label 与响应帧格式不同 —— 于是 B-16 那套「上游关闭 → 置失效标记 →
 * 写入口重建」必须在两处**同时**正确，任何一侧漂移都会退化成「一次空闲期上游关闭打死整条 WS」。
 * 现在两侧只提供帧工厂（onFrame），其余都在这里：
 *  - 清理钩子**只登记一次**：registerWsCleanup 按函数引用去重，若每次重建换新闭包，
 *    钩子表会随重连次数增长；钩子里取的是 holder 的**当前**值，所以重建后只关最新那条；
 *  - 重建失败直接向上抛 —— 由调用方走上行泵的隧道级收口，与「写失败」同一条路径
 *    （只有一次重建失败就整条 WS 收口，不在这里做重试）；
 *  - B-16 的 onClosed 语义（含 catch 与 overflow 两处）原样透传给 pumpTcpDnsMessages。
 */
function createDnsUpstream(
    webSocket: WebSocket,
    label: 'VLESS' | 'Trojan',
    log: ScopedLogFn,
    onFrame: (dnsPayload: Uint8Array) => void,
    fetcher?: any
) {
    const holder: { socket: Socket | null; writer: WritableStreamDefaultWriter<Uint8Array> | null } = {
        socket: null,
        writer: null
    };
    let dead = false;

    /** 建连 + writer + 响应泵（首次与重建共用同一段） */
    const open = async () => {
        const socket = await connectDnsUpstream(label, log, fetcher);
        const writer = socket.writable.getWriter();
        holder.socket = socket;
        holder.writer = writer;
        dead = false;
        pumpTcpDnsMessages(socket.readable.getReader(), label, log, onFrame, () => {
            // 上游已关：置「已死」标记 + 就地关掉这条半死 socket。**不在这里重连** ——
            // 重建要换 socket + writer + 响应泵，放在 write() 入口才有调用方在等结果，
            // 失败也才能按上行泵的既有路径收口。
            dead = true;
            if (holder.socket === socket) {
                holder.socket = null;
                holder.writer = null;
            }
            safeCloseTcpSocket(socket);
        });
    };

    // F-11：UDP DNS 复用的 TCP socket 不在 remoteSocketWrapper 纳管范围内（WS 关闭时无人关它），
    // 在此登记到 WS teardown 钩子：关闭后读循环因 done/error 退出并释放 reader 锁。
    registerWsCleanup(webSocket, () => {
        const writer = holder.writer;
        const socket = holder.socket;
        holder.writer = null;
        holder.socket = null;
        try { writer?.releaseLock(); } catch { /* 有未决写时释放会抛，忽略（socket 即将关闭） */ }
        safeCloseTcpSocket(socket);
    });

    return {
        open,
        /**
         * 写一帧 TCP-DNS 报文（调用方已带上 2 字节长度前缀）。
         * B-16：上游已死就先重建（socket + writer + 响应泵）；重建失败在这里向上抛 ——
         * 与改动前的「写失败」同一条收口路径，只是不再因为一次空闲期的上游关闭而误杀隧道。
         */
        async write(frame: Uint8Array) {
            if (dead || !holder.writer) await open();
            await holder.writer!.write(frame);
        }
    };
}

// 导出给 XHTTP 入站复用：UDP(DNS) 帧的拆包/缓存/回填只有这一份实现（含 F-12 兼容形态与全局 DNS 缓存），
// XHTTP 只需提供一个把「下行帧」写进响应体的假 WebSocket，不必再复制一套 DNS 逻辑。
export async function handleUDPOutBound(webSocket: WebSocket, VLResponseHeader: Uint8Array<ArrayBuffer> | null, log: ScopedLogFn, protocol: 'vless' | 'trojan', fetcher?: any, trAddrHeader?: Uint8Array) {
    if (protocol === 'vless') {
        // VLESS UDP DNS: TCP socket to 8.8.4.4:53 with caching (cfnew style)
        let isVLHeaderSent = false;

        // R-09：建连/重建/清理钩子统一由 createDnsUpstream 承担，这里只给「响应帧怎么拼」。
        // B-16：上游把这条 DNS TCP socket 关掉后必须重建 —— 失效的只是 DNS 上游，而「写失败」
        // 在上行泵里是隧道级错误（整条 WS 被 teardown）。
        const dnsUpstream = createDnsUpstream(webSocket, 'VLESS', log, (dnsPayload) => {
            // Build VLESS UDP frame: VLResponseHeader (first only) + [2B length BE] + raw DNS payload
            const lenHi = (dnsPayload.length >> 8) & 0xff;
            const lenLo = dnsPayload.length & 0xff;
            if (isVLHeaderSent) {
                const frame = new Uint8Array(2 + dnsPayload.length);
                frame[0] = lenHi;
                frame[1] = lenLo;
                frame.set(dnsPayload, 2);
                if (webSocket.readyState === WS_READY_STATE_OPEN) {
                    webSocket.send(frame.buffer);
                }
            } else {
                // First response includes VL header
                const frame = new Uint8Array(VLResponseHeader!.length + 2 + dnsPayload.length);
                frame.set(VLResponseHeader!, 0);
                frame[VLResponseHeader!.length] = lenHi;
                frame[VLResponseHeader!.length + 1] = lenLo;
                frame.set(dnsPayload, VLResponseHeader!.length + 2);
                if (webSocket.readyState === WS_READY_STATE_OPEN) {
                    webSocket.send(frame.buffer);
                }
                isVLHeaderSent = true;
            }
        }, fetcher);

        await dnsUpstream.open();

        return {
            async write(chunk: ArrayBuffer) {
                const data = new Uint8Array(chunk);
                // data = [2B length BE][DNS message] (VLESS UDP payload). Strip the 2-byte
                // length prefix so parseDNSQueryInfo parses the DNS header at offset 0.
                // B-17：调用方保证一次 write 正好是一整帧（不以 chunk 边界为准），见 xp/handler.ts
                // 的 pumpUdpUplink 与 WS 上行泵。
                const dnsPacket = data.length >= 2 ? data.subarray(2) : data;
                // Cache lookup: parse DNS query to get domain|qtype|qclass
                const cachedResp = getDNSCache(dnsPacket);
                if (cachedResp) {
                    // Cache hit: send cached response directly to client (align cfnew L5495)
                    const lenHi = (cachedResp.length >> 8) & 0xff;
                    const lenLo = cachedResp.length & 0xff;
                    if (isVLHeaderSent) {
                        const frame = new Uint8Array(2 + cachedResp.length);
                        frame[0] = lenHi;
                        frame[1] = lenLo;
                        frame.set(cachedResp, 2);
                        if (webSocket.readyState === WS_READY_STATE_OPEN) {
                            webSocket.send(frame.buffer);
                        }
                    } else {
                        const frame = new Uint8Array(VLResponseHeader!.length + 2 + cachedResp.length);
                        frame.set(VLResponseHeader!, 0);
                        frame[VLResponseHeader!.length] = lenHi;
                        frame[VLResponseHeader!.length + 1] = lenLo;
                        frame.set(cachedResp, VLResponseHeader!.length + 2);
                        if (webSocket.readyState === WS_READY_STATE_OPEN) {
                            webSocket.send(frame.buffer);
                        }
                        isVLHeaderSent = true;
                    }
                    return; // cache hit — do NOT forward to DNS socket
                }
                // Cache miss: forward to DNS socket. data already carries the 2-byte
                // TCP DNS length prefix (VLESS UDP payload), so write it directly (align cfnew L5506).
                // B-16：上游已死由 dnsUpstream.write 内部先重建（见 createDnsUpstream）。
                await dnsUpstream.write(data);
            },
        };
    } else {
        // Trojan UDP DNS: Parse Trojan UDP packets, forward to 8.8.4.4:53 via TCP, reconstruct responses
        let currentRequestHeader: Uint8Array | null = null; // Stores addrType + addr + port from request

        // R-09：同 VLESS —— 建连/重建/清理钩子共用 createDnsUpstream，这里只给响应帧格式。
        // 帧形态：[addrType + addr + port] + [2B length BE] + [0x0d, 0x0a] + [payload]
        const dnsUpstream = createDnsUpstream(webSocket, 'Trojan', log, (dnsPayload) => {
            if (currentRequestHeader) {
                const frame = new Uint8Array(
                    currentRequestHeader.length + 4 + dnsPayload.length
                );
                frame.set(currentRequestHeader, 0);
                frame[currentRequestHeader.length] = (dnsPayload.length >> 8) & 0xff;
                frame[currentRequestHeader.length + 1] = dnsPayload.length & 0xff;
                frame[currentRequestHeader.length + 2] = 0x0d;
                frame[currentRequestHeader.length + 3] = 0x0a;
                frame.set(dnsPayload, currentRequestHeader.length + 4);
                if (webSocket.readyState === WS_READY_STATE_OPEN) {
                    webSocket.send(frame.buffer);
                }
            }
        }, fetcher);

        await dnsUpstream.open();

        // F-12：请求头已给出目标地址（ATYP+ADDR+PORT），首个 UDP 包可能省略地址头，用它预置响应帧头；
        // 否则响应帧无从构建（原实现 currentRequestHeader 只在收到带地址头的包后才置位）
        if (trAddrHeader) currentRequestHeader = trAddrHeader;

        return {
            async write(chunk: ArrayBuffer) {
                const data = new Uint8Array(chunk);
                
                // Parse incoming Trojan UDP packet:
                // 规范形态：addrType (1B) + addr + port (2B) + payloadLen (2B) + CRLF (2B) + payload
                // F-12 兼容形态：首个 UDP 包可能省略地址头（目标地址已在请求头里给出），
                //   即 payloadLen (2B) + CRLF (2B) + payload。原实现 data[0] 非 1/3/4 即静默 return，
                //   首个 DNS 查询因此被丢弃；此处用请求头地址头补齐，响应帧仍能正确回填。
                // 另：rawClientData 取自请求头端口字段之后，部分客户端会把请求收尾的 CRLF 一并计入，
                // 故先跳过可选的前置 CRLF（ATYP 取值 1/3/4，不可能与 0x0d 冲突），再判定形态。
                let base = 0;
                if (data.length >= 2 && data[0] === 0x0d && data[1] === 0x0a) base = 2;

                let addrLen = 0;
                if (data[base] === 1) addrLen = 4;
                else if (data[base] === 4) addrLen = 16;
                else if (data[base] === 3) {
                    if (data.length < base + 2) return;
                    addrLen = 1 + data[base + 1];
                }

                let addrHeader: Uint8Array;
                let lenIndex: number;
                if (addrLen) {
                    const portIdx = base + 1 + addrLen;
                    if (data.length < portIdx + 6) return;

                    addrHeader = data.slice(base, portIdx + 2); // addrType + addr + port
                    lenIndex = portIdx + 2;
                } else {
                    // 无地址头形态：[payloadLen][CRLF][payload]
                    if (!currentRequestHeader || data.length < base + 4
                        || data[base + 2] !== 0x0d || data[base + 3] !== 0x0a) {
                        log('Trojan UDP: packet without address header and no valid request header, dropped', '', 'warning');
                        return;
                    }
                    addrHeader = currentRequestHeader;
                    lenIndex = base;
                }

                currentRequestHeader = addrHeader;

                const payloadLen = (data[lenIndex] << 8) | data[lenIndex + 1];
                const payloadStart = lenIndex + 4; // skips length(2B) + CRLF(2B)
                const payloadEnd = payloadStart + payloadLen;
                if (data.length < payloadEnd) return;

                const dnsQuery = data.slice(payloadStart, payloadEnd);

                // Check global DNS cache
                const cachedResp = getDNSCache(dnsQuery);
                if (cachedResp) {
                    // Cache hit: send Trojan UDP response frame directly
                    const frame = new Uint8Array(addrHeader.length + 4 + cachedResp.length);
                    frame.set(addrHeader, 0);
                    frame[addrHeader.length] = (cachedResp.length >> 8) & 0xff;
                    frame[addrHeader.length + 1] = cachedResp.length & 0xff;
                    frame[addrHeader.length + 2] = 0x0d;
                    frame[addrHeader.length + 3] = 0x0a;
                    frame.set(cachedResp, addrHeader.length + 4);
                    if (webSocket.readyState === WS_READY_STATE_OPEN) {
                        webSocket.send(frame.buffer);
                    }
                    return;
                }

                // Cache miss: add 2-byte TCP DNS length prefix and forward to 8.8.4.4:53
                const prefixed = new Uint8Array(dnsQuery.length + 2);
                prefixed[0] = (dnsQuery.length >> 8) & 0xff;
                prefixed[1] = dnsQuery.length & 0xff;
                prefixed.set(dnsQuery, 2);
                // B-16：上游已死由 dnsUpstream.write 内部先重建（见 createDnsUpstream）
                await dnsUpstream.write(prefixed);
            },
        };
    }
}
