/**
 * tools/xp-inbound.test.mjs
 *
 * XHTTP 入站（HTTP POST / stream-one）的行为测试。运行：node tools/xp-inbound.test.mjs
 *
 * 为什么需要它：XHTTP 入站是「把 WS 的双向连接换成一次 HTTP POST」，它复用 WS 的出站/下行管道，
 * 但入口判定是全新的：POST 方法 + settings.xpConfigs 开关 + 路径白名单，三者同时成立才接管。
 * 这条判定最容易出的两类事故在 smoke 里都看不见：
 *   · 吞掉既有 POST 路由（/login/authenticate、/panel/...）——面板直接不可用；
 *   · 首包处理细节丢失（UUID 校验、0xED7F 填充剥离、跨 chunk 累积、UDP DNS 分支）——客户端连不上。
 * 所以这里把 worker.fetch 直接当入口驱动，逐条钉住这些分支。
 *
 * 打桩（与 ws-firstpacket.test.mjs 同范式）：
 *   · globalThis.connect 一调用即抛错 —— 「是否发生拨号」就是「首包是否被成功识别」的确定信号；
 *   · globalThis.fetch 返回一段固定 HTML —— 关闭开关时 POST / 会落到伪装反代，据此区分「伪装页」与「被接管」。
 *
 * 覆盖：
 *   1. xpConfigs=false：同样的 POST 不进入 XHTTP（伪装页 + 未拨号）；
 *   2. xpConfigs=true + 合法 VLESS 首包：接管并拨号，响应不是伪装页；
 *   3. 非法 UUID：400 且未拨号；
 *   4. 0xED7F 隐私填充首包：剥离后仍被识别；
 *   5. 首包拆成两个 chunk：跨 chunk 累积后仍被识别；
 *   6. POST /login/authenticate：开关打开也不被 XHTTP 吞掉（面板路由不变）；
 *   7. cmd=2/port=53（UDP DNS）：被识别并拨号；
 *   8. env 旋钮：XP_MAX_CONNECTIONS / XP_IDLE_TIMEOUT_S 的生效值与日志口径。
 *      （曾有一版「撞上限时淘汰最久无活动连接」的机制，已按业主决定撤销：上限只回 429。）
 *   9. 下行背压（XP_DOWNLINK_BACKPRESSURE）：默认开启、可关闭、窗口可调，且
 *      「客户端不读 → 后端不再被读」之后还能恢复（不能退化成死锁）。
 *
 * 前提：先构建过（npm run build，或快速版 NODE_ENV=mangle node scripts/build.js），
 * 本测试直接加载 .build/worker.reference.js（混淆前产物，行为等价且可读）。
 */
import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const BUNDLE = '.build/worker.reference.js';
const UUID = '11111111-2222-4333-8444-555555555555';
const TR_PASS = 'trojan-secret';
const SUB_PATH = 'xp-inbound-sub';
const ORIGIN = 'https://panel.example.com';

let failures = 0;
// 注意：下面会把 console.* 换成"只记录不打印"的桩，所以测试自己的结论必须走这个通道打印
const out = (...args) => process.stdout.write(args.join(' ') + '\n');
const check = (name, ok, detail = '') => {
    out(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `\n      ${detail}`}`);
    if (!ok) failures++;
};

/** VLESS 首包：ver(1) + uuid(16) + optLen(1) + cmd(1) + port(2) + atyp(1) + addr + payload */
function vlessPacket({ uuid = UUID, cmd = 1, port = 443, atyp = 1, addr = [203, 0, 113, 7], payload = [] } = {}) {
    const head = [0, ...uuid.split('-').join('').match(/../g).map((h) => parseInt(h, 16)), 0, cmd, port >> 8, port & 0xff, atyp];
    const body = atyp === 1 ? addr : atyp === 2 ? [0] : atyp === 3 ? new Array(16).fill(0) : [];
    return Uint8Array.from([...head, ...body, ...payload]);
}

/** 给首包加 0xED7F 隐私填充：[0xED,0x7F][padLen 2B 大端][padLen 字节填充][VLESS…] */
function withPrivacyPadding(packet, padLen = 64) {
    return Uint8Array.from([0xED, 0x7F, (padLen >> 8) & 0xff, padLen & 0xff, ...new Array(padLen).fill(0x41), ...packet]);
}

function makeKv(seed = {}) {
    const store = new Map(Object.entries(seed));
    return {
        store,
        async get(key, opts) {
            const value = store.has(key) ? store.get(key) : null;
            if (value === null) return null;
            if (opts && opts.type === 'json') return typeof value === 'string' ? JSON.parse(value) : value;
            return value;
        },
        async put(key, value) { store.set(key, value); },
        async delete(key) { store.delete(key); },
        async list() { return { keys: [], list_complete: true, cursor: '' }; }
    };
}

if (!existsSync(BUNDLE)) {
    console.error(`找不到 ${BUNDLE} —— 请先构建：npm run build`);
    process.exit(1);
}

// ── 桩：出站网络；必须早于 bundle 导入
globalThis.fetch = async () =>
    new Response('<!DOCTYPE html><html><body>stub camouflage page</body></html>', {
        headers: { 'content-type': 'text/html; charset=utf-8' }
    });

let connectCalls = 0;
globalThis.connect = () => {
    connectCalls++;
    throw new Error('connect() is not available in the test harness');
};

const logs = [];
const originalConsole = {};
for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
    originalConsole[level] = console[level];
    console[level] = (...args) => { logs.push(args.map((a) => (a && a.message) ? a.message : String(a)).join(' ')); };
}

const handler = (await import(pathToFileURL(BUNDLE).href)).default;
const ctx = { waitUntil() {}, passThroughOnException() {} };

/** seed 一次：让 worker 把完整出厂设置写进 KV，后续每个用例只覆盖 xpConfigs。 */
const seedKv = makeKv();
const seedEnv = { UUID, TR_PASS, SUB_PATH, DOH_URL: 'https://cloudflare-dns.com/dns-query', FALLBACK: 'www.hcaptcha.com', kv: seedKv };
await handler.fetch(
    new Request(`${ORIGIN}/sub/raw/${SUB_PATH}?app=xray`, { headers: { Host: 'panel.example.com' } }),
    seedEnv,
    ctx
);
const baseSettings = JSON.parse(seedKv.store.get('proxySettings'));
// 本用例断言协议行为与日志文案；日志等级过滤由 tools/log-level.test.mjs 专项覆盖。
baseSettings.logLevel = 'debug';
check('出厂默认 xpConfigs=false（入站开关的默认态）', baseSettings.xpConfigs === false, `xpConfigs=${baseSettings.xpConfigs}`);

function makeEnv(settings) {
    return {
        UUID,
        TR_PASS,
        SUB_PATH,
        DOH_URL: 'https://cloudflare-dns.com/dns-query',
        FALLBACK: 'www.hcaptcha.com',
        kv: makeKv({ proxySettings: JSON.stringify(settings), proxySettings_ver: '1' })
    };
}

/**
 * 统一的 env 构造（runXp 与 env 旋钮用例共用）。
 * worker 的 kv-cache 是 isolate 级 5 分钟 TTL（globalThis.__kvCache）：本测试在同一进程里
 * 反复换 KV 内容，不清理就会一直命中第一次 seed 时的缓存，后续用例永远读不到
 * xpConfigs=true，全部静默落回伪装页。删掉它等价于「换一个新 isolate」——
 * 也正是 random-path.test.mjs 用「父进程 spawn 子进程」绕开的那个缓存。
 */
function envFor(xpConfigs, extra = {}) {
    delete globalThis.__kvCache;
    return { ...makeEnv({ ...baseSettings, xpConfigs }), ...extra };
}

/**
 * 发一次 POST 并收集观测值。
 * body 可以是 Uint8Array（单块）或 Uint8Array[]（多 chunk 的 ReadableStream）。
 */
async function runXp({ packet, chunks = null, path = '/', xpConfigs, method = 'POST' }) {
    connectCalls = 0;
    logs.length = 0;

    const env = envFor(xpConfigs);
    const init = { method, headers: { Host: 'panel.example.com' } };
    if (chunks) {
        init.body = new ReadableStream({
            start(controller) {
                for (const chunk of chunks) controller.enqueue(chunk);
                controller.close();
            }
        });
        init.duplex = 'half';
    } else if (method === 'POST') {
        init.body = packet;
    }

    const response = await handler.fetch(new Request(`${ORIGIN}${path}`, init), env, ctx);

    // 下行可能是永不结束的流（真实隧道）：读失败/超时都不影响断言，只留证据
    let text = '';
    let readError = null;
    try {
        text = await Promise.race([
            response.text(),
            new Promise((_, reject) => setTimeout(() => reject(new Error('response body timeout')), 2000))
        ]);
    } catch (error) {
        readError = error.message;
    }
    // 首包处理在其余异步链里，等它跑完（connect 桩同步抛错，通常几十毫秒内结束）
    await new Promise((resolve) => setTimeout(resolve, 120));

    return {
        status: response.status,
        contentType: response.headers.get('content-type') || '',
        text,
        readError,
        connectCalls,
        logs: [...logs]
    };
}

// ── 1) xpConfigs=false：同样的 POST 不进入 XHTTP 处理，落到伪装反代
let r = await runXp({ packet: vlessPacket(), xpConfigs: false });
check('xpConfigs=false：POST / 落到伪装页（未被 XHTTP 接管）',
    r.status === 200 && /text\/html/.test(r.contentType) && r.text.includes('stub camouflage page'),
    `status=${r.status} ct=${r.contentType} text=${String(r.text).slice(0, 80)} readError=${r.readError}`);
check('xpConfigs=false：未发生任何拨号', r.connectCalls === 0, `connectCalls=${r.connectCalls}`);
check('xpConfigs=false：响应不是 XHTTP 的 400 Bad Request',
    !(r.status === 400 && r.text.includes('Bad Request')),
    `status=${r.status} text=${String(r.text).slice(0, 80)}`);

// ── 2) xpConfigs=true + 合法 VLESS 首包：接管并拨号，响应不是伪装页
r = await runXp({ packet: vlessPacket(), xpConfigs: true });
check('xpConfigs=true：合法 VLESS 首包被识别（发生拨号）', r.connectCalls > 0,
    `connectCalls=${r.connectCalls} status=${r.status} logs=${r.logs.join(' | ')}`);
check('xpConfigs=true：处理被接管，出站全失败按网关错误收口（502 Bad Gateway）',
    r.status === 502, `status=${r.status} ct=${r.contentType} text=${String(r.text).slice(0, 80)} readError=${r.readError}`);

// ── 3) 非法 UUID：400 且未拨号
r = await runXp({ packet: vlessPacket({ uuid: '99999999-2222-4333-8444-555555555555' }), xpConfigs: true });
check('非法 UUID：400 Bad Request', r.status === 400, `status=${r.status} text=${String(r.text).slice(0, 80)}`);
check('非法 UUID：未发生拨号', r.connectCalls === 0, `connectCalls=${r.connectCalls}`);

// ── 4) 0xED7F 隐私填充首包：剥离后仍被识别
r = await runXp({ packet: withPrivacyPadding(vlessPacket()), xpConfigs: true });
check('0xED7F 填充首包：剥离后仍被识别（发生拨号）', r.connectCalls > 0,
    `connectCalls=${r.connectCalls} status=${r.status} logs=${r.logs.join(' | ')}`);
check('0xED7F 填充首包：按已识别处理（502，而非 400）', r.status === 502,
    `status=${r.status} text=${String(r.text).slice(0, 80)}`);

// ── 5) 首包被拆成两个 chunk：跨 chunk 累积后仍被识别
const splitPacket = vlessPacket();
r = await runXp({ chunks: [splitPacket.slice(0, 10), splitPacket.slice(10)], xpConfigs: true });
check('首包拆成两个 chunk：跨 chunk 累积后仍被识别（发生拨号）', r.connectCalls > 0,
    `connectCalls=${r.connectCalls} status=${r.status} logs=${r.logs.join(' | ')}`);
check('首包拆成两个 chunk：按已识别处理（502，而非 400）', r.status === 502,
    `status=${r.status} text=${String(r.text).slice(0, 80)}`);

// ── 6) 既有 POST 路由不被吞：/login/authenticate 即使在开关打开时也走登录处理器
r = await runXp({ packet: vlessPacket(), path: '/login/authenticate', xpConfigs: true });
check('POST /login/authenticate：未被 XHTTP 吞掉（未发生拨号）', r.connectCalls === 0,
    `connectCalls=${r.connectCalls} status=${r.status}`);
check('POST /login/authenticate：仍走登录路由（401 Wrong password，而非 XHTTP 的 400）',
    r.status === 401 && r.text.includes('Wrong password'),
    `status=${r.status} text=${String(r.text).slice(0, 120)}`);

// ── 7) cmd=2 / port=53（UDP DNS）：被识别并拨号（DNS 走 8.8.4.4:53 的 TCP socket）
r = await runXp({ packet: vlessPacket({ cmd: 2, port: 53, addr: [8, 8, 4, 4] }), xpConfigs: true });
check('UDP/53 首包：被识别（发生拨号）', r.connectCalls > 0,
    `connectCalls=${r.connectCalls} status=${r.status} logs=${r.logs.join(' | ')}`);
check('UDP/53 首包：DNS socket 建连失败按 500 收口（已进入 UDP 分支）', r.status === 500,
    `status=${r.status} text=${String(r.text).slice(0, 80)}`);

// ── 8) env 旋钮：XP_MAX_CONNECTIONS / XP_IDLE_TIMEOUT_S
// 需要一个「占着名额但不结束」的连接。注意：handleXp 会 **await 拨号完成**才返回 Response，
// 所以「connect 永不 settle」会把请求本身挂住（第一版就这么写，结果 top-level await 永不回来、
// 后续断言全没跑、退出码却是 0）。正确做法：拨号**成功**，但下行流永不产出/永不关闭 ——
// 连接因此一直 active，名额被占住，空闲看门狗也会在 1s 后自己收口。
globalThis.connect = () => ({
    opened: Promise.resolve(),
    closed: new Promise(() => {}),
    readable: new ReadableStream({ start() { /* 一字节都不产出，也不 close */ } }),
    writable: new WritableStream({ write() { return undefined; } }),
    close() {}
});
logs.length = 0;
const knobEnv = envFor(true, { XP_MAX_CONNECTIONS: '1', XP_IDLE_TIMEOUT_S: '1' });
// 关键：request body 必须**永不 close**。给一次性 body 时上行泵读完即 done → finally 里 terminate()，
// 名额会被立刻释放（当年就是这么错的：第二条请求拿到了 200 而不是 429）。
// 下行侧由上面的 connect 桩保证「拨号成功但永不产出」，所以连接会一直 active。
const heldResponse = await handler.fetch(new Request(`${ORIGIN}/`, {
    method: 'POST',
    headers: { Host: 'panel.example.com' },
    body: new ReadableStream({ start(controller) { controller.enqueue(vlessPacket()); } }),
    duplex: 'half'
}), knobEnv, ctx);
check('env：挂住的连接已接管（返回 200 流式响应）', heldResponse.status === 200, `status=${heldResponse.status}`);
const second = await handler.fetch(
    new Request(`${ORIGIN}/`, { method: 'POST', headers: { Host: 'panel.example.com' }, body: vlessPacket() }),
    knobEnv,
    ctx
);
check('env：XP_MAX_CONNECTIONS=1 时第二条连接被拒（429）', second.status === 429, `status=${second.status}`);
check('env：拒绝日志里是生效值 1（不是默认 128）',
    logs.some((l) => l.includes('已达并发上限 1 条')), `logs=${logs.slice(-3).join(' | ')}`);

// 空闲看门狗：1s 静默后应主动收口（轮询间隔按 timeout/2 自适应，最多 ~1.2s 内检测到）
await new Promise((resolve) => setTimeout(resolve, 1600));
check('env：XP_IDLE_TIMEOUT_S=1 生效（静默 1s 后主动收口）',
    logs.some((l) => l.includes('idle for 1000ms')), `logs=${logs.slice(-3).join(' | ')}`);

// ── 9) 下行背压（XP_DOWNLINK_BACKPRESSURE，默认开启）
// 造一条「被读一次才产出一块」的后端：worker 在后端方向上读走了多少字节，就是
// 「它有没有因为客户端不读而停下来」的直接证据。令牌桶用 WS_DOWNLINK_BPS=0 关掉，
// 所以观察到的「停 / 不停」只可能来自背压本身。
const BP_BLOCK = 64 * 1024;

function makeProducerSocket(maxBlocks) {
    let produced = 0;
    return {
        bytes: () => produced,
        socket: {
            opened: Promise.resolve(),
            closed: new Promise(() => {}),
            // type:'bytes' → 走 remoteSocketToWS 的 BYOB 读路径（与真实 socket 一致）
            readable: new ReadableStream({
                type: 'bytes',
                pull(controller) {
                    if (produced >= maxBlocks * BP_BLOCK) { controller.close(); return; }
                    produced += BP_BLOCK;
                    controller.enqueue(new Uint8Array(BP_BLOCK));
                }
            }),
            writable: new WritableStream({ write() { /* 上行丢弃 */ } }),
            close() {}
        }
    };
}

/**
 * 发一次 XHTTP 请求，观测「客户端不读时后端被读走多少字节」，再读走 readBlocks 块。
 * @param extraEnv 额外 env（WS_DOWNLINK_BPS 恒为 0：只看背压，不看令牌桶）
 * @param readBlocks 读走多少块响应体（0 = 完全不读）
 * @param holdMs 完全不读的持续时间（毫秒），用于观察「卡住」的诊断与行为
 */
async function runBackpressure(extraEnv, readBlocks, holdMs = 260) {
    const producer = makeProducerSocket(64);            // 上限 4MiB
    globalThis.connect = () => producer.socket;
    logs.length = 0;
    const response = await handler.fetch(new Request(`${ORIGIN}/`, {
        method: 'POST',
        headers: { Host: 'panel.example.com' },
        // 永不 close：上行泵不提前 terminate，连接才会一直挂着
        body: new ReadableStream({ start(controller) { controller.enqueue(vlessPacket()); } }),
        duplex: 'half'
    }), envFor(true, { WS_DOWNLINK_BPS: '0', ...extraEnv }), ctx);

    // 客户端完全不读：给下行泵足够时间跑到「该停」的位置
    await new Promise((resolve) => setTimeout(resolve, holdMs));
    const idleProduced = producer.bytes();

    let drained = 0;
    if (readBlocks > 0) {
        const reader = response.body.getReader();
        while (drained < readBlocks * BP_BLOCK) {
            const { done, value } = await reader.read();
            if (done) break;
            drained += value.byteLength;
        }
        await new Promise((resolve) => setTimeout(resolve, 80));   // 让下行泵补完这一轮
        reader.cancel().catch(() => { /* 收口，别把流挂在测试里 */ });
    }
    return { status: response.status, idleProduced, afterRead: producer.bytes(), drained, logs: [...logs] };
}

// 9a) 默认（不设该 env）：默认开启，客户端不读 → 只放到窗口（1024KiB = 16 块）就停
let bp = await runBackpressure({}, 0);
check('背压默认开启：客户端不读时后端停在窗口附近（≤18 块）',
    bp.status === 200 && bp.idleProduced > 0 && bp.idleProduced <= 18 * BP_BLOCK,
    `idleProduced=${bp.idleProduced} status=${bp.status} logs=${bp.logs.slice(-2).join(' | ')}`);

// 9b) 显式关闭：回到旧行为 —— 客户端不读也一路读下去（4MiB 全读走，只受积压兜底限制）
const bpOff = await runBackpressure({ XP_DOWNLINK_BACKPRESSURE: '0' }, 0);
check('XP_DOWNLINK_BACKPRESSURE=0：背压关闭（后端被读走 ≥1MiB）',
    bpOff.idleProduced >= 16 * BP_BLOCK,
    `idleProduced=${bpOff.idleProduced} status=${bpOff.status}`);

// 9c) 自定窗口 + 客户端恢复读取：既停得住，也要能继续跑（死锁会表现为 afterRead 不涨）
const bpSmall = await runBackpressure({ XP_DOWNLINK_BACKPRESSURE: '128' }, 8);
check('XP_DOWNLINK_BACKPRESSURE=128：窗口按 env 生效（不读时停在 ≤3 块）',
    bpSmall.idleProduced > 0 && bpSmall.idleProduced <= 3 * BP_BLOCK,
    `idleProduced=${bpSmall.idleProduced} status=${bpSmall.status}`);
check('背压不退化：客户端开始读之后后端继续被读（无死锁）',
    bpSmall.drained > 0 && bpSmall.afterRead > bpSmall.idleProduced,
    `drained=${bpSmall.drained} idle=${bpSmall.idleProduced} after=${bpSmall.afterRead}`);
check('背压路径在全速读取时不打「卡住」诊断',
    !bpSmall.logs.some((l) => l.includes('no pull for')),
    `logs=${bpSmall.logs.slice(-3).join(' | ')}`);

// 9d) 客户端长时间不读（超过 3s 诊断阈值）：只记一行诊断，**不**提前放开。
//     提前放开正是要避免的回归：客户端的正常缓冲暂停会变成「积压涨到上限再断流」。
const bpStall = await runBackpressure({ XP_DOWNLINK_BACKPRESSURE: '64' }, 0, 3400);
check('长时间不读：仍然停在水位（不提前放开）',
    bpStall.idleProduced > 0 && bpStall.idleProduced <= 2 * BP_BLOCK,
    `idleProduced=${bpStall.idleProduced}`);
check('长时间不读：打一行「no pull for」诊断（只诊断，不当成失败）',
    bpStall.logs.some((l) => l.includes('no pull for')),
    `logs=${bpStall.logs.slice(-3).join(' | ')}`);
check('长时间不读：连接没有被判成积压超限而收口',
    !bpStall.logs.some((l) => l.includes('downlink backlog exceeded')),
    `logs=${bpStall.logs.slice(-3).join(' | ')}`);

// 恢复抛错桩，保持与文件开头一致的桩语义
globalThis.connect = () => {
    connectCalls++;
    throw new Error('connect() is not available in the test harness');
};

for (const level of ['log', 'info', 'warn', 'error', 'debug']) console[level] = originalConsole[level];

out('');
out(failures === 0 ? 'xp-inbound: OK' : `xp-inbound: ${failures} 项失败`);
process.exit(failures === 0 ? 0 : 1);
