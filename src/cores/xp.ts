import { generateWsPath, getXPaddingIdentifier } from '@utils';
import { logger } from '@logger';

/**
 * XHTTP 传输模式。
 *
 * 固定用 `stream-one`：同一个 HTTP POST 流同时承载上行与下行，是 Xray / mihomo 等内核
 * 支持度最广、语义最简单的一档。`packet-up` / `stream-up` 需要额外的流映射与多请求拼装，
 * worker 侧的 XHTTP 入站也没有实现这些分支，写进订阅会得到连不上的节点，因此不做可配置。
 */
export const XP_MODE = 'stream-one';

/**
 * 订阅侧 XHTTP 节点的路径。
 *
 * 为什么规则是这样：
 * - worker 的 XHTTP 入站**不校验**路径的字面值（只按 HTTP 方法 + 路径白名单判定），
 *   根路径 `/` 与 uuid 前 8 位都在白名单里，所以路径在这里纯粹是伪装面，不承担协议功能；
 * - 「节点随机路径」开启时直接复用 WS 的随机字典路径：一方面让同一份订阅里两种传输的
 *   路径呈现同一类人类可读形态，另一方面与 WS 节点**共用同一个 usedPaths 集合**，
 *   从而保证同一次生成中任意两个节点的路径互不相同（跨传输也不撞车）；
 * - 关闭随机路径时收敛到根路径 `/`，与 WS 关闭态（`/?ed=…` 的根路径形态）保持一致，
 *   并且不把 UUID 片段暴露在 URL 里 —— 参考实现用的是 `/${uuid.slice(0, 8)}`，
 *   那会把 8 个 UUID 字符写进可被旁观者收集的请求路径，本实现刻意不这么做，
 *   服务端白名单两种都放行，功能上无差别。
 * - 返回值是**纯路径**。raw URI 的 `path` 参数与 Xray JSON 的 `xhttpSettings.path` 会拼
 *   `?ed=<阈值>`（Xray 会把 path 拆成路径 + query，与其它 raw 协议同形）；
 *   mihomo 的 `xhttp-opts.path` 必须保持纯路径（拼 `?ed=` 会让 mihomo 连不上）；
 *   sing-box 不生成 XHTTP 节点（见其 configs.ts 注释）。
 *
 * @param randomPath 面板「节点随机路径」开关（settings.randomPath）的当前值
 * @param usedPaths  同一次生成中的已占用路径集合，与 WS 节点共享；开启随机路径时才写入
 */
export function buildXpNodePath(randomPath: boolean, usedPaths?: Set<string>): string {
    // 关闭随机路径：统一根路径，且不占用 usedPaths（与 generateWsPath 关闭态语义一致，
    // 否则会把 '/' 也标记为已占用，虽然无实际影响但语义上不该参与去重）。
    if (!randomPath) return '/';

    // 开启随机路径：交给 WS 同一个生成器，共用 usedPaths 保证跨节点、跨传输唯一。
    // 该函数自身也兜底了 settings.randomPath === false 的情况（返回 '/'），不会抛错。
    return generateWsPath(usedPaths);
}

/**
 * XMUX 单值：数字，或 `from-to` 范围串（内核每次在上限内随机取值）。
 * 两侧必须是数字且 from ≤ to —— 这个对象会被原样写进订阅，写错等于让客户端内核解析失败。
 */
type XpXmuxValue = number | string;

/**
 * XMUX（XHTTP 的 H2 / H3 连接复用）参数。
 *
 * 六个键名取自 Xray 官方 XHTTPObject 的 `extra.xmux`（camelCase），**不能改名**：
 * raw URI 的 `extra` 参数与 Xray JSON 的 `xhttpSettings.extra.xmux` 都按这份键名下发。
 */
type XpXmux = Record<string, XpXmuxValue>;

/**
 * 出厂预设（按业主指定）：**封顶连接数**形状 —— `maxConnections: "1-4"` + `maxConcurrency: 0`，
 * 即每 1~4 条底层 H2 连接承载全部代理连接，底层连接数封顶 4，`maxConcurrency` 不生效。
 *
 * 形态（改值前务必读懂，这组不是「按并发数自动开连接」的形状）：
 *   - `maxConnections: "1-4"` + `maxConcurrency: 0`：内核在 1~4 条底层 H2 连接之间随机取值封顶，
 *     多条并发代理连接复用这同一批底层连接。内核里这两项互斥，`0` 即「该项不生效」。
 *   - `cMaxReuseTimes: 0`：不复用次数上限。
 *   - `hMaxRequestTimes: "8-16"` / `hMaxReusableSecs: "560-590"`：每条底层连接复用 8~16 次、
 *     最多存活 560~590 秒。**两个范围值都是内核在区间内随机取值**，作用是错峰，不要改成定值。
 *   - `hKeepAlivePeriod: 9`：客户端每 9 秒发一次 H2 PING。
 *
 * 与该组相伴的取舍（业主已知并保留，不是笔误）：
 *   ① 底层连接数封顶很紧：单条连接被边缘/中间盒回收时，受影响的代理连接比例很高
 *      （连接数越少，单点回收的冲击越集中）；
 *   ② `hKeepAlivePeriod: 9` 只保活「底层 H2 连接」，**不会**刷新 Worker 侧的空闲计时
 *      （PING 不产生 POST body 字节）。空闲断流是另一条线：`XP_IDLE_TIMEOUT_S`，默认 39。
 * 想回到「按并发数自动开新连接」的形态（Xray 官方形状）只需用 env 覆盖
 * （值覆盖预设，不需要改代码）：
 *   `XP_XMUX=maxConnections=0,maxConcurrency=16-32,hMaxRequestTimes=600-900,hMaxReusableSecs=1800-3000,hKeepAlivePeriod=15`
 *
 * 为什么六项必须写全：官方 WARNING —— 任意一项填值后，其余项**不再取内核默认值**。
 * 只写一两项会把其它项变成 0（= 不限制），那比「不写」更危险。
 */
const XP_XMUX_PRESET: XpXmux = {
    maxConcurrency: 0,
    maxConnections: '2-3',
    cMaxReuseTimes: '16-32',
    hMaxRequestTimes: '8-16',
    hMaxReusableSecs: '560-590',
    hKeepAlivePeriod: 9
};

/** 解析单个值：纯数字 → number；`a-b`（a ≤ b）→ 原样字符串范围；其它 → null（非法） */
function parseXmuxValue(raw: string): XpXmuxValue | null {
    const m = /^(\d{1,7})(?:-(\d{1,7}))?$/.exec(raw.trim());
    if (!m) return null;
    const from = Number(m[1]);
    if (m[2] === undefined) return from;
    const to = Number(m[2]);
    return to < from ? null : `${from}-${to}`;
}

/**
 * `XP_XMUX` 的解析结果缓存，按**原始 env 串**做键。
 *
 * 为什么需要：订阅生成按节点逐个调用 `buildXpExtra`，一份 50 节点的订阅就是 50 次解析 ——
 * 更糟的是「非法项」告警会按节点刷屏（50 行同一条 warn），排障时反而找不到重点。
 * env 在同一 isolate 内几乎不变（改了也会因为 raw 串变了而重新解析），命中率接近 100%。
 */
let xmuxCache: { raw: string; value: XpXmux | undefined } | null = null;

/**
 * 从 env `XP_XMUX` 读连接复用（XMUX）配置。返回 undefined = 不下发（订阅里不出现 xmux）。
 *
 * 取值（顺序即判据）：
 *   - **未设 / 空串 → 出厂预设（默认启用，按业主指定）**；
 *   - `0` / `off` / `false` / `no` → 关闭（输出与引入本功能前逐字一致）；
 *   - `1` / `on` / `true` / `yes` / `default` → 出厂预设（与「未设」等价，保留只为显式化）；
 *   - `键=值,键=值` → 在预设上**覆盖**指定项（键名用 Xray 的 camelCase，值可写 `2-3` 范围）；
 *   - 任一项键名未知或值非法 → **整条关掉并告警**（fail-closed：宁可不下发，
 *     也不能因为一个拼写错误就静默下发一份用户以为改过的配置）。
 *
 * 互斥的那一对怎么覆盖（语义见上面预设的形态说明，这里只给写法）：
 * 想封顶连接数 → `maxConnections=1-4,maxConcurrency=0`（与当前预设同形）；
 * 想按并发数自动开新连接 → `maxConcurrency=16-32,maxConnections=0`（Xray 官方形状）。
 */
function buildXpXmux(): XpXmux | undefined {
    const raw = (globalThis as any).env?.XP_XMUX;
    const text = raw === undefined || raw === null ? '' : String(raw).trim();
    if (xmuxCache && xmuxCache.raw === text) return xmuxCache.value;

    const value = parseXmuxEnv(text);
    xmuxCache = { raw: text, value };
    return value;
}

/** `XP_XMUX` 的实际解析（无缓存；缓存与告警去重都在 buildXpXmux 里统一做） */
function parseXmuxEnv(text: string): XpXmux | undefined {
    // 显式关闭优先：`0` / `off` 等一律不下发
    if (/^(0|off|false|no)$/i.test(text)) return undefined;
    // 未设（空串）/ 显式开启 / 预设名 → 出厂预设
    if (!text || /^(1|on|true|yes|default)$/i.test(text)) return { ...XP_XMUX_PRESET };

    const result: XpXmux = { ...XP_XMUX_PRESET };
    for (const pair of text.split(',')) {
        const eq = pair.indexOf('=');
        const key = eq < 0 ? '' : pair.slice(0, eq).trim();
        const value = eq < 0 ? null : parseXmuxValue(pair.slice(eq + 1));
        if (!key || !(key in result) || value === null) {
            logger.warn(`[xp] XP_XMUX 含非法项「${pair.trim()}」，已关闭连接复用`);
            return undefined;
        }
        result[key] = value;
    }
    return result;
}

/**
 * mihomo 的等价参数：`xhttp-opts.reuse-settings`（v1.19.23 起，注释里写明 aka XMUX）。
 *
 * 三处差异必须逐字对上，否则 mihomo 会**静默**退回自己的默认值：
 *   - 键名是 kebab-case（maxConcurrency → max-concurrency）；
 *   - Range 类字段（前五项）在 mihomo 里是 **string** 类型 → 统一 String()；
 *   - h-keep-alive-period 是 int，保持数字。
 */
export function buildXpReuseSettings(): Record<string, string | number> | undefined {
    const xmux = buildXpXmux();
    if (!xmux) return undefined;
    const out: Record<string, string | number> = {};
    for (const key of Object.keys(xmux)) {
        const kebab = key === 'hKeepAlivePeriod'
            ? 'h-keep-alive-period'
            : key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
        out[kebab] = key === 'hKeepAlivePeriod' ? xmux[key] : String(xmux[key]);
    }
    return out;
}

/**
 * xPadding 伪装参数（XHTTP 抗指纹填充的约定对象）+ 可选的 XMUX 连接复用。
 *
 * 单一来源：raw URI 的 `extra` 参数与 xray JSON 的 `streamSettings.xhttpSettings.extra`
 * 必须逐字一致，否则同一份订阅在两类客户端上会填出不同的头名 / 键名，特征反而更显眼；
 * worker 的 XHTTP 入站也按同一份派生规则识别（`@utils#getXPaddingIdentifier`）。
 *
 * 头名 / 键名不写死、按 UUID 派生：固定字符串是最容易被指纹化的常量，
 * 而派生规则两端共享，既做到每个部署不同，又不引入额外配置项。
 *
 * `withXmux` 只在 xhttp 节点上为 true：VLESS 的 **WS** 节点也带同一份 padding extra，
 * 但 ws 没有 H2/H3 复用语义，把 xmux 写进 ws 链接只会被内核忽略（甚至让严格客户端解析失败）。
 */
export function buildXpExtra(userID: string, withXmux = false): Record<string, unknown> {
    const { header, key } = getXPaddingIdentifier(userID);

    const extra: Record<string, unknown> = {
        xPaddingObfsMode: true,
        xPaddingMethod: 'tokenish',
        // 填充放在「请求头里的 query 串」：伪装成一条普通的 GET/POST 查询参数，
        // 比放进 body 更接近被 CDN 大量转发的真实流量形态。
        xPaddingPlacement: 'queryInHeader',
        xPaddingHeader: header,
        xPaddingKey: key
    };

    // 连接复用按 env 开关附加：未开启时这个对象的键序与改动前逐字一致（含 JSON.stringify 的产物）
    const xmux = withXmux ? buildXpXmux() : undefined;
    if (xmux) extra.xmux = xmux;

    return extra;
}
