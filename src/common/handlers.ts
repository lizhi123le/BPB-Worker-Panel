import { Authenticate, clearSessionCookieHeader, generateJWTToken, initializePassword, requireSession, resetPassword } from "@auth";
import { getDataset, updateDataset, InvalidSettingsError } from "@kv";
import { setKvCache } from "../kv-cache";
import { DEFAULT_FALLBACK_DOMAIN, DEFAULT_SETTINGS, setSettings } from "@init";
import { getClNormalConfig, getClWarpConfig } from "@clash/configs";
import { getSbCustomConfig, getSbWarpConfig } from "@sing-box/configs";
import { getXrCustomConfigs, getXrWarpConfigs } from "@xray/configs";
import { fetchWarpAccounts } from "@warp";
import { UnifiedWSHandler } from "@unified";
import { XP_MODE, buildXpExtra, buildXpNodePath } from "@cores/xp";
import { base64DecodeUtf8, base64EncodeUtf8, copySafeOutboundHeaders, escapeHtml, htmlResponse, HttpStatus, isKvBound, respond, safeErrorMessage, securityHeaders } from "@common";
import { logger } from "@logger";
import { buildEntryPortMap, countryToRegion, cleanProxyShareLink, generateRemark, generateWsPath, getConfigItems, isBareIPv4, isBareIPv6, isCloudflareIP, isCloudflareNetwork, isTlsPort, mapWithConcurrency, OFFICIAL_DIRECT_IPS, parseHostPort, pickEarlyData, pickRandomEch, portsForHost, prependUpstreamItem, probeLatency, PROBE_CONCURRENCY, resetRemarkCounter, resolveDNS, resolveUrlEntries, selectSniHost, splitEntryLine } from "@utils";
import JSZip from "jszip";

import { prepareWsRuntimeConfig, resolveProxyPoolSource } from "./ws-runtime";
// P1：探测族短路的判据与出口（与 firstCheck 共用同一份，避免两处判据漂移）
import { isProbePath, probeNotFoundResponse } from "./camouflage";
// S-03：IP 只取校验过的形态
import { clientIp } from "./client-ip";

/**
 * WS 升级入口。
 *
 * 连接级配置（反代池 / 官方直连池 / 地区匹配 / 出站模式）已下沉到 @ws-runtime 的
 * prepareWsRuntimeConfig —— XHTTP 入站走同一套出站策略，必须共用同一份推导，
 * 否则两条入站会给出不一致的出口行为（此处只是调用点，语义与搬运前逐字一致）。
 */
export async function handleWebsocket(request: Request, env: Env): Promise<Response> {
    // 对齐 cfnew：路径不包含协议信息，协议由首包内容自动识别
    // 客户端统一连接同一个 WS 端点，服务端根据首包判断 VLESS 或 Trojan
    await prepareWsRuntimeConfig(request, env);

    // 使用统一处理器，协议由首包内容自动识别
    return await UnifiedWSHandler(request);
}

export async function handlePanel(request: Request, env: Env): Promise<Response> {
    const { pathName } = globalThis.globalConfig;

    switch (pathName) {
        case '/panel':
            return await renderPanel(request, env);

        case '/panel/settings':
            return await getSettings(request, env);

        case '/panel/update-settings':
            return await updateSettings(request, env);

        case '/panel/reset-settings':
            return await resetSettings(request, env);

        case '/panel/reset-password':
            return await resetPassword(request, env);

        case '/panel/my-ip':
            return await getMyIP(request, env);

        case '/panel/region':
            return await getRegionInfo(request, env);

        case '/panel/update-warp':
            return await updateWarpConfigs(request, env);

        case '/panel/get-warp-configs':
            return await getWarpConfigs(request, env);

        case '/panel/pool-probe':
            return await poolProbe(request, env);

        default:
            return await fallback(request);
    }
}

export async function handleProxyIPs(request: Request, env: Env): Promise<Response> {
    const auth = await Authenticate(request, env);

    if (!auth) {
        const { urlOrigin } = globalThis.httpConfig;
        return Response.redirect(`${urlOrigin}/login`, 302);
    }

    const { pathName } = globalThis.globalConfig;

    switch (pathName) {
        case '/proxy-ip':
            return await renderProxyIPs();

        case '/proxy-ip/get':
            return await getProxyIPsInfo();

        default:
            return await fallback(request);
    }
}

/**
 * F16：错误页消息脱敏。
 * init.ts 会抛出 `Invalid UUID: <UUID>`，UUID 即 VLESS 凭据，经错误页回显给任意未授权访客。
 * 这里先按「部署自身凭据」逐字抹除（UUID / TR_PASS），再用 UUID 形状的兜底正则兜住其它来源。
 * 短于 4 字符的值不参与逐字抹除：它们不是有意义的凭据，却可能把消息抹成乱码。
 */
function redactSecrets(message: string): string {
    const env = (globalThis as any)?.env || {};
    const secrets = [
        (globalThis as any)?.globalConfig?.userID,
        env.UUID,
        env.TR_PASS
    ].filter((v): v is string => typeof v === 'string' && v.length >= 4);

    let out = message;
    for (const secret of secrets) out = out.split(secret).join('***');

    return out.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '***');
}

export async function renderError(error: any): Promise<Response> {
    const html = await decompressHtml(__ERROR_HTML_CONTENT__);
    // 消息一律 escapeHtml（防反射 XSS）。**可点击的出口不能写进 throw 的消息里**——那会被转义成裸标签，
    // 用户看到 <a href=...> 却点不动（原先就是这个问题）。改为按 error.cause 在这里追加，
    // 且只拼接可信来源：/secrets 是硬编码常量，tutorials 取自 dict 常量并做属性转义。
    const message = escapeHtml(redactSecrets(safeErrorMessage(error)));
    let action = '';
    if (error?.cause === 'missing-credentials') {
        action = ' <a href="/secrets">Open /secrets</a>';
    } else if (error?.cause === 'kv-not-set') {
        const site = String((globalThis as any).dict?._website_ ?? '');
        if (site) action = ` <a href="${escapeHtml(site)}" target="_blank" rel="noopener">tutorials</a>`;
    }
    // 函数式替换：避免 String.replace 把消息里的 $&/$'/$` 当插值序列解释
    const errorPage = withBgCacheBust(html.replace('__ERROR_MESSAGE__', () => message + action));

    // F16：此前一律返回 200，掩盖故障并让监控/缓存/重试语义全错。
    // 本仓库能走到这个兜底的异常只有两类：部署配置错误（缺 env / KV 未绑定 / UUID 非法）与上游连接失败，
    // 都不属于客户端可修复的 4xx，硬造 404/401 只会撒谎，故统一 500。
    return htmlResponse(errorPage, HttpStatus.INTERNAL_SERVER_ERROR);
}

async function renderProxyIPs() {
    const html = withBgCacheBust(await decompressHtml(__PROXY_IP_HTML_CONTENT__));
    return htmlResponse(html);
}

export async function handleLogin(request: Request, env: Env): Promise<Response> {
    const { pathName } = globalThis.globalConfig;

    if (pathName === '/login') {
        return await renderLogin(request, env);
    }

    if (pathName === '/login/authenticate') {
        return await generateJWTToken(request, env);
    }

    // 首访「设置管理员口令」：只在 KV 尚无 pwd 时可用，成功后直接签发会话
    if (pathName === '/login/set-password') {
        return await initializePassword(request, env);
    }

    return await fallback(request);
}

export function logout(): Response {
    // F19：清 Cookie 与登录（auth.ts 的 `HttpOnly; Secure; Max-Age; Path=/; SameSite=Strict`）对齐。
    // 旧值 `SameSite=None` 且缺 HttpOnly：任意跨站 `<img src=".../logout">` 即可强制登出。
    // 现在登出与改密吊销共用 auth.ts 的 clearSessionCookieHeader()，不再各写一份。
    // 注：`/logout` 的「GET 也可触发 / 无鉴权」属 worker.ts 路由层（`case 'logout'` 直接调用本函数、
    // 不传 request），不在本次可改文件范围内。
    return respond(true, HttpStatus.OK, 'Successfully logged out!', null, {
        'Set-Cookie': clearSessionCookieHeader(),
        'Content-Type': 'text/plain'
    });
}

export async function handleSubscriptions(request: Request, env: Env): Promise<Response> {
    await setSettings(request, env);
    // 仅在拉取订阅时解析 cleanIPs / customCdnAddrs 的 URL 并写入 KV 缓存；
    // 前端设置只保存 URL 本身，不展示解析后的地址
    globalThis.settings.cleanIPs = await resolveUrlEntries(globalThis.settings.cleanIPs || []);
    globalThis.settings.customCdnAddrs = await resolveUrlEntries(globalThis.settings.customCdnAddrs || []);
    const {
        globalConfig: { pathName },
        httpConfig: { client, subPath }
    } = globalThis;

    switch (pathName) {
        case `/sub/normal/${subPath}`:
            switch (client) {
                case 'xray':
                    return await getXrCustomConfigs(false);

                case 'sing-box':
                    return await getSbCustomConfig(false);

                case 'clash':
                    return await getClNormalConfig();

                default:
                    return await fallback(request);
            }

        case `/sub/raw/${subPath}`:
            switch (client) {
                case 'xray':
                case 'sing-box':
                    return await getURLConfigs();

                default:
                    return await fallback(request);
            }

        case `/sub/fragment/${subPath}`:
            switch (client) {
                case 'xray':
                    return await getXrCustomConfigs(true);

                case 'sing-box':
                    return await getSbCustomConfig(true);

                default:
                    return await fallback(request);
            }

        case `/sub/warp/${subPath}`:
            switch (client) {
                case 'xray':
                    return await getXrWarpConfigs(request, env, false, false);

                case 'sing-box':
                    return await getSbWarpConfig(request, env);

                case 'clash':
                    return await getClWarpConfig(request, env, false);

                default:
                    return await fallback(request);
            }

        case `/sub/warp-pro/${subPath}`:
            switch (client) {
                case 'xray':
                    return await getXrWarpConfigs(request, env, true, false);

                case 'xray-knocker':
                    return await getXrWarpConfigs(request, env, true, true);

                case 'clash':
                    return await getClWarpConfig(request, env, true);

                default:
                    return await fallback(request);
            }

        default:
            return await fallback(request);
    }
}

async function updateSettings(request: Request, env: Env): Promise<Response> {
    const denied = await requireSession(request, env, { method: 'PUT' });
    if (denied) return denied;

    try {
        const proxySettings = await updateDataset(request, env);
        return respond(true, HttpStatus.OK, '', proxySettings);
    } catch (error) {
        // 校验失败：400 + 指明具体非法字段名；此时 KV 未被写入（全有或全无）
        if (error instanceof InvalidSettingsError) {
            logger.warn(`Invalid settings update rejected: ${error.fields.join(', ')}`);
            return respond(false, HttpStatus.BAD_REQUEST, `Invalid settings value for field(s): ${error.fields.join(', ')}`);
        }
        logger.error(error);
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `Error occurred while updating settings: ${safeErrorMessage(error)}`);
    }
}

async function resetSettings(request: Request, env: Env): Promise<Response> {
    // 405 文案沿用该接口的历史字面量（带感叹号），合并守卫后响应体仍逐字不变
    const denied = await requireSession(request, env, { method: 'POST', methodMessage: 'Method not allowed!' });
    if (denied) return denied;

    try {
        // 重置 = 写回明确的出厂默认，与 isolate 内存状态无关（冷/暖 isolate 结果一致）
        const defaults = structuredClone(DEFAULT_SETTINGS);
        await env.kv.put("proxySettings", JSON.stringify(defaults));
        // 对齐 cfnew：重置后更新版本键 + 填充内存缓存
        const newVer = String(Date.now());
        await env.kv.put("proxySettings_ver", newVer).catch(() => {});
        setKvCache(defaults, newVer);
        // 同步当前 isolate 内存，避免后续请求继续沿用被合并过的旧值
        Object.assign(globalThis.settings, defaults);
        return respond(true, HttpStatus.OK, '', defaults);
    } catch (error) {
        logger.error(error);
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `Error occurred while resetting settings: ${safeErrorMessage(error)}`);
    }
}

async function getSettings(request: Request, env: Env): Promise<Response> {
    const denied = await requireSession(request, env);
    if (denied) {
        // F20：未鉴权一律不下发任何部署状态。这里原先带 isPassSet（未授权访客可据此判定「尚未设口令」
        // 直接衔接抢注），首访引导收敛到 /login 的设置表单后已无消费方，连同那次 KV 读一并删掉。
        // body 用空对象而非 null：调用方会直接读 body 上的字段。
        return respond(false, HttpStatus.UNAUTHORIZED, 'Unauthorized or expired session.', {});
    }

    try {
        // needWarp=false：设置页只需要 settings，账号交给真正用到它的路径去读
        const dataset = await getDataset(request, env, { needWarp: false });
        const { subPath } = globalThis.httpConfig;

        const data = {
            proxySettings: dataset.settings,
            subPath: subPath
        };

        return respond(true, HttpStatus.OK, undefined, data);
    } catch (error) {
        // getDataset 已在内部记录根因，这里不再重复打同一错误
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `Error occurred while fetching settings: ${safeErrorMessage(error)}`);
    }
}

export async function fallback(request: Request): Promise<Response> {
    const { url, method, body } = request;
    const newURL = new URL(url);

    // P1：秘密文件 / 版本控制探测族（`/panel/.env`、`/sub/.git/config`、`/login/.env` …）。
    //
    // 这些请求先命中内置路由的首段（panel / sub / login / proxy-ip / dns-query），在各自 handler
    // 的 default 分支里落到本函数 —— 也就是说它们**不经过** firstCheck 的探测族短路。
    // 原实现把整条 URL（含探测路径）原样转给兜底域，于是 Cloudflare 的
    // potentialvulnerabilityscan 检测把这次出站也算成「同族探测」：
    // 线上样本里 `GET /panel/.env` 正是出现次数最多的触发器（3 次，见 docs/analysis）。
    // 这里与 firstCheck 用同一判据、同一出口，保证「探测族永不出站」在两条入口上都成立。
    // 复用上面已解析的 newURL（不再多一次 `new URL(request.url)`）。
    if (isProbePath(newURL.pathname)) {
        return probeNotFoundResponse((globalThis as any)?.env);
    }

    // 伪装地址来源：FALLBACK 环境变量，支持 `a|b|c` 多地址随机（与 camouflage 伪装反代链路一致）
    const raw = String(globalThis.globalConfig?.fallbackDomain || '')
        .split('|')
        .map(s => s.trim())
        .filter(s => s && s.toLowerCase() !== 'nginx');
    // R-11：兜底域默认值的唯一定义在 @init#DEFAULT_FALLBACK_DOMAIN（原先此处自写了一份字面量）
    const fallbackDomain = (raw.length > 0 ? raw[Math.floor(Math.random() * raw.length)] : DEFAULT_FALLBACK_DOMAIN)
        .replace(/^https?:\/\//i, '')
        .replace(/\/+$/, '');

    newURL.hostname = fallbackDomain;
    newURL.protocol = 'https:';
    const newRequest = new Request(newURL.toString(), {
        method,
        // 剥离 Cookie / CF-Connecting-IP 等出站敏感头，避免凭据与真实访客 IP 外泄给兜底域
        headers: copySafeOutboundHeaders(request.headers),
        body,
        redirect: 'manual'
    });

    return await fetch(newRequest);
}

async function getMyIP(request: Request, env: Env): Promise<Response> {
    const denied = await requireSession(request, env, { method: 'POST' });
    if (denied) return denied;

    // B-31：请求体是客户端输入，必须先校验形态再拼进第三方 URL。
    // 原写法把 `ip` 原样插进 `http://ip-api.com/json/${ip}?nocache=…`：`1.2.3.4/../x`、`a?b=c`
    // 之类会直接改写 path/query（轻则 500，重则打到意外端点），且是明文 http 外发。
    const ip = (await request.text()).trim();

    if (!isBareIPv4(ip) && !isBareIPv6(ip)) {
        return respond(false, HttpStatus.BAD_REQUEST, 'Invalid IP address.');
    }

    try {
        const response = await fetch(`http://ip-api.com/json/${ip}?nocache=${Date.now()}`);
        const geoLocation = await response.json();
        return respond(true, HttpStatus.OK, '', geoLocation);
    } catch (error) {
        logger.error('Error fetching IP address:', error);
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `Error fetching IP address: ${safeErrorMessage(error)}`)
    }
}

async function getRegionInfo(request: Request, env: Env): Promise<Response> {
    const denied = await requireSession(request, env);
    if (denied) return denied;

    try {
        // needWarp=false：本接口只读 globalThis.settings 里的 wkRegion，与 WARP 账号无关
        await setSettings(request, env, { needWarp: false });

        const cf = (request as any).cf || {};
        const country = cf.country || '';
        const colo = cf.colo || '';
        const city = cf.city || '';
        // S-03：校验过的形态（这个值会进地理查询 URL 与响应体）
        const clientIP = clientIp(request);

        // Fetch client geolocation
        interface GeoResponse { country: string; countryCode: string; city: string; isp: string; }
        let clientGeo: GeoResponse | null = null;
        if (clientIP) {
            try {
                const geoRes = await fetch(`http://ip-api.com/json/${clientIP}?fields=query,country,countryCode,city,isp,status&nocache=${Date.now()}`);
                clientGeo = await geoRes.json();
            } catch { /* ignore */ }
        }

        const manualRegion = (globalThis.settings?.wkRegion || '').trim();
        // 对齐 cfnew v3.0：wk 为空时走官方直连（CF）；显式设置时按手动地区映射
        const resolvedProxyRegion = manualRegion ? countryToRegion(manualRegion) : 'CF';

        return respond(true, HttpStatus.OK, '', {
            workerRegion: country,
            workerColo: colo,
            workerCity: city,
            clientIP,
            clientCountry: clientGeo?.country || '',
            clientCountryCode: clientGeo?.countryCode || '',
            clientCity: clientGeo?.city || '',
            clientIsp: clientGeo?.isp || '',
            wkRegion: manualRegion,
            resolvedProxyRegion
        });
    } catch (error) {
        logger.error('Error fetching region info:', error);
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `Error fetching region info: ${safeErrorMessage(error)}`)
    }
}

/** 池探针的护栏：最多探多少条（诊断用，不给自己留「被当成端口扫描器 / 撞并发连接配额」的口子） */
const POOL_PROBE_MAX_ENTRIES = 50;
const POOL_PROBE_TIMEOUT_DEFAULT_MS = 1500;
const POOL_PROBE_TIMEOUT_MIN_MS = 300;
const POOL_PROBE_TIMEOUT_MAX_MS = 3000;

/**
 * `ips=` 的解析：**每行一个条目**，行内再交给 `splitEntryLine`（与反代池 / 订阅侧同一条判据）。
 * http(s) 行整行当一个**远程清单 URL** —— 查询串里的逗号（`?region=SG,HK`）属于 URL 本身，
 * 绝不能按逗号拆；其余行按逗号 / 空白拆成多条。
 * 拆法与面板 testPoolIPs 一致（前端用 `\n` 把条目拼回这个参数）。
 */
function parseProbeInput(raw: string): string[] {
    const tokens: string[] = [];
    for (const line of raw.split(/[\r\n]+/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        for (const token of splitEntryLine(trimmed)) {
            // URL 原样收下（含空格也不切：URL 里不该有空格，切了只会得到两条废条目）
            if (/^https?:\/\//i.test(token)) { tokens.push(token); continue; }
            tokens.push(...token.split(/\s+/).filter(Boolean));
        }
    }
    return tokens;
}

/**
 * 池条目（字符串形态，可能带 `@地区` / `#备注` / 裸地址 / 域名）→ [host, port]。
 * 归一化**完全依赖 parseHostPort**（C-05：`@地区`、`#备注`、首尾空白都在它内部吸收，
 * 调用点不需要也不应该先 stripRegionTag），这里只补它不管的四件事：
 * 裸地址补 :443、越界端口丢弃、按 host:port 去重、条数截断。
 *
 * 域名条目**不做 DoH**：诊断只回答「这一条现在通不通」，把域名直接交给 `connect()` 由运行时解析
 * 最省事也最直观（拨号侧是「先 DoH 再拨 IP」，两者不完全等价，但一次调用就能摊开整池）。
 *
 * 返回 `requested`（去重后的候选总数，截断前）：响应里靠它说明「实际只探了前 N 条」，
 * 否则远程清单返回 100 条时，前端看到的 50 条会被误读成「清单只有 50 条」。
 */
function toProbeEntries(raw: string[]): { entries: [string, number][]; requested: number } {
    const seen = new Set<string>();
    const entries: [string, number][] = [];
    let requested = 0;
    for (const item of raw) {
        const { host, port } = parseHostPort(String(item), true);
        if (!host) continue;
        if (port !== 0 && (port < 1 || port > 65535)) continue; // 越界端口：当畸形条目丢弃
        const entryPort = port || 443;
        const key = `${host}:${entryPort}`;
        if (seen.has(key)) continue;
        seen.add(key);
        requested++;
        if (entries.length >= POOL_PROBE_MAX_ENTRIES) continue; // 到上限后只数不收，保证 requested 准确
        entries.push([host, entryPort]);
    }
    return { entries, requested };
}

/**
 * 池探针的归类结论（面板据此给每条结果打标）：
 *   · `cf`      —— IP 字面量且落在 CF **文档公布**网段内（官方直连池里该出现的就是这种）
 *   · `cf-asn`  —— 不在文档网段，但 ASN 反查确认属于 Cloudflare（AS13335）：Cloudflare 实际宣告
 *                  远大于官方公布段（如 `8.39.204.0/24`、`104.28.138.0/24`）
 *   · `unknown` —— 该补判但没查出来（DoH 不通 / 子请求预算用尽）：**不是**「非 CF」
 *   · `other`   —— IP 字面量且确认不属于 Cloudflare（当反代/中转用；拿 CF 目标的 SNI 去拨它不会通）
 *   · `domain`  —— 域名，未解析，无法凭字面量归类（拨号时才由 DoH 解析）
 */
type ProbeKind = 'cf' | 'cf-asn' | 'other' | 'unknown' | 'domain';

/**
 * 字面量归类（同步、零出站）：只给出 `cf` / `other` / `domain` 三个**初始**结论 ——
 * `other` 随后还会被 ASN 补判改写成 `cf-asn` / `unknown`（见 poolProbe 里的补判段）。
 */
function classifyProbeHost(host: string): ProbeKind {
    if (!isBareIPv4(host) && !isBareIPv6(host)) return 'domain';
    return isCloudflareIP(host) ? 'cf' : 'other';
}

/**
 * 一次诊断最多发几次 ASN 反查的 DoH 出站（**按出站次数计**，缓存命中不占额度）。
 *
 * 单条地址通常 1 次；CF DoH 那一路不通时再退 Google，记第 2 次。Free 计划每请求只有 50 个子请求，
 * 而本接口还要为每条候选开一条 TCP 连接、可能为远程清单抓一次 URL，所以取 24 留余量。
 * 超出预算的地址标 `unknown`（**不**谎报「非CF」）：再点一次 Test 时前面那些已进 isolate 缓存、
 * 不占额度，于是下一次又能多判几条。
 */
const POOL_PROBE_ASN_FETCH_MAX = 24;

/**
 * 池探针（诊断用）：从**本 Worker 的网络位置**对池内每条地址做一次 TCP 探测，返回「通/不通 + 耗时」。
 *
 * 为什么需要它：池的可用性只能在 CF 侧测 —— 用户本机的连通性与 Worker 出站无关（实测同一批地址
 * 「本机 4/19 可连」，而 Worker 侧 92ms 就拨通了其中本机不通的一条）。只看日志只能事后从
 * `race dial winner` / `race dialing batch` 反推，这里一次调用就能把整池摊开。
 *
 * 池的来源（`pool=`），回落顺序与 ws-runtime 推导「本连接可拨的池」**逐字一致**：
 *   · official（默认）—— 面板 `officialIPs` 有值用它，没设置则用**内置官方池**；
 *   · proxy —— 面板 `proxyIPs`（URL 条目先解析）有值用它，否则 env `PROXY_IP`，
 *     再否则用**内置反代池** `DEFAULT_PROXY_IPS`（内置池是域名，直接交给 connect() 让运行时解析）；
 *   · ips=a,b,c —— 自定义列表（同一套归一化）；**也接受远程清单 URL**（每行一个），
 *     走与池完全相同的 resolveUrlEntries（同一份 KV 缓存 / 逗号与花括号兼容 / 失败沿用上次结果）。
 * 响应里的 `source` 用 `<池>:<出处>` 一次说清两件事，例如 `official:builtin`、`proxy:env`。
 *
 * 只读：不写 KV、不碰临时黑名单、不推进池游标，可反复调用；需要面板会话（GET）。
 */
async function poolProbe(request: Request, env: Env): Promise<Response> {
    const denied = await requireSession(request, env, { method: 'GET' });
    if (denied) return denied;

    try {
        // /panel 路由不像 /sub 那样预先 setSettings：面板值要先合并进 globalThis.settings
        await setSettings(request, env, { needWarp: false });

        const { searchParams } = new URL(request.url);
        const pool = (searchParams.get('pool') || 'official').toLowerCase();
        const customIPs = searchParams.get('ips');
        const timeoutParam = Number(searchParams.get('timeout'));
        const timeoutMs = Number.isFinite(timeoutParam) && timeoutParam > 0
            ? Math.min(POOL_PROBE_TIMEOUT_MAX_MS, Math.max(POOL_PROBE_TIMEOUT_MIN_MS, Math.round(timeoutParam)))
            : POOL_PROBE_TIMEOUT_DEFAULT_MS;

        let source: 'official:panel' | 'official:builtin' | 'proxy:panel' | 'proxy:env' | 'proxy:builtin' | 'custom';
        let entries: [string, number][];
        let requested = 0;

        if (customIPs) {
            source = 'custom';
            // 远程清单与裸地址走同一条解析：resolveUrlEntries 按行展开 http(s) 条目，
            // 其余原样保留（并按 host:port 去重）。抓取失败会沿用上次结果，不会让整张表凭空清空。
            const resolved = await resolveUrlEntries(parseProbeInput(customIPs));
            ({ entries, requested } = toProbeEntries(resolved));
        } else if (pool === 'proxy') {
            // 来源链与 WS 出站推导共用一份（面板 > env PROXY_IP > 内置反代池），见 resolveProxyPoolSource。
            // 内置池条目是域名（运行时拼出来的地区域名），按 toProbeEntries 的说明直接交给 connect()。
            const { entries: raw, source: poolSource } = await resolveProxyPoolSource(env);
            source = `proxy:${poolSource}`;
            ({ entries, requested } = toProbeEntries(raw));
        } else {
            const panelIPs = globalThis.settings.officialIPs || [];
            source = panelIPs.length > 0 ? 'official:panel' : 'official:builtin';
            ({ entries, requested } = toProbeEntries(panelIPs.length > 0 ? panelIPs : OFFICIAL_DIRECT_IPS));
        }

        if (entries.length === 0) {
            return respond(true, HttpStatus.OK, 'pool is empty', {
                source, count: 0, requested: 0, ok: 0, timeoutMs, durationMs: 0, results: [], fastest: []
            });
        }

        const startedAt = Date.now();
        // fetcher 必须传：新版 Workers 运行时不一定挂全局 connect（见 @common#connectTCP）
        const probed = await probeLatency(entries, { timeoutMs, fetcher: (request as any).fetcher });
        const durationMs = Date.now() - startedAt;

        // 只映射一次：results（池顺序）与 fastest（延迟升序）是同一份数据的不同视图，
        // 归类也只算一次 —— 两个 map 各算一遍是重复劳动，且容易改一处漏一处。
        // 元素类型由 classifyProbeHost 的返回类型（ProbeKind）推导，不再手写一份重复的注解。
        const rows = probed.map(result => ({
            ip: result.host,
            port: result.port,
            ok: result.ok,
            ms: result.ms,
            // 面板据此打标「CF / CF·ASN / 未知 / 非CF / 域名」：非 CF 的地址放进官方池是白占抽样名额
            kind: classifyProbeHost(result.host)
        }));

        // 文档网段未命中的 IP 再补一次 ASN 反查：Cloudflare 实际宣告（AS13335）远大于
        // api.cloudflare.com/client/v4/ips 公布的 15+7 段（如 8.39.204.0/24、104.28.138.0/24），
        // 只按文档网段判会把它们错标成「非CF」。判据与成本见 @utils#isCloudflareNetwork。
        const asnBudget = { left: POOL_PROBE_ASN_FETCH_MAX };
        await mapWithConcurrency(
            rows.filter((row) => row.kind === 'other'),
            PROBE_CONCURRENCY,
            async (row) => {
                const verdict = await isCloudflareNetwork(row.ip, asnBudget);
                if (verdict === true) row.kind = 'cf-asn';
                // null = 查不出来（预算用尽 / DoH 不通）：标「未知」，绝不退回「非CF」
                else if (verdict === null) row.kind = 'unknown';
                return null;
            }
        );

        const okCount = rows.filter(row => row.ok).length;

        return respond(true, HttpStatus.OK, `${okCount}/${rows.length} reachable`, {
            source,
            count: rows.length,
            // 去重后的候选总数（截断前）：远程清单可能返回上百条，前端据此说明「只探了前 N 条」
            requested,
            ok: okCount,
            timeoutMs,
            durationMs,
            // 原始顺序：与池的顺序对照，方便看出「头几条是否可用」——拨号侧第一条会参与洗牌后的抽样
            results: rows,
            // 只含可用的，按耗时升序：面板的「连通」列直接用它（不再自己排一遍），也可当优选子集抄回面板
            fastest: rows.filter(row => row.ok).sort((a, b) => a.ms - b.ms)
        });
    } catch (error) {
        logger.error(error);
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `Probe failed: ${safeErrorMessage(error)}`);
    }
}

async function getWarpConfigs(request: Request, env: Env): Promise<Response> {
    const {
        httpConfig: { client },
        dict: { _project_ }
    } = globalThis;

    const isPro = client === 'amnezia';
    const auth = await Authenticate(request, env);

    if (!auth) {
        return new Response('Unauthorized or expired session.', { status: HttpStatus.UNAUTHORIZED });
    }

    
    try {
        const { warpAccounts, settings } = await getDataset(request, env);
        const { warpIPv6, publicKey, privateKey } = warpAccounts[0];
        const {
            warpEndpoints,
            warpRemoteDNS,
            amneziaNoiseCount,
            amneziaNoiseSizeMin,
            amneziaNoiseSizeMax
        } = settings;
    
        const zip = new JSZip();
        const trimLines = (str: string) => str.split("\n").map(line => line.trim()).join("\n");

        warpEndpoints?.forEach((endpoint, index) => {
            const config =
                `[Interface]
                PrivateKey = ${privateKey}
                Address = 172.16.0.2/32, ${warpIPv6}
                DNS = ${warpRemoteDNS}
                MTU = 1280
                ${isPro ?
                    `Jc = ${amneziaNoiseCount}
                    Jmin = ${amneziaNoiseSizeMin}
                    Jmax = ${amneziaNoiseSizeMax}
                    S1 = 0
                    S2 = 0
                    H1 = 0
                    H2 = 0
                    H3 = 0
                    H4 = 0`
                    : ''
                }
                [Peer]
                PublicKey = ${publicKey}
                AllowedIPs = 0.0.0.0/0, ::/0
                Endpoint = ${endpoint}
                PersistentKeepalive = 25`;

            zip.file(`${_project_}-Warp-${index + 1}.conf`, trimLines(config));
        });

        const zipBlob = await zip.generateAsync({ type: "blob" });
        const arrayBuffer = await zipBlob.arrayBuffer();

        return new Response(arrayBuffer, {
            headers: {
                // B-32：ZIP 与其它响应统一过一遍安全头（此前只有 Content-Type/Disposition，
                // 没有 Cache-Control，也没有 nosniff）。
                ...securityHeaders((globalThis as any)?.env),
                "Content-Type": "application/zip",
                // Content-Disposition 必须保留：去掉它浏览器会把 .zip 当成内联内容打开/预览
                "Content-Disposition": `attachment; filename="${_project_}-Warp-${isPro ? "Pro-" : ""}configs.zip"`,
            },
        });
    } catch (error) {
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `Error generating ZIP file: ${safeErrorMessage(error)}`);
    }
}

/** 地理信息查询接口（ip-api.com /batch）单次请求上限；同时也是 /proxy-ip 表格的展示条数上限 */
const GEO_BATCH_LIMIT = 100;

async function getProxyIPsInfo(): Promise<Response> {
    // A + AAAA 都查：纯 v6 的中继此前在这张表里永远是空的（原来只查 A）
    const { ipv4, ipv6 } = await resolveDNS(globalThis.dict._public_proxy_ip_);
    // 表格目标条数 = GEO_BATCH_LIMIT：
    //   · 两类合计 ≤ 上限 → 全部显示；
    //   · 超过上限 → 按 1:1 各加入一半，某一类不够就从**还有剩余**的那一类补齐到上限。
    // 这样两类都有时尽量各占一半，只有一类（纯 v4 / 纯 v6 中继）时也能把表填满 ——
    // 顺带保证送进 geoLookupBatch 的条数 ≤ 单次请求上限，永远只发一个批次。
    const half = GEO_BATCH_LIMIT / 2;
    const take4 = Math.min(ipv4.length, half);
    const take6 = Math.min(ipv6.length, half);
    const missing = GEO_BATCH_LIMIT - take4 - take6;
    const extra4 = Math.min(ipv4.length - take4, missing);
    const extra6 = Math.min(ipv6.length - take6, missing - extra4);
    const listed = [...ipv4.slice(0, take4 + extra4), ...ipv6.slice(0, take6 + extra6)];
    const geoLocInfo = await geoLookupBatch(listed);
    return respond(true, HttpStatus.OK, undefined, geoLocInfo);
}

export async function serveIcon(): Promise<Response> {
    const faviconBase64 = __ICON__;
    const body = Uint8Array.from(atob(faviconBase64), c => c.charCodeAt(0));

    return new Response(body, {
        headers: {
            // B-32：favicon 此前只带 Content-Type/Cache-Control，缺 nosniff 等安全头 ——
            // 与其它响应头策略不一致本身就是可判定特征。
            ...securityHeaders((globalThis as any)?.env),
            'Content-Type': 'image/x-icon',
            // 图标是长缓存资源：securityHeaders 的 no-store 会把「每页一次 favicon 子请求」
            // 变成每次都回源。这是它与面板页唯一的刻意差异（显式覆盖，不是漏改）。
            'Cache-Control': 'public, max-age=86400',
        }
    });
}

async function renderPanel(request: Request, env: Env): Promise<Response> {
    const { urlOrigin } = globalThis.httpConfig;
    const pwd = await env.kv.get('pwd');

    // 首访引导统一在 /login：KV 里还没有 `pwd` 时，面板页不再把面板外壳发给未授权访客
    // （连「先渲染再让弹窗设口令」这条中间态一起收掉），直接 302 到 /login 的「设置管理员口令」页。
    if (pwd === null) {
        return Response.redirect(`${urlOrigin}/login`, 302);
    }

    const auth = await Authenticate(request, env);
    if (!auth) {
        return Response.redirect(`${urlOrigin}/login`, 302);
    }

    const html = withBgCacheBust(await decompressHtml(__PANEL_HTML_CONTENT__));
    return htmlResponse(html);
}

async function renderLogin(request: Request, env: Env): Promise<Response> {
    const auth = await Authenticate(request, env);
    if (auth) {
        const { urlOrigin } = globalThis.httpConfig;
        return Response.redirect(`${urlOrigin}/panel`, 302);
    }

    // 首访引导：全新部署首次访问 /login 时，给「设置管理员口令」表单而不是登录表单。
    // 原现象：KV 里还没有 pwd，登录页却让用户输入一个并不存在的口令 —— 无论输什么都 401 Wrong password。
    // 现在首访只有这一个入口：/panel 在无口令时也 302 回本页（见 renderPanel），面板弹窗只承担「已登录改密」。
    // 判据只在服务端：KV 无 `pwd` ⇔ 尚未设置管理员口令。前端只把这个标记当界面开关，
    // 真正允许「未登录写入口令」的是 /login/set-password（见 auth.ts，它在 pwd 不为空时一律 401），
    // 所以标记过期（打开页面的同时口令被别人设走）只会退化成一个 401，不会造成越权覆盖。
    // KV 未绑定时也按「尚未设置」渲染：本路径豁免了 initHttp 的 KV 校验（见 assertRequiredCredentials），
    // 页面照常给设置表单，提交后由 /login/set-password 明确回一句「先绑定 KV」（而不是崩溃成 HTML 错误页）。
    // 往页面里替换 __AUTH_MODE__ 标记，再注入背景 cache-busting（都要在服务端改字符串）
    const isFirstRun = !isKvBound(env) || (await env.kv.get('pwd')) === null;
    const html = withBgCacheBust(
        (await decompressHtml(__LOGIN_HTML_CONTENT__)).replace('__AUTH_MODE__', isFirstRun ? 'setup' : 'login')
    );

    return htmlResponse(html);
}

export async function renderSecrets(): Promise<Response> {
    const html = withBgCacheBust(await decompressHtml(__SECRETS_HTML_CONTENT__));
    return htmlResponse(html);
}

async function updateWarpConfigs(request: Request, env: Env): Promise<Response> {
    const denied = await requireSession(request, env, { method: 'POST', unauthorizedMessage: 'Unauthorized.' });
    if (denied) return denied;

    try {
        const { fallback } = await fetchWarpAccounts(env);

        // B-02：fetchWarpAccounts 已改为返回 fallback 标记。此前它内部吞掉一切异常，
        // 导致这里的 catch 是死代码 —— 面板永远回「更新成功」，运维看不到失败。
        if (fallback) {
            return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, 'Failed to register new Warp accounts (upstream unreachable). The built-in fallback accounts are still in use.');
        }

        return respond(true, HttpStatus.OK, 'Warp configs updated successfully!');
    } catch (error) {
        logger.error(error);
        return respond(false, HttpStatus.INTERNAL_SERVER_ERROR, `An error occurred while updating Warp configs: ${safeErrorMessage(error)}`);
    }
}

/**
 * P-01：解压后的页面按内容缓存（解码成字符串后缓存）。
 *
 * 五个页面 HTML 都是**构建期常量**（esbuild define 注入），isolate 生命周期内不会变，
 * 但原实现每次请求都做一遍 base64 解码 + gzip 解压：面板页 ~80KB → base64 ~110KB。
 * 这是每请求固定的 CPU/GC 峰值，与本项目历史上多次「CPU 超限规律性复发」同源。
 *
 * 缓存的是**解码后的字符串**（不是 Response / 不是字节）：
 *  - Response 不能复用（body 只能读一次）；
 *  - 字符串不可变：下游的占位符替换（如 withBgCacheBust 的 replaceAll）产生新字符串，
 *    缓存里的这一份不会被写坏，因此热路径上只剩一次 Map.get。
 * 内存成本：五个页面合计约 300KB/isolate（UTF-16，约为字节数的两倍），相对 128MB 上限可忽略。
 *
 * 只返回字符串：五个页面都要在服务端注入运行期占位符（例如下面的 withBgCacheBust 负责
 * 背景 iframe 的 cache-busting），没有「原样转发字节流」的调用点了。
 */
const HTML_TEXT_CACHE = new Map<string, string>();

async function decompressHtml(content: string): Promise<string> {
    const cached = HTML_TEXT_CACHE.get(content);
    if (cached !== undefined) return cached;

    const compressed = Uint8Array.from(atob(content), c => c.charCodeAt(0));
    const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
    // Response.text() 内部就是「读完字节流 + UTF-8 解码」，不必自己 arrayBuffer → Uint8Array → TextDecoder
    const html = await new Response(stream).text();

    HTML_TEXT_CACHE.set(content, html);
    return html;
}

/**
 * 背景 iframe（各页 `<iframe id="fallback-bg">`）的 cache-busting 值：**服务端每请求注入一次**。
 *
 * 为什么不在前端改 `src`（原实现：HTML 里先写死 `/img?t=1`，页面脚本再把 src 换成
 * `/img?t=<ts>_<rand>`）：那等于同一个 iframe 导航两次 —— 第二次赋值会中止第一次导航并重新
 * 加载壳页。脚本被阻塞时（head 里的 cdnjs / Google Fonts 样式表，以及 qrcode.min.js）首次
 * 导航往往已经绘制完成，于是用户看到「背景加载一遍后又重载一遍」。现在 HTML 只发一个 URL，
 * 脚本不碰 src，导航只有一次。
 *
 * 值形态与原前端实现保持一致（13 位毫秒时间戳 + `_` + 6 位 base36）：URL-safe，落在无引号
 * 属性里也合法（htmlMinify 会去掉引号，见 scripts/build.js）。
 *
 * 四个页面脚本里原有的 `initFallbackBg` IIFE 已随此改动删除：要换随机 query 就在这里注入，
 * 不要在脚本里改 src（那会重新引入第二次导航）。
 */
const BG_CACHE_BUST_TOKEN = '__BG_BUST__';

function withBgCacheBust(html: string): string {
    // 函数式替换：值里不会出现 `$`，但保持与文件内其它替换一致的写法，避免替换模式展开
    return html.replaceAll(BG_CACHE_BUST_TOKEN, () => `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`);
}

/** S-07：DoH 中继的单次请求体上限（RFC 8484 的常规 DNS 报文远小于此；2KB 是报告给的界） */
const DOH_MAX_BODY_BYTES = 2048;

/** S-07：入站闸门的统一出口（非法 method / content-type / 超限），带安全头与 no-store */
function dohRejected(status: number, message: string): Response {
    return new Response(message, {
        status,
        headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            ...securityHeaders((globalThis as any)?.env)
        }
    });
}

/**
 * S-07：按上限读取请求体，超限返回 null。
 * 不能只信 `Content-Length` —— 它可能缺失（chunked）或撒谎，而这条路径的滥用形态正是「大 body」。
 */
async function readBodyWithin(request: Request, limit: number): Promise<ArrayBuffer | null> {
    const reader = request.body?.getReader();
    if (!reader) return new ArrayBuffer(0);
    const parts: Uint8Array[] = [];
    let total = 0;
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
        total += chunk.value.byteLength;
        if (total > limit) {
            try { await reader.cancel(); } catch { /* 已关闭 */ }
            return null;
        }
        parts.push(chunk.value);
    }
    // 已经确认 ≤ limit，直接交给 Blob 拼装（比手写逐块 set 短，且只有一次小拷贝）
    return new Blob(parts as BlobPart[]).arrayBuffer();
}

/**
 * DoH 中继（`/dns-query/<subPath>` → `DOH_URL`）。
 *
 * S-07：本路由**无鉴权** —— 唯一的凭据是 subPath，而它随订阅 URL 分发给所有用户。
 * 原实现不校验 method / content-type / 体积，把任意请求原样转发，等于给任何持订阅链接的人
 * 一个公共 DoH 转发器（烧本 Worker 的请求配额与 CPU）。现在只放行 DoH 的两种合法形状：
 *  · POST + `Content-Type: application/dns-message`，body ≤ 2KB（RFC 8484 的报文形式）；
 *  · GET（DoH 的 GET 形式 `?dns=<base64url>`，以及兼容 `?name=&type=` 的 JSON 形态）。
 * 两者之外一律 400/413。频率限制不在本函数：`/dns-query` 走了 worker.ts 的内置路由分支，
 * 不经过 firstCheck 的限流闸门（见交付报告）。
 */
export async function handleDoH(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { subPath } = globalThis.httpConfig;
    const { dohURL } = globalThis.globalConfig;

    if (url.pathname !== `/dns-query/${subPath}`) {
        return fallback(request);
    }

    let dohBody: ArrayBuffer | undefined;
    if (request.method === 'POST') {
        const contentType = (request.headers.get('content-type') || '').toLowerCase();
        if (!contentType.startsWith('application/dns-message')) {
            return dohRejected(400, 'Bad Request');
        }
        const body = await readBodyWithin(request, DOH_MAX_BODY_BYTES);
        if (!body) return dohRejected(413, 'Payload Too Large');
        dohBody = body;
    } else if (request.method !== 'GET') {
        return dohRejected(405, 'Method Not Allowed');
    } else if (!url.searchParams.has('dns') && !url.searchParams.has('name')) {
        // GET 必须带 DoH 参数：`?dns=` 是 RFC 8484，`?name=` 是 JSON 形态。空 GET 只是拿中继探活。
        return dohRejected(400, 'Bad Request');
    }

    const targetURL = new URL(dohURL);
    url.searchParams.forEach((value, key) => {
        targetURL.searchParams.set(key, value);
    });

    // 显式构造：headers 剥离出站敏感头（原 `new Request(url, request)` 会把 Cookie 等整体复制给 DOH_URL）
    const proxyRequest = new Request(targetURL.toString(), {
        method: request.method,
        headers: copySafeOutboundHeaders(request.headers),
        body: dohBody,
        redirect: request.redirect
    });
    return fetch(proxyRequest);
}

interface IpApiBatchResponse {
    query: string;
    city?: string;
    country?: string;
    countryCode?: string;
    isp?: string;
    status: "success" | "fail";
    message?: string;
}

interface GeoResult {
    ip: string;
    city?: string;
    country?: string;
    countryCode?: string;
    isp?: string;
}

function chunkArray<T>(arr: T[], size: number): T[][] {
    const chunks: T[][] = [];

    for (let i = 0; i < arr.length; i += size) {
        chunks.push(arr.slice(i, i + size));
    }

    return chunks;
}

async function geoLookupBatch(ipList: string[]): Promise<GeoResult[]> {
    const batches = chunkArray(ipList, GEO_BATCH_LIMIT);
    const results: GeoResult[] = [];

    for (const batch of batches) {
        const res = await fetch(
            "http://ip-api.com/batch?fields=query,city,country,countryCode,isp,status",
            {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(batch),
            }
        );

        if (!res.ok) {
            throw new Error(`ip-api request failed: ${res.status}`);
        }

        const data: IpApiBatchResponse[] = await res.json();

        for (const item of data) {
            if (item.status === "success") {
                results.push({
                    ip: item.query,
                    city: item.city,
                    country: item.country,
                    countryCode: item.countryCode,
                    isp: item.isp,
                });
            }
        }
    }

    return results;
}

export async function getURLConfigs() {
    resetRemarkCounter();
    const {
        globalConfig: { userID, TrPass },
        dict: { _VL_, _TR_, _project_ },
        settings: {
            fingerprint,
            alpn,
            VLConfigs,
            TRConfigs,
            xpConfigs,
            enableECH,
            echServerName,
            hostSniList,
            outProxy,
            remoteDNS,
            customConfigs,
            customSubs,
            upstreamParams: { upstreamServer, upstreamPort }
        }
    } = globalThis;

    // 端口列表必须先拷贝：解构得到的是 globalThis.settings.ports 的引用，
    // 而它与 KV 缓存（kv-cache）是同一数组对象，原地 unshift 会在同一 isolate 内
    // 随每次订阅请求累积（[443] → [1080,443] → [1080,1080,443]）并被后续 PUT 持久化。
    const ports = [...(globalThis.settings.ports || [])];

    // 已占用路径池词集合（仅「节点随机路径」开启时生效）：本次请求内 VLESS / Trojan 各抽一个互不相同的伪装路径
    const usedPaths = new Set<string>();
    // 已占用 early-data 阈值池：同一份订阅内各节点 ed 两两不同（无放回抽取），作用域与 usedPaths 一致（一次请求一个集合）
    const usedEds = new Set<number>();

    // XHTTP 节点只对 Xray 系客户端有意义（见节点生成处注释）；?app=sing-box 的 raw 订阅不混入
    const isXrayFamilyClient = globalThis.httpConfig.client !== 'sing-box';

    const buildConfig = (protocol: string, addr: string, port: number, host: string, sni: string, remark: string, allowInsecure: boolean, transport: 'ws' | 'xhttp' = 'ws') => {
        const isTLS = isTlsPort(port, addr, entryPortMap);
        const security = isTLS ? 'tls' : 'none';
        const config = new URL(`${protocol}://config`);
        const isXp = transport === 'xhttp';

        if (protocol === _VL_) {
            config.username = userID;
            config.searchParams.append('encryption', 'none');
            // 对齐 cfnew 52143dccb：xPadding 抗指纹 —— 订阅链接带 extra 约定。
            // 对象内容由 @cores/xp 统一维护：raw URI 与 xray JSON 的 extra 必须逐字一致，
            // 否则同一份订阅里两种客户端的填充头名/键名会漂移。
            // 第二个参数 = 是否附加 XMUX（env XP_XMUX）：只有 xhttp 节点才有 H2/H3 复用语义
            config.searchParams.append('extra', JSON.stringify(buildXpExtra(userID, isXp)));
        } else {
            config.username = TrPass;
        }

        config.hostname = parseHostPort(addr, true).host;
        config.port = port.toString();
        config.searchParams.append('host', host);
        config.searchParams.append('type', transport);
        config.searchParams.append('security', security);
        // H11：isTLS=false 的端口会生成 security=none 的明文节点（UUID/口令随首帧明文出网），
        // 在节点备注上显式告警；不改动生成语义（是否使用由用户决定）。
        config.hash = isTLS ? remark : `${remark} ⚠️明文(无TLS)`;

        const ed = pickEarlyData(usedEds);
        if (isXp) {
            // 与其它协议一致：路径后紧跟 `?ed=<阈值>`（如 `/order?ed=2557`）。
            // ed 与 WS 共用 usedEds 池无放回抽取，保证同一份订阅内跨传输也不重复。
            config.searchParams.append('path', `${buildXpNodePath(globalThis.settings.randomPath, usedPaths)}?ed=${ed}`);
            config.searchParams.append('mode', XP_MODE);
        } else {
            // 对齐 cfnew：ed 从共享的 usedEds 池无放回抽取（2048..2560 闭区间，513 个取值），
            // 保证同一份订阅内任意两个节点的 ed 两两不同（独立随机会有明显重复率），同时仍消除固定长度指纹。
            // 下限不再取更低：ed 是「首包长度阈值」而非缓冲区大小，首包超过它就直接不启用 Early Data（丢 0-RTT），
            // 而本项目自身的 0xED7F 首包填充有 64..2048 字节，低阈值会让连接大概率退化为非 0-RTT。
            config.searchParams.append('path', `${generateWsPath(usedPaths)}?ed=${ed}`);
        }

        if (isTLS) {
            config.searchParams.append('sni', sni);
            config.searchParams.append('fp', fingerprint);
            // C-15(W2a)：selectSniHost 的 allowInsecure 原先只被 Clash（skip-cert-verify）/sing-box（insecure）消费，
            // URL 订阅侧被丢弃 → 两类订阅 TLS 策略不一致。按 v2rayN/sing-box 的 URI 约定补 allowInsecure=1。
            if (allowInsecure) config.searchParams.append('allowInsecure', '1');
            // ALPN 与 ECH 是面板上两个独立开关：开启 ECH 时同样下发用户选择的 alpn
            // （与 resolveNodeTls 的判据第 4 条、三端 JSON 输出同源同值）。
            if (alpn) config.searchParams.append('alpn', alpn);
            if (enableECH) {
                config.searchParams.append('ech', `${pickRandomEch(echServerName) || host}+${remoteDNS}`);
            }
        }

        return config.href;
    }

    let nodeConfs = '', chainProxy = '';
    const items = await getConfigItems(false);

    // 上游代理条目（若配置）优先并入节点序列；判定与插入顺序由共享助手统一维护
    prependUpstreamItem(items, ports);

    const entryPortMap = buildEntryPortMap();

    // 按 cleanIPs 的输入顺序输出节点：普通地址出 VLESS/Trojan 链接，代理条目出该协议自己的分享链接
    //（只做节点，不参与链式；链式仍由 outProxy 单独承担）
    for (const item of items) {
        if (item.kind === 'proxy') {
            nodeConfs += `${cleanProxyShareLink(item.value)}\n`;
            continue;
        }

        const addr = item.value;
        const addrPorts = portsForHost(entryPortMap, addr, ports);

        for (const port of addrPorts) {
            const { host, sni, allowInsecure } = selectSniHost(addr, pickRandomEch(hostSniList));
            if ((port === upstreamPort) !== (addr === upstreamServer)) continue;

            // 同一 (地址, 端口) 的节点备注重用同一个基准名：XHTTP 节点是 WS 节点的并列变体，
            // 复用基准名 + 后缀不额外消耗 generateRemark 的计数，既有订阅的节点编号（_01/_02…）因此逐字不变。
            let remarkBase: string | undefined;

            if (VLConfigs) {
                remarkBase = generateRemark(port, addr, _VL_, false, false);
                const vlConfig = buildConfig(atob('dmxlc3M='), addr, port, host, sni, remarkBase, allowInsecure);
                nodeConfs += `${vlConfig}\n`;
            }

            if (TRConfigs) {
                const remark = generateRemark(port, addr, _TR_, false, false);
                remarkBase ??= remark;
                const trConfig = buildConfig(atob('dHJvamFu'), addr, port, host, sni, remark, allowInsecure);
                nodeConfs += `${trConfig}\n`;
            }

            // XHTTP 节点：与 VLESS/Trojan 开关并列的传输开关，生成的是 VLESS-XHTTP 节点（参考 cfnew 的 ex 开关）。
            // 与参考实现的差异：
            //   · 不生成链式（outProxy 链仍只作用于 WS 节点），避免链式语义与传输混搭；
            //   · 只发给 Xray 系客户端：sing-box 内核原生没有 xhttp 传输，
            //     把 type=xhttp 塞进 ?app=sing-box 的 raw 订阅只会让它在导入时丢节点。
            //     注意这是「raw 链接」的取舍 —— sing-box 的 normal 订阅里 XHTTP 节点照样存在，
            //     只是以等价的 ws 传输下发（sing-box/configs.ts 的映射，对齐 cfnew-panel 的做法）。
            if (xpConfigs && isXrayFamilyClient) {
                const base = remarkBase ?? generateRemark(port, addr, _VL_, false, false);
                const xpConfig = buildConfig(atob('dmxlc3M='), addr, port, host, sni, `${base} XHTTP`, allowInsecure, 'xhttp');
                nodeConfs += `${xpConfig}\n`;
            }
        }
    }

    if (outProxy) {
        let chainRemark = `#${encodeURIComponent('🔗 链式代理')}`;
        if (outProxy.startsWith('socks') || outProxy.startsWith('http')) {
            const regex = /^(?:socks|http):\/\/([^@]+)@/;
            const isUserPass = outProxy.match(regex);
            const userPass = isUserPass ? isUserPass[1] : false;
            chainProxy = userPass
                ? outProxy.replace(userPass, btoa(userPass)) + chainRemark
                : outProxy + chainRemark;
        } else {
            chainProxy = outProxy.split('#')[0] + chainRemark;
        }
    }

    const customConfs = joinConfigSections(customConfigs.join("\n"), await fetchCustomSubs(customSubs));
    const configs = base64EncodeUtf8(joinConfigSections(nodeConfs, chainProxy, customConfs));

    return new Response(configs, {
        status: 200,
        headers: {
            'Content-Type': 'text/plain;charset=utf-8',
            'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
            'CDN-Cache-Control': 'no-store',
            'Profile-Title': `base64:${base64EncodeUtf8(`${_project_} Raw`)}`,
            'DNS': remoteDNS
        }
    });
}

/** 抓取并合并用户配置的自定义订阅（🔗 Subscriptions）。
 *  ⚠️ 必须自带超时：这是订阅生成链路上**唯一**会 await 一条完全不可控的上游请求的地方。
 *  裸 `fetch(url)` 时，上游「收下连接但不回包」会把整份订阅拖到平台放弃 —— 用户看到的就是无限转圈。
 *  超时口径与地址列表 URL 的抓取（utils 的 resolveUrlEntries，10s）保持一致；
 *  失败的 URL 返回空串，不影响其它自定义订阅，也不污染节点内容。 */
async function fetchCustomSubs(subs: string[]): Promise<string> {
    const results = await Promise.all(
        subs.map(async (url) => {
            try {
                const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
                if (!res.ok) return "";

                const text = (await res.text()).trim();
                if (!text) return "";

                if (isBase64(text)) {
                    try {
                        return base64DecodeUtf8(text);
                    } catch {
                        return text;
                    }
                }

                return text;
            } catch (error) {
                // 留痕（对齐 utils 里地址列表抓取的 B-53 约定）：自定义订阅静默消失最难排查。
                // 超时也走这条路径 —— 返回空串、不影响其它订阅。
                logger.warn(`[自定义订阅] ${url} 抓取失败（≤10s 超时或网络错误），已跳过：${safeErrorMessage(error)}`);
                return "";
            }
        })
    );

    return results
        .filter(Boolean)
        .join("\n");
}

/**
 * 拼接订阅文本段：保证相邻两段之间恰好一个换行。
 * 此前用 `+` 直接相连，chainProxy / customConfigs / customSubs 之间各自没有尾换行，
 * 相邻两段会粘成一行（`vless://a` + `vless://b` → `vless://avless://b`），客户端导入失败或丢节点。
 * VLConfs/TRConfs 逐行追加时自带尾换行，故已正确的组合（如 VLESS+Trojan）剥离中段多余尾换行后
 * 输出字节与既有行为完全一致；仅一段非空时原样返回，单段订阅输出字节不变。
 */
function joinConfigSections(...sections: string[]): string {
    const nonEmpty = sections.filter(section => section !== '');
    if (nonEmpty.length <= 1) return nonEmpty[0] ?? '';

    const head = nonEmpty.slice(0, -1).map(section => section.replace(/\n+$/, '')).join('\n');
    // 末段保留原样：其既有尾换行属于既有输出的一部分
    return `${head}\n${nonEmpty[nonEmpty.length - 1]}`;
}

function isBase64(str: string): boolean {
    // Strip newlines first so multi-line plain-text configs are not misidentified as base64
    const cleaned = str.replace(/[\r\n]/g, '');
    if (!cleaned || cleaned.length % 4 !== 0) return false;
    return /^[A-Za-z0-9+/=]+$/.test(cleaned);
}
