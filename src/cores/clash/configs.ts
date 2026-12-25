import { getDataset } from '@kv';
import { buildDNS, retargetDnsDetour } from './dns';
import { buildRoutingRules, buildBaseRoutingRules, buildRuleProviders, buildBlockRules, buildBypassRules } from './routing';
import { buildChainOutbound, buildCleanProxyOutbound, buildUrlTest, buildWarpOutbound, buildWebsocketOutbound, buildXpOutbound, redrawChainEarlyData } from './outbounds';
// XHTTP 节点路径与 raw URI / Xray 侧共用同一份实现（随机路径规则只允许有一个来源）
import { buildXpNodePath } from '@cores/xp';
import type { WireguardOutbound, Config, Outbound } from '#types/clash';
// R-06：显式 early-data 判据与其余共享判据同一来源（原先三端各复制一份）
import { buildEntryPortMap, getConfigItems, cleanProxyEntries, generateRemark, generateWsPath, getProtocols, pickEarlyData, resetRemarkCounter, prependUpstreamItem, portsForHost, appendCleanProxyNodes, concatIf, enumerateXpNodes, remarkKeyOf, getChainExplicitEarlyData } from '@utils';
import { configJsonResponse } from '@common';
import { sniffer, tun } from './inbounds';
import { buildAclClash, ACL_BUILTIN_GROUP_TAGS, loadAclTemplateWithFallback } from '../acl-template';
import { DEFAULT_ACL_TEMPLATE_URL } from '../../common/defaults';
import { logger, normalizeLogLevel } from '@logger';

async function buildConfig(
    outbounds: Outbound[],
    selectorTags: string[],
    proxyTags: string[],
    chainTags: string[],
    isChain: boolean,
    isWarp: boolean,
    isPro: boolean
): Promise<Config> {
    const { logLevel, allowLANConnection, enableIPv6 } = globalThis.settings;
    const clashLogLevel = normalizeLogLevel(logLevel);
    const tcpSettings = isWarp ? {} : {
        "disable-keep-alive": false,
        "keep-alive-idle": 10,
        "keep-alive-interval": 15,
        "tcp-concurrent": true
    };

    const config: Config = {
        "mixed-port": 7890,
        // B-49：原先是硬编码 true，与 dns.ipv6（跟随 enableIPv6）不一致 ——
        // 用户关掉 IPv6 时，Clash 只停了 DNS 的 AAAA，连接层仍可走 IPv6 字面量，
        // 而 Xray（UseIPv4 / queryStrategy）与 sing-box（ipv4_only）在全局层面都已禁用。
        "ipv6": enableIPv6,
        "allow-lan": allowLANConnection,
        "unified-delay": false,
        "log-level": clashLogLevel === "none" ? "silent" : clashLogLevel,
        "mode": "rule",
        ...tcpSettings,
        "geo-auto-update": true,
        "geo-update-interval": 168,
        "external-controller": "127.0.0.1:9090",
        "external-controller-cors": {
            "allow-origins": ["*"],
            "allow-private-network": true
        },
        "external-ui": "ui",
        "external-ui-url": "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
        "profile": {
            "store-selected": true,
            "store-fake-ip": true
        },
        "dns": await buildDNS(isChain, isWarp, isPro),
        "tun": tun,
        "sniffer": sniffer,
        "proxies": outbounds,
        "proxy-groups": [
            {
                "name": "✅ Selector",
                "type": "select",
                "proxies": selectorTags
            }
        ],
        "rule-providers": buildRuleProviders(),
        "rules": buildRoutingRules(isWarp),
        "ntp": {
            "enable": true,
            "server": "time.cloudflare.com",
            "port": 123,
            "interval": 30
        }
    };

    const name = isWarp ? `Warp ${isPro ? "Pro " : ""}- 最佳延迟 🚀` : "最佳延迟 🚀";
    const mainUrlTest = buildUrlTest(name, proxyTags, isWarp);
    config["proxy-groups"].push(mainUrlTest);
    if (isWarp) config["proxy-groups"].push(buildUrlTest(`WoW ${isPro ? "Pro " : ""}- 最佳延迟 🚀`, chainTags, isWarp));
    if (isChain) config["proxy-groups"].push(buildUrlTest("🔗 最佳延迟 🚀", chainTags, isWarp));

    return config;
}

export async function getClNormalConfig(): Promise<Response> {
    resetRemarkCounter();
    const {
        outProxy,
        ports: cachedPorts,
        randomPath,
        xpConfigs,
        upstreamParams: { upstreamServer, upstreamPort }
    } = globalThis.settings;
    const { _VL_ } = globalThis.dict;
    // C-01 同型缺陷：解构得到的是 globalThis.settings.ports 的引用，而它与 KV 缓存（kv-cache）
    // 是同一数组对象（init.ts 用 Object.assign 浅拷贝、kv-cache 返回内部引用），原地 unshift 会在
    // 同一 isolate 内每生成一次配置就累积一个重复端口（[443] → [1080,443] → [1080,1080,443]），
    // 并可能被后续 PUT 持久化。故只在局部副本上操作，绝不写回 globalThis.settings。
    const ports = [...(cachedPorts || [])];
    // 已占用路径池词集合（仅「节点随机路径」开启时生效）：每个 ws 出站各抽一个互不相同的伪装路径
    const usedPaths = new Set<string>();
    // 已占用 early-data 阈值集合：每个 ws 出站各抽一个互不相同的 ed（无放回，两两不同）
    const usedEds = new Set<number>();
    // 用户显式给出的 ed：只让第一个链式产出节点使用，其余链式节点仍无放回抽取（保证两两不同）
    let pendingChainEd = getChainExplicitEarlyData();
    const chainProxy = outProxy ? buildChainOutbound(usedEds) : undefined;
    const isChain = !!chainProxy;
    const items = await getConfigItems(false);
    const entryPortMap = buildEntryPortMap();
    const protocols = getProtocols();

    // 上游代理条目（若配置）优先并入节点序列；判定与插入顺序由共享助手统一维护
    prependUpstreamItem(items, ports);

    const proxyTags: string[] = [];
    const chainTags: string[] = [];
    // XHTTP 节点单独记账：进 ✅ Selector（可选）与 ACL 模板分组，但**不进** proxyTags，
    // 即不参与「最佳延迟」url-test —— 两种传输混进同一个延迟采样组会改变既有 WS 节点组的切换行为。
    const xpTags: string[] = [];
    const outbounds: Outbound[] = [];
    const selectorTags = concatIf(["最佳延迟 🚀"], isChain, "🔗 最佳延迟 🚀");
    // 每个 (地址, 端口) 的 VLESS 节点备注：XHTTP 节点复用同一个基准名（与 raw URI 侧
    // `${wsRemark} XHTTP` 一致），因此不额外消耗 generateRemark 的编号，既有节点输出逐字不变。
    const vlRemarks = new Map<string, string>();



    // 按 cleanIPs 的输入顺序遍历：普通地址生成 VLESS/Trojan 节点，代理条目生成独立 socks/http(s) 节点
    //（只做节点：不设 dialer-proxy、不进链式分支）
    for (const item of items) {
        if (item.kind === 'proxy') {
            appendCleanProxyNodes([item.value], outbounds, proxyTags, selectorTags, buildCleanProxyOutbound);
            continue;
        }

        const host = item.value;
        for (const protocol of protocols) {
            const addrPorts = portsForHost(entryPortMap, host, ports);

            for (const port of addrPorts) {
                if ((port === upstreamPort) !== (host === upstreamServer)) continue;

                const tag = generateRemark(port, host, protocol, false, false);
                // 记下 VLESS 的备注供第二趟 XHTTP 节点复用（协议可能只有 Trojan，故按协议判定）
                if (protocol === _VL_) vlRemarks.set(remarkKeyOf(host, port), tag);
                const outbound = buildWebsocketOutbound(protocol, tag, host, port, generateWsPath(usedPaths), pickEarlyData(usedEds));

                // B-45 之后 buildWebsocketOutbound 不再返回 null（非 TLS 端口的 Trojan 也保留），
                // 故这里不再需要 if (outbound) 守卫。
                proxyTags.push(tag);
                selectorTags.push(tag);
                outbounds.push(outbound);

                if (isChain) {
                    const chainTag = generateRemark(port, host, protocol, false, true);
                    let chain = structuredClone(chainProxy);
                    // 克隆体不得继承源节点的 early-data：显式 ed 恰好给第一个克隆体，其余无放回重抽
                    redrawChainEarlyData(chain, usedEds, pendingChainEd);
                    pendingChainEd = undefined; // 只消费一次
                    chain['name'] = chainTag;
                    chain['dialer-proxy'] = tag;
                    outbounds.push(chain);

                    chainTags.push(chainTag);
                    selectorTags.push(chainTag);
                }
            }
        }
    }

    // XHTTP 节点（可选）：第二趟遍历，理由与 Xray 侧一致 —— 放在所有 WS/链式节点之后，
    // 且备注复用 vlRemarks，因此不会移动既有节点的编号。
    // 取舍：只承载 VLESS（worker 入站无 Trojan 分支）、不生成链式（outProxy 链只作用于 WS 节点）、
    // 不进 proxyTags（不参与「最佳延迟」url-test）。
    // R-08：枚举逻辑统一走 @utils#enumerateXpNodes，本端只负责渲染成 clash 出站。
    if (xpConfigs === true) {
        for (const plan of enumerateXpNodes({
            items, entryPortMap, ports, vlRemarks,
            upstreamServer, upstreamPort, isFragment: false,
            nextPath: () => buildXpNodePath(randomPath, usedPaths),
            // 与 WS 共用 usedEds：同一次生成内 ed 两两不同
            nextEd: () => pickEarlyData(usedEds)
        })) {
            // 路径末尾带 `?ed=`，与 raw URI 的 XHTTP 节点同形；mihomo 的 xhttp 客户端会把它拆成 query
            outbounds.push(buildXpOutbound(plan.tag, plan.host, plan.port, `${plan.path}?ed=${plan.ed}`));
            xpTags.push(plan.tag);
            selectorTags.push(plan.tag);
        }
    }

    const config = await buildConfig(
        outbounds,
        selectorTags,
        proxyTags,
        chainTags,
        isChain,
        false,
        false
    );

    // ACL4SSR 分组模板：启用时用模板分组 + 规则整体接管（失败回退默认）
    const { aclEnabled, aclTemplate } = globalThis.settings;
    // 启用分组模板但 Template URL 未填（空串/纯空白/缺失）→ 用内置远程模板地址兜底，
    // 避免「开关打开却静默不生效」。地址来源唯一：@common/defaults。
    const aclUrl = aclTemplate?.trim() || DEFAULT_ACL_TEMPLATE_URL;
    if (aclEnabled && aclUrl) {
        try {
            // 已配置的地址取不到有效内容（404 / 被墙 / 格式不符）时，旧行为是**静默跳过** ——
            // 用户只看到「开关已启用却仍是内置分组」。故退回内置地址再试一次；两次都取不到才保持内置分组。
            const acl = await loadAclTemplateWithFallback(
                aclUrl,
                // XHTTP 节点同样交给模板分组：它们不在 proxyTags 里（不参与内置 url-test），
                // 但必须出现在模板生成的节点分组中，否则 ACL 接管后这些节点在 UI 上不可选。
                [...proxyTags, ...xpTags],
                buildAclClash,
                result => result.groups.length === 0 && result.rules.length === 0
            );
            if (acl && (acl.groups.length > 0 || acl.rules.length > 0)) {
                // ACL 模板接管：proxy-groups 整体替换为模板组（去掉内置 Selector/最佳延迟）
                config["proxy-groups"] = acl.groups;
                // C3：proxy-groups 被替换后，DNS 里 `#✅ Selector` / `#🔗 最佳延迟 🚀` 之类的 detour 随之悬空
                // （mihomo 解析到不存在的策略组）→ 改指向模板实际生成的第一个分组（等价旧语义：默认组解析 DoH）；
                // 模板一个分组都没生成时退回内置 DIRECT —— mihomo 恒存在，代价是 DoH 改走直连解析。
                const aclDnsDetour = acl.groups.length > 0 ? acl.groups[0].name : 'DIRECT';
                retargetDnsDetour(config.dns, ACL_BUILTIN_GROUP_TAGS, aclDnsDetour);
                // C5：ACL 接管重建 rules 时必须保留基础规则行（GEOIP,lan,DIRECT,no-resolve 与
                // NETWORK,udp,REJECT / AND,((NETWORK,udp),(DST-PORT,443)),REJECT），否则局域网不再直连、
                // UDP 也不再被策略性 reject，行为与未接管时不一致。
                // 顺序：base 基础行 → Block/Bypass 拦截（广告/色情/恶意/挖矿等 REJECT，国内/直连 DIRECT）
                // → 模板规则；Block/Bypass 放在模板规则之前，避免模板规则覆盖掉 Block 拦截。
                // 基础行传 false：本入口（getClNormalConfig）的 buildConfig isWarp 恒为 false，取非 Warp 分支。
                //
                // 模板的 `MATCH,<组>` 就是模板自己声明的 FINAL（默认去向），**必须原样保留**：
                // 原实现用 `filter(r => !r.startsWith('MATCH,'))` 把它丢掉、再用「第一个 select 分组」补一条，
                // 结果是模板写着 FINAL → 「🐟 漏网之鱼」，生成出来的却是 `MATCH,🚀 节点选择`（与模板不符）。
                // MATCH 是终止规则：它之后的行永远不会再被匹配，故把模板的 MATCH 统一钉到最后。
                const aclMatchRules = acl.rules.filter(r => r.startsWith('MATCH,'));
                config.rules = [
                    ...buildBaseRoutingRules(false),
                    ...buildBlockRules(),
                    ...buildBypassRules(),
                    ...acl.rules.filter(r => !r.startsWith('MATCH,')),
                    ...aclMatchRules
                ];
                if (!aclMatchRules.length) {
                    // 只有「模板没写 FINAL」才需要兜底：取第一个 select 分组（主流模板即「🚀 节点选择」）；
                    // 零分组兜底：模板只有规则、一个分组都没生成时该名字并不存在（proxy-groups 为空）
                    // → MATCH 策略悬空、mihomo 加载失败。退回内置 DIRECT（恒存在）。
                    const fallback = acl.groups.find(g => g.type === 'select') || acl.groups[0];
                    config.rules.push(`MATCH,${fallback ? fallback.name : 'DIRECT'}`);
                }
                // 规则集引用：模板 provider 合并进既有 provider（避免重名），不清空
                const existingProviders = config["rule-providers"] || {};
                config["rule-providers"] = {
                    ...existingProviders,
                    ...(acl.providers || {})
                };
            }
        } catch (error: any) {
            logger.warn('[ACL Config] apply clash template error:', error?.message || error);
        }
    }

    return configJsonResponse(config);
}

export async function getClWarpConfig(request: Request, env: Env, isPro: boolean): Promise<Response> {
    const { warpEndpoints } = globalThis.settings;
    const { warpAccounts } = await getDataset(request, env);

    const proxyTags: string[] = [];
    const chainTags: string[] = [];
    const outbounds: WireguardOutbound[] = [];
    const proSign = isPro ? "Pro " : "";
    const selectorTags = [
        `Warp ${proSign}- 最佳延迟 🚀`,
        `WoW ${proSign}- 最佳延迟 🚀`
    ];

    warpEndpoints.forEach((endpoint, index) => {
        const warpTag = `Warp_${String(index + 1).padStart(2, '0')} ${proSign}🇮🇷`;
        proxyTags.push(warpTag);

        const wowTag = `WoW_${String(index + 1).padStart(2, '0')} ${proSign}🌍`;
        chainTags.push(wowTag);

        selectorTags.push(warpTag, wowTag);
        const warpOutbound = buildWarpOutbound(warpAccounts[0], warpTag, endpoint, '', isPro);
        const wowOutbound = buildWarpOutbound(warpAccounts[1], wowTag, endpoint, warpTag, false);
        outbounds.push(warpOutbound, wowOutbound);
    });

    // Clean IPs / Domains 里的代理条目 → 独立可选节点（只做节点：不设 dialer-proxy、不进链式分组）
    const cleanProxyOutbounds: Outbound[] = [];
    appendCleanProxyNodes(
        cleanProxyEntries(globalThis.settings.cleanIPs || []),
        cleanProxyOutbounds,
        proxyTags,
        selectorTags,
        buildCleanProxyOutbound
    );

    const config = await buildConfig(
        [...outbounds, ...cleanProxyOutbounds],
        selectorTags,
        proxyTags,
        chainTags,
        false,
        true,
        isPro
    );

    return configJsonResponse(config);
}
