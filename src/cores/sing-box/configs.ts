import { getDataset } from '@kv';
import { buildDNS, retargetDnsDetour } from './dns';
import { buildRoutingRules, buildBlockAndBypassRules, buildBaseRoutingRules } from './routing';
import { buildChainOutbound, buildCleanProxyOutbound, buildUrlTest, buildWarpOutbound, buildWebsocketOutbound, redrawChainEarlyData } from './outbounds.js';
import { Outbound, WireguardEndpoint, Config } from '#types/sing-box';
import { buildEntryPortMap, getConfigItems, cleanProxyEntries, generateRemark, generateWsPath, isHttps, getProtocols, pickEarlyData, resetRemarkCounter, prependUpstreamItem, portsForHost, appendCleanProxyNodes, concatIf, omitEmpty, getChainExplicitEarlyData } from '@utils';
import { buildMixedInbound, tun } from './inbounds';
import { buildAclSingbox, ACL_BUILTIN_GROUP_TAGS, loadAclTemplateWithFallback } from '../acl-template';
import { configJsonResponse } from '@common';
import { DEFAULT_ACL_TEMPLATE_URL } from '../../common/defaults';
import { logger, normalizeLogLevel } from '@logger';

async function buildConfig(
    outbounds: Outbound[],
    endpoints: WireguardEndpoint[],
    selectorTags: string[],
    urlTestTags: string[],
    secondUrlTestTags: string[],
    isWarp: boolean,
    isChain: boolean
): Promise<Config> {
    const { logLevel } = globalThis.settings;
    const sbLogLevel = normalizeLogLevel(logLevel);

    const config: Config = {
        log: {
            disabled: sbLogLevel === "none",
            level: sbLogLevel === "none" ? undefined : sbLogLevel === "warning" ? "warn" : sbLogLevel,
            timestamp: true
        },
        dns: await buildDNS(isWarp, isChain),
        // 1.14.0 起远程规则集必须显式指定 HTTP 客户端，否则报
        // “implicit default HTTP client using default outbound for remote rule-sets is deprecated in
        //  sing-box 1.14.0 and will be removed in sing-box 1.16.0”。
        // 这里声明一个固定走 direct 下载的客户端（等价于旧的 download_detour: "direct"，但用的是新 schema），
        // 并由下方 route.default_http_client 设为全局默认，覆盖 geoip/geosite 与 ACL 模板的全部远程规则集。
        http_clients: [
            { tag: "http-direct", detour: "direct" }
        ],
        inbounds: [
            tun,
            buildMixedInbound()
        ],
        outbounds: [
            ...outbounds,
            {
                type: "selector",
                tag: "✅ Selector",
                outbounds: selectorTags,
                interrupt_exist_connections: false
            },
            {
                type: "direct",
                tag: "direct",
                domain_resolver: "dns-direct"
            }
        ],
        endpoints: omitEmpty(endpoints),
        route: buildRoutingRules(isWarp),
        ntp: {
            enabled: true,
            server: "time.cloudflare.com",
            server_port: 123,
            domain_resolver: "dns-direct",
            interval: "30m",
            write_to_system: false
        },
        experimental: {
            cache_file: {
                enabled: true,
                store_fakeip: true
            },
            clash_api: {
                external_controller: "127.0.0.1:9090",
                external_ui: "ui",
                default_mode: "Rule",
                external_ui_download_url: "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
                external_ui_download_detour: "direct"
            }
        }
    };

    // 远程规则集统一用上面声明的 HTTP 客户端下载（显式指定；从 config 自身取值，避免两处字面量漂移）
    config.route.default_http_client = config.http_clients[0].tag;

    const tag = isWarp ? "Warp - 最佳延迟 🚀" : "最佳延迟 🚀";
    const mainUrlTest = buildUrlTest(tag, urlTestTags, isWarp);
    config.outbounds.push(mainUrlTest);
    if (isWarp) config.outbounds.push(buildUrlTest("WoW - 最佳延迟 🚀", secondUrlTestTags, isWarp));
    if (isChain) config.outbounds.push(buildUrlTest("🔗 最佳延迟 🚀", secondUrlTestTags, isWarp));

    return config;
}

export async function getSbCustomConfig(isFragment: boolean): Promise<Response> {
    resetRemarkCounter();
    const {
        outProxy,
        ports,
        upstreamParams: { upstreamServer, upstreamPort }
    } = globalThis.settings;
    const protocols = getProtocols();
    const items = await getConfigItems(isFragment);
    const entryPortMap = buildEntryPortMap();
    const totalPorts = ports.filter(port => !isFragment || isHttps(port));
    // 已占用路径池词集合（仅「节点随机路径」开启时生效）：每个 ws 出站各抽一个互不相同的伪装路径
    const usedPaths = new Set<string>();
    // 已占用 early-data 阈值池：作用域与 usedPaths 一致（一次请求一个集合），
    // 同一份订阅内任意两个节点的 ed 两两不同（无放回抽取）
    const usedEds = new Set<number>();
    const chainProxy = outProxy ? buildChainOutbound(usedEds) : undefined;
    const isChain = !!chainProxy;
    // 用户在 outProxy URI 里显式写的 ed：原型只是模板、不出现在输出中，
    // 故把该值待到链式克隆点上消费一次（只给第一个链式节点），其余节点仍从池中无放回抽取
    let pendingChainEd = getChainExplicitEarlyData();

    // 上游代理条目（若配置）优先并入节点序列；分片订阅跳过
    prependUpstreamItem(items, totalPorts, isFragment);

    const proxyTags: string[] = [];
    const chainTags: string[] = [];
    const outbounds: Outbound[] = [];
    // 说明：本端不生成 XHTTP 节点（理由见下方「不生成 XHTTP 节点」注释段），
    // 因此这里不再需要 xpTags（XHTTP 分组记账）与 vlRemarks（XHTTP 复用备注编号）两张表。
    const selectorTags = concatIf(["最佳延迟 🚀"], isChain, "🔗 最佳延迟 🚀");

    // 按 cleanIPs 的输入顺序遍历：普通地址生成 VLESS/Trojan 节点，代理条目生成独立 socks/http(s) 节点
    //（只做节点：不设 detour、不进链式分支）
    for (const item of items) {
        if (item.kind === 'proxy') {
            appendCleanProxyNodes([item.value], outbounds, proxyTags, selectorTags, buildCleanProxyOutbound);
            continue;
        }

        const host = item.value;
        for (const protocol of protocols) {
            // B-52：分片订阅必须把 entries 自带的显式端口也按 TLS-only 过滤（见 @utils#portsForHost）
            const addrPorts = portsForHost(entryPortMap, host, totalPorts, isFragment);

            for (const port of addrPorts) {
                if ((port === upstreamPort) !== (host === upstreamServer)) continue;

                const tag = generateRemark(port, host, protocol, isFragment, false);
                const outbound = buildWebsocketOutbound(protocol, tag, host, port, generateWsPath(usedPaths), isFragment, pickEarlyData(usedEds));

                outbounds.push(outbound);
                proxyTags.push(tag);
                selectorTags.push(tag);

                if (isChain) {
                    const chainTag = generateRemark(port, host, protocol, isFragment, true);
                    const chain = structuredClone(chainProxy);
                    chain.tag = chainTag;
                    chain.detour = tag;
                    // structuredClone 会连 transport 一起复制：克隆体不得继承源节点的 early-data，
                    // 必须从同一 usedEds 池重新无放回抽取（否则所有链式节点共用同一阈值，形成固定指纹）；
                    // 用户显式写的 ed 则恰好由第一个克隆体使用一次
                    redrawChainEarlyData(chain, usedEds, pendingChainEd);
                    pendingChainEd = undefined;
                    outbounds.push(chain);

                    chainTags.push(chainTag);
                    selectorTags.push(chainTag);
                }
            }
        }
    }

    // sing-box 端**不生成** XHTTP 节点（此处曾按 cfnew-panel 的做法派生出「XHTTP 走 WS 传输」的
    // 等价节点，现已删除）：
    //
    // 1. 该派生节点与同地址的 WS 节点是**同一个出口**：同一个 host:port、同一个 Host/SNI/TLS、
    //    同一套 VLESS 首包与 UUID 鉴权，路径也都从同一个伪装路径池里抽（只补了 ` XHTTP` 后缀）。
    //    用户在 sing-box 里选哪一条，实际走的都是 Worker 的 WS 入站 —— 多出来的只是 id 不同、
    //    没有任何功能差异的重复条目。而 XHTTP 与 WS 真正的差异（HTTP POST / H2 复用 / XMUX）
    //    sing-box 一概无法表达，所以这份「XHTTP 节点」在 sing-box 里注定是名不副实的。
    // 2. 它不是 xhttp transport（SagerNet/sing-box 主线只认 http / ws / quic / grpc / httpupgrade，
    //    解析到未知 type 会**整份配置报错**），所以也不能改成 type:"xhttp"。
    // 3. 想走 XHTTP 的用户本来就有 ?app=xray 的 raw 订阅与 /sub/normal?app=xray 的 Xray JSON，
    //    以及 mihomo（≥ v1.19.22）—— 那三份输出才是真正可用的 XHTTP。
    //
    // 另外 sing-box 端此前比 Xray / Clash 多抽了 ed（xhttp 节点各占一个 usedEds 槽位），
    // 删除后本端的 usedEds 消耗顺序与另两端一致，WS / 链式节点的 ed 与路径也更接近。
    // 开关 xpConfigs 在本订阅里因此**不产生任何节点**（Worker 侧 XHTTP 入站仍由它接管）。

    const config = await buildConfig(
        outbounds,
        [],
        selectorTags,
        proxyTags,
        chainTags,
        false,
        isChain
    );

    // ACL4SSR 分组模板：load-balance/fallback → urltest，模板路由整体接管（失败回退默认）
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
                proxyTags,
                buildAclSingbox,
                result => result.outboundGroups.length === 0 && result.rules.length === 0
            );
            if (acl && (acl.outboundGroups.length > 0 || acl.rules.length > 0)) {
                // ACL 模板接管：去掉内置分组出站（✅ Selector 与各类「最佳延迟」），
                // 仅保留真实代理出站与 direct，路由与 final 由模板接管
                const retained = config.outbounds.filter(o => !ACL_BUILTIN_GROUP_TAGS.has(o.tag));
                config.outbounds = [...retained, ...acl.outboundGroups];
                // 拦截组（模板 `[]REJECT`）需要一个 `type:"block"` 出站作为成员载体：
                // 模板里的 REJECT 成员已映射到该 tag，缺了它 selector 就引用不存在的出站 ——
                // sing-box 的 check 不报，但客户端启动期解析出站失败、整份配置不可用。
                if (acl.blockOutbound) config.outbounds.push(acl.blockOutbound as unknown as Outbound);
                // C3：dns-remote 的 detour 原本指向被上面过滤掉的内置分组（✅ Selector / 各类「最佳延迟」），
                // 接管后这些 tag 已不存在 → sing-box 启动期解析出站失败、整份配置加载失败。
                // 取值口径见 @cores/acl-template 的 AclSingboxResult.final 注释：detour 与 clash_mode Global
                // 用「模板第一个分组」（默认上网策略），route.final 另走模板 FINAL（见下方赋值处）。
                // 兜底 direct：一个分组都没生成时用它 —— 不在 ACL_BUILTIN_GROUP_TAGS 里，必然存在。
                const aclDefaultGroup = acl.outboundGroups[0]?.tag ?? 'direct';
                retargetDnsDetour(config.dns, ACL_BUILTIN_GROUP_TAGS, aclDefaultGroup);
                // C6：模板接管的是「分流」，不能连基础规则一起丢。原先只前置 Block/Bypass，
                // sniff、hijack-dns（含 172.19.0.2 上游 DNS 劫持）、ip_is_private 直连、UDP reject
                // 全被整表替换掉 → 接管后 DNS/局域网/嗅探行为静默改变（与 Clash 端 C5 对称）。
                // 顺序与 Clash 端 ACL 分支逐条对齐：基础规则 → Block/Bypass 拦截 → 模板规则。
                const baseRules = buildBaseRoutingRules(false);
                // 基础规则里 clash_mode "Global" 原本指向内置 "✅ Selector"，而该分组正是被上面滤掉的那个；
                // 悬空出站会让 sing-box 启动期解析失败 → 整份配置加载失败。改写为 aclDefaultGroup（模板实际存在的
                // 出站，与 C3 的 dns-remote detour 同一目标），使「全局模式」切换在 ACL 下仍然有效。
                for (const rule of baseRules) {
                    if (rule.clash_mode === "Global") rule.outbound = aclDefaultGroup;
                }
                const blockBypass = buildBlockAndBypassRules();
                config.route.rules = [
                    ...baseRules,
                    ...blockBypass.rules,
                    ...acl.rules
                ];
                // rule_set 合并：既有地理规则集 + 模板内联 rule_set，保证 block/bypass 引用可用。
                // 必须按 tag 去重：模板里的 `[]GEOIP,CN` 会生成 tag `geoip-cn`，与面板自身 geo 资源
                // （bypassChina → geo-assets `geoip-cn`）撞名；sing-box 对重复 tag 直接 FATAL
                // （1.14 实测：`initialize router: duplicate rule-set tag: geoip-cn`）→ 整份配置加载失败。
                // 保留首次出现者（面板自身资源在前，优先）。
                const mergedRuleSets = [...blockBypass.ruleSets, ...acl.ruleSets];
                const ruleSetTags = new Set<string>();
                config.route.rule_set = mergedRuleSets.filter(rs => {
                    if (ruleSetTags.has(rs.tag)) return false;
                    ruleSetTags.add(rs.tag);
                    return true;
                });
                // route.final 跟随模板 FINAL（与 Clash 的 `MATCH,<组>` 同口径）；模板没写 FINAL 或它指向
                // 未生成的分组时，buildAclSingbox 已退化为第一个分组。
                config.route.final = acl.final;
            }
        } catch (error: any) {
            logger.warn('[ACL Config] apply singbox template error:', error?.message || error);
        }
    }

    return configJsonResponse(config);
}

export async function getSbWarpConfig(request: Request, env: Env): Promise<Response> {
    const { warpEndpoints } = globalThis.settings;
    const { warpAccounts } = await getDataset(request, env);

    const proxyTags: string[] = [];
    const chainTags: string[] = [];
    const outbounds: WireguardEndpoint[] = [];
    const selectorTags = [
        "Warp - 最佳延迟 🚀",
        "WoW - 最佳延迟 🚀"
    ];

    warpEndpoints.forEach((endpoint, index) => {
        const warpTag = `Warp_${String(index + 1).padStart(2, '0')} 🇮🇷`;
        proxyTags.push(warpTag);

        const wowTag = `WoW_${String(index + 1).padStart(2, '0')} 🌍`;
        chainTags.push(wowTag);

        selectorTags.push(warpTag, wowTag);
        const warpOutbound = buildWarpOutbound(warpAccounts[0], warpTag, endpoint);
        const wowOutbound = buildWarpOutbound(warpAccounts[1], wowTag, endpoint, warpTag);
        outbounds.push(warpOutbound, wowOutbound);
    });

    // Clean IPs / Domains 里的代理条目 → 独立可选节点（只做节点：不设 detour、不进链式分组）
    const extraOutbounds: Outbound[] = [];
    appendCleanProxyNodes(
        cleanProxyEntries(globalThis.settings.cleanIPs || []),
        extraOutbounds,
        proxyTags,
        selectorTags,
        buildCleanProxyOutbound
    );

    const config = await buildConfig(
        extraOutbounds,
        outbounds,
        selectorTags,
        proxyTags,
        chainTags,
        true,
        false
    );

    return configJsonResponse(config);
}
