import {
    base64ToDecimal,
    isBareIPv4,
    isBareIPv6,
    toRange,
    // R-04 / R-05：判据的唯一真源（原先三端各复制一份，见 @utils 内注释）
    resolveNodeTls,
    normalizeTransportPath,
    earlyDataHeaderName,
    omitEmpty,
    type CleanProxyEntry
} from '@utils';

// XHTTP 的路径 / xPadding 约定与 raw URI（@common/handlers）共用同一份实现，
// 避免两种订阅输出对同一节点给出不同的 mode / extra。
import { XP_MODE, buildXpExtra } from '@cores/xp';

import {
    Outbound,
    StreamSettings,
    Sockopt,
    VlessSettings,
    TrojanSettings,
    TlsSettings,
    RealitySettings,
    RawSettings,
    WsSettings,
    HttpupgradeSettings,
    GrpcSettings,
    XpSettings,
    HttpSocksSettings,
    ShadowsocksSettings,
    VmessSettings,
    Noise,
    FreedomSettings,
    WireguardSettings,
    Fingerprint,
    TransportType,
    DomainStrategy,
    Transport,
    FinalMask,
    FragmentPacket
} from '#types/xray';

function buildOutbound<T>(
    protocol: string,
    tag: string,
    enableMux: boolean,
    settings: T,
    streamSettings?: StreamSettings
): Outbound {
    return {
        protocol,
        mux: enableMux ? {
            enabled: true,
            concurrency: 8,
            xudpConcurrency: 16,
            xudpProxyUDP443: "reject"
        } : undefined,
        settings: settings,
        streamSettings,
        tag
    } as Outbound;
}

export function buildFreedomOutbound(
    isFragment: boolean,
    isUdpNoises: boolean,
    tag: string,
    length?: string,
    interval?: string,
    packets?: FragmentPacket
): Outbound {
    const { enableTFO, enableIPv6 } = globalThis.settings;
    const freedomSettings: FreedomSettings = {
        domainStrategy: isFragment ? undefined : enableIPv6 ? "UseIPv4v6" : "UseIPv4"
    };

    const streamSettings: StreamSettings = {
        sockopt: isFragment ? buildSockopt(true, enableTFO, "UseIP") : undefined,
        finalmask: buildFinalMask(isFragment, isUdpNoises, length, interval, packets)
    };

    return {
        protocol: "freedom",
        settings: freedomSettings,
        streamSettings,
        tag
    } satisfies Outbound;
}

/**
 * 地址型传输节点（WS / XHTTP）共用的 TLS 上下文。
 *
 * 抽成一处是为了让两种传输**永远**共用同一套 SNI / ECH / alpn / allowInsecure 判定：
 * 它们是「同一个服务器地址的两条传输」，一旦判定分叉，同一订阅里就会出现
 * 一条 URI 写 tls+ech、另一条 JSON 写 none 的自相矛盾节点。
 */
interface NodeTlsContext {
    /** selectSniHost 给出的 Host 头值（同时用作 wsSettings / xhttpSettings 的 host） */
    host: string;
    /** 该 (地址, 端口) 是否按 TLS 处理 */
    isTLS: boolean;
    tlsSettings?: TlsSettings & { allowInsecure: boolean };
}

function buildNodeTlsContext(address: string, port: number, isFragment: boolean): NodeTlsContext {
    const { settings: { fingerprint } } = globalThis;

    // R-04：判据统一走 @utils#resolveNodeTls，与 sing-box / Clash 同一份实现。
    // 该函数内部保证「先 hostSniList 再 echServerName」的抽取顺序、名单为空时 ECH 名回退到
    // 本节点 host；alpn 恒取前端 ALPN 设置，不再因启用 ECH 而抑制（G13-C10）。
    const criterion = resolveNodeTls(address, port, isFragment);

    return {
        host: criterion.host,
        isTLS: criterion.isTLS,
        tlsSettings: criterion.isTLS ? buildTlsSettings(
            criterion.sni,
            fingerprint,
            criterion.allowInsecure,
            !!criterion.echName,
            criterion.echName,
            criterion.alpn,
        ) : undefined
    };
}

export function buildWebsocketOutbound(
    tag: string,
    protocol: string,
    address: string,
    port: number,
    path: string,
    earlyData: number,
    isFragment: boolean,
    fragLength?: string,
    fragInterval?: string
): Outbound {
    const {
        settings: { enableTFO },
        globalConfig: { userID, TrPass },
        dict: { _VL_ }
    } = globalThis;

    const { host, isTLS, tlsSettings } = buildNodeTlsContext(address, port, isFragment);

    const streamSettings: StreamSettings = {
        network: "ws",
        // early-data：由调用点用 pickEarlyData(usedEds) 无放回抽取（2048..2560）后传入，本函数不产生随机，
        // 以保证同一份订阅内任意两个节点的 ed 两两不同（与 generateWsPath 在调用点求值同一套路）。
        // 下限不再取更低：ed 是「首包长度阈值」，首包超过它会直接不启用 Early Data（丢 0-RTT）。
        ...buildTransport("ws", "none", path, host, earlyData),
        security: isTLS ? "tls" : "none",
        tlsSettings,
        sockopt: buildSockopt(true, enableTFO, "UseIP"),
        finalmask: buildFinalMask(isFragment, false, fragLength, fragInterval)
    };

    if (protocol === _VL_) return buildOutbound<VlessSettings>(protocol, tag, false, {
        vnext: [{
            address,
            port,
            users: [
                {
                    id: userID,
                    encryption: "none"
                }
            ]
        }]
    }, streamSettings);

    return buildOutbound<TrojanSettings>(protocol, tag, false, {
        servers: [{
            address,
            port,
            password: TrPass
        }]
    }, streamSettings);
}

/**
 * XHTTP（HTTP POST / stream-one）出站。
 *
 * 只承载 VLESS：worker 的 XHTTP 入站按首包直接当 VLESS 处理，没有 Trojan 分支
 * （与参考实现 cfnew 一致），给 Trojan 生成 type=xhttp 的节点只会连不上。
 *
 * 与 buildWebsocketOutbound 的差异：
 * - 没有 early-data：`ed` 是 WebSocket 协议头的语义，XHTTP 下无意义，故不抽 usedEds；
 *   `xhttpSettings.path` 必须保持纯路径，不能拼 `?ed=`（部分 Xray 系客户端不会拆分 query，
 *   带上后节点连不上，线上回归）；raw URI 的 path 仍按约定带 `?ed=`；
 * - 没有 finalmask：TLS 分片只作用于「客户端到目标的 TLS 握手」，XHTTP 走的是 HTTP 层，
 *   两者叠加没有意义，分片订阅也不会生成 XHTTP 节点；
 * - 路径与填充参数来自 @cores/xp，与 raw URI 共用同一份约定。
 */
export function buildXpOutbound(
    tag: string,
    address: string,
    port: number,
    path: string
): Outbound {
    const {
        settings: { enableTFO },
        globalConfig: { userID },
        dict: { _VL_ }
    } = globalThis;

    // isFragment 恒 false：XHTTP 只出现在非分片订阅（分片节点与传输无关），
    // 因此这里允许启用 ECH，与同地址的 WS 节点保持一致。
    const { host, isTLS, tlsSettings } = buildNodeTlsContext(address, port, false);

    const streamSettings: StreamSettings = {
        network: "xhttp",
        xhttpSettings: {
            host,
            path,
            mode: XP_MODE,
            // 与 raw URI 的 extra 参数同源，保证两类客户端的填充头名 / 键名逐字一致；
            // 第二个参数 = 是否附加 XMUX（env XP_XMUX），两个入参都必须与 raw URI 侧一致
            extra: buildXpExtra(userID, true)
        } satisfies XpSettings,
        security: isTLS ? "tls" : "none",
        tlsSettings,
        sockopt: buildSockopt(true, enableTFO, "UseIP")
    };

    return buildOutbound<VlessSettings>(_VL_, tag, false, {
        vnext: [{
            address,
            port,
            users: [
                {
                    id: userID,
                    encryption: "none"
                }
            ]
        }]
    }, streamSettings);
}

export function buildWarpOutbound(
    warpAccount: WarpAccount,
    endpoint: string,
    isWoW: boolean,
    isPro: boolean,
    isKnocker: boolean
): Outbound {
    const { warpIPv6, reserved, publicKey, privateKey } = warpAccount;
    let wgSettings: WireguardSettings = {
        address: [
            "172.16.0.2/32",
            warpIPv6
        ],
        mtu: 1280,
        peers: [
            {
                endpoint: isWoW ? "162.159.192.1:2408" : endpoint,
                publicKey: publicKey,
                keepAlive: 5
            }
        ],
        // G13-C17：Xray 的 WireguardSettings.reserved 声明为 number[]（xray.d.ts:332），
        // 与 Clash 的 base64 字符串（clash.d.ts:181）属内核 schema 差异，故此处保持十进制字节数组不变。
        reserved: base64ToDecimal(reserved),
        secretKey: privateKey
    };

    const streamSettings: StreamSettings = {};
    if (isWoW) {
        streamSettings.sockopt = buildSockopt(false, false, undefined, "proxy");
    } else if (isPro) {
        if (isKnocker) {
            const {
                knockerNoiseMode,
                noiseCountMin,
                noiseCountMax,
                noiseSizeMin,
                noiseSizeMax,
                noiseDelayMin,
                noiseDelayMax
            } = globalThis.settings;

            wgSettings = {
                ...wgSettings,
                wnoise: knockerNoiseMode,
                wnoisecount: toRange(noiseCountMin, noiseCountMax),
                wpayloadsize: toRange(noiseSizeMin, noiseSizeMax),
                wnoisedelay: toRange(noiseDelayMin, noiseDelayMax)
            };

        } else {
            streamSettings.finalmask = buildFinalMask(false, isPro)
        }
    }

    return {
        protocol: "wireguard",
        settings: wgSettings,
        streamSettings: omitEmpty(streamSettings),
        tag: isWoW ? "chain" : "proxy"
    } satisfies Outbound;
}

// earlyData：链式出站同样启用 early-data，由调用点用 pickEarlyData(usedEds) 抽取，与主出站共用去重池
/**
 * Clean IPs / Domains 里的 socks / socks5 / http(s) 代理条目 → 独立可选节点出站。
 * 与链式出站的区别：不挂 dialerProxy、不做链式，就是这个节点自己的出站。
 */
export function buildCleanProxyOutbound(proxy: CleanProxyEntry, tag: string): Outbound {
    const isHttpsProxy = proxy.protocol === 'https';
    // IP 主机上证书几乎不可能有效（无 iPAddress SAN），且 SNI 规范上不允许是 IP 字面量：
    // 这种情况不校验证书、也不下发 serverName；域名主机保持严格校验 + SNI = 主机名。
    const isIPHost = isBareIPv4(proxy.server) || isBareIPv6(proxy.server);
    const streamSettings: StreamSettings = {
        network: 'tcp',
        security: isHttpsProxy ? 'tls' : 'none',
        tlsSettings: isHttpsProxy
            ? buildTlsSettings(isIPHost ? '' : proxy.server, undefined, isIPHost, false)
            : undefined,
        sockopt: buildSockopt(false, false, 'UseIPv4')
    };

    const hasCredentials = Boolean(proxy.username || proxy.password);

    return buildOutbound<HttpSocksSettings>(
        // xray 的 socks 出站协议名为 socks（socks / socks5 都归它）
        (proxy.protocol === 'http' || isHttpsProxy) ? 'http' : 'socks',
        tag,
        true,
        {
            servers: [{
                address: proxy.server,
                port: proxy.port,
                ...(hasCredentials ? {
                    users: [{ user: proxy.username ?? '', pass: proxy.password ?? '' }]
                } : {})
            }]
        },
        streamSettings
    );
}

export function buildChainOutbound(earlyData: number): Outbound | undefined {
    const {
        dict: { _VL_, _TR_, _SS_, _VM_ },
        settings: {
            outProxyParams: {
                protocol, server: address, port,
                user, pass, password, method, uuid,
                flow, security, type, sni, fp,
                host, path, alpn, pbk, sid, spx,
                headerType, serviceName, mode,
                authority
            }
        }
    } = globalThis;

    const streamSettings: StreamSettings = {
        network: type || "raw",
        ...buildTransport(type, headerType, path, host, earlyData, serviceName, mode, authority),
        security,
        // 链式出站（outProxy）不经 selectSniHost，无 customCdnAddrs 语义 → allowInsecure 恒 false（行为不变）
        tlsSettings: security === 'tls' ? buildTlsSettings(sni || address, fp, false, false, undefined, alpn) : undefined,
        realitySettings: security === "reality" ? buildRealitySettings(sni, fp, pbk, sid, spx) : undefined,
        sockopt: buildSockopt(false, false, "UseIPv4", "proxy")
    };

    const enableMux = !(security === "reality" || type === "grpc");

    switch (protocol) {
        case 'http':
        case 'socks':
            return buildOutbound<HttpSocksSettings>(protocol, "chain", enableMux, {
                servers: [{
                    address,
                    port,
                    users: [{
                        user,
                        pass
                    }]
                }]
            }, streamSettings);

        case _SS_:
            return buildOutbound<ShadowsocksSettings>(protocol, "chain", enableMux, {
                servers: [{
                    address,
                    port,
                    method,
                    password
                }]
            }, streamSettings);

        case _VL_:
            return buildOutbound<VlessSettings>(protocol, "chain", enableMux, {
                vnext: [{
                    address,
                    port,
                    users: [{
                        id: uuid,
                        flow: flow,
                        encryption: "none"
                    }]
                }]
            }, streamSettings);

        case _VM_:
            return buildOutbound<VmessSettings>(protocol, "chain", enableMux, {
                vnext: [{
                    address,
                    port,
                    users: [{
                        id: uuid,
                        security: "auto"
                    }]
                }]
            }, streamSettings);

        case _TR_:
            return buildOutbound<TrojanSettings>(protocol, "chain", enableMux, {
                servers: [{
                    address,
                    port,
                    password
                }]
            }, streamSettings);

        default:
            return undefined;
    }
}

function buildTransport(
    type: TransportType,
    headerType?: "http" | "none",
    path: string = "/",
    host?: string,
    earlyData?: number,
    serviceName?: string,
    mode?: string,
    authority?: string
): Record<string, Transport> {
    // R-05：传输层 path 的唯一预处理（剥掉 query）。B-50 的成因就是这里 —— outProxy 的
    // `?ed=` 若原样写进 wsSettings.path，客户端会把整串当成 WS 请求路径，节点连不上；
    // early-data 阈值另有 maxEarlyData 字段承载。普通节点的 path 不含 query → 输出逐字不变。
    path = normalizeTransportPath(path);

    switch (type) {
        case 'tcp':
        case 'raw':
            return {
                rawSettings: {
                    header: headerType === 'http'
                        ? {
                            type: "http",
                            request: {
                                headers: {
                                    "Host": host?.split(','),
                                    "Accept-Encoding": ["gzip, deflate"],
                                    "Connection": ["keep-alive"],
                                    "Pragma": "no-cache"
                                },
                                path: path.split(','),
                                method: "GET",
                                version: "1.1"
                            }
                        }
                        : { type: "none" }
                } satisfies RawSettings
            };

        case 'ws':
            return {
                wsSettings: {
                    host: host,
                    path: path,
                    maxEarlyData: earlyData,
                    earlyDataHeaderName: earlyDataHeaderName(earlyData)
                } satisfies WsSettings
            };

        case 'httpupgrade':
            return {
                httpupgradeSettings: {
                    host: host,
                    path: path
                } satisfies HttpupgradeSettings
            };

        case 'grpc':
            return {
                grpcSettings: {
                    authority: authority,
                    multiMode: mode === 'multi',
                    serviceName: serviceName
                } satisfies GrpcSettings
            };

        default:
            return {};
    };
}

function buildSockopt(
    enableHappyEyeballs: boolean,
    tcpFastOpen: boolean,
    domainStrategy?: DomainStrategy,
    dialerProxy?: string
): Sockopt {
    return {
        domainStrategy,
        dialerProxy,
        tcpFastOpen: tcpFastOpen || undefined,
        happyEyeballs: enableHappyEyeballs ? {
            tryDelayMs: 250,
            prioritizeIPv6: false,
            interleave: 2,
            maxConcurrentTry: 4
        } : undefined
    };
}

function buildTlsSettings(
    serverName: string,
    fingerprint: Fingerprint | undefined,
    allowInsecure: boolean,
    enableECH: boolean,
    echServerName?: string,
    alpn?: string
): TlsSettings & { allowInsecure: boolean } {
    const { localDNS, remoteDNS } = globalThis.settings;
    // H3：ECH 配置查询（HTTPS RR）改走 DoH（remoteDNS），不再用明文 UDP ——
    // 否则刚要用 ECH 藏起来的域名会在同一跳被明文 DNS 交出去。
    // remoteDNS 非 DoH（如被填成裸 IP 或 tls://）时保持原有 udp://localDNS 行为，避免生成非法配置。
    const echQueryDNS = /^https:\/\//i.test(remoteDNS)
        ? remoteDNS
        : `udp://${localDNS === "localhost" ? "8.8.8.8" : localDNS}`;

    return {
        serverName,
        // G13-C9：xray.d.ts 的 Fingerprint 联合类型已含 "randomized"（xray.d.ts:16-26），
        // 本端可直接原样下发；Clash 才需要映射成 "random"（只需一端做映射，此处保持直通）。
        // 无 fingerprint（HTTPS 代理这类只需校验证书的场景）时不写该字段。
        ...(fingerprint ? { fingerprint } : {}),
        // 与 sing-box 的 insecure / Clash 的 skip-cert-verify 同源同值：仅当地址来自 customCdnAddrs 时为 true
        allowInsecure,
        alpn: alpn?.split(','),
        echConfigList: enableECH
            ? echServerName
                ? `${echServerName}+${echQueryDNS}`
                : echQueryDNS
            : undefined
    }
}

function buildRealitySettings(
    serverName: string,
    fingerprint: Fingerprint,
    publicKey: string,
    shortId: string,
    spiderX: string
): RealitySettings {
    return {
        serverName,
        fingerprint: fingerprint,
        publicKey,
        shortId,
        spiderX,
        show: false,
        allowInsecure: false
    }
}

function buildUDPNoises(panelNoises: XrUdpNoise[]): Noise[] {
    return panelNoises.flatMap(({ type, packet, delay, count }) => {
        const noise: Noise = type === "rand"
            ? {
                rand: packet,
                randRange: "0-255",
                delay
            }
            : {
                type,
                packet: type === "array" ? packet.split(",").map(Number) : packet,
                delay
            };

        return Array.from({ length: count }, () => noise);
    });
}

function buildFinalMask(
    isFragment: boolean,
    isUdpNoise: boolean,
    fragLength?: string,
    fragDelay?: string,
    fragPacket?: FragmentPacket
): FinalMask | undefined {
    if (!isFragment && !isUdpNoise) return;
    const {
        settings: {
            fragmentPackets,
            fragmentLengthMin,
            fragmentLengthMax,
            fragmentIntervalMin,
            fragmentIntervalMax,
            fragmentMaxSplitMin,
            fragmentMaxSplitMax,
            xrayUdpNoises
        }
    } = globalThis;

    return {
        tcp: isFragment ? [
            {
                type: "fragment",
                settings: {
                    packets: fragPacket || fragmentPackets,
                    length: fragLength || toRange(fragmentLengthMin, fragmentLengthMax) as string,
                    delay: fragDelay || toRange(fragmentIntervalMin, fragmentIntervalMax) as string,
                    maxSplit: toRange(fragmentMaxSplitMin, fragmentMaxSplitMax)
                }
            }
        ] : undefined,
        udp: isUdpNoise ? [
            {
                type: "noise",
                settings: {
                    reset: "30-60",
                    noise: buildUDPNoises(xrayUdpNoises)
                }
            }
        ] : undefined
    }
}
