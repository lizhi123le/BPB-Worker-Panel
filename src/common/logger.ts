/**
 * 后端日志门控。
 *
 * 面板的 Log Level 同时控制 Worker 自身输出到 Workers Logs 的日志：
 *   none    —— 全部关闭（平台自动生成的请求日志不受 Worker 控制，仍会保留）
 *   error   —— 仅 error
 *   warning —— error + warning
 *   info    —— error + warning + info
 *   debug   —— 全部输出，含 debug 诊断
 *
 * 所有服务端 console 输出必须经过这里。直接调用 console.* 会绕过面板设置，
 * 导致选择 Disabled 后协议日志仍然持续刷屏。
 *
 * 本模块保持零依赖（只读 globalThis.settings），避免与 @common / @kv 形成循环依赖。
 */

export type LogLevel = "none" | "error" | "warning" | "info" | "debug";
type ActiveLogLevel = Exclude<LogLevel, "none">;
/** 协议作用域日志可指定的输出等级；forceInfo 仅用于显式 env 诊断开关。 */
export type BackendLogLevel = ActiveLogLevel | "forceInfo";
/** 协议层统一使用的日志回调：默认 info，可显式指定 debug/warning/error。 */
export type ScopedLogFn = (info: string, event?: string, level?: BackendLogLevel) => void;

/** 数值越大输出越详细；none 为 0，任何级别都不通过 */
const LEVEL_WEIGHT: Record<LogLevel, number> = {
    none: 0,
    error: 1,
    warning: 2,
    info: 3,
    debug: 4
};

const LEVEL_ALIASES: Record<string, LogLevel> = {
    none: "none",
    disable: "none",
    disabled: "none",
    silent: "none",
    off: "none",
    error: "error",
    warning: "warning",
    warn: "warning",
    info: "info",
    debug: "debug",
    trace: "debug",
    verbose: "debug"
};

/** 把持久化/面板传入的值归一到受支持的日志等级；未知值回退到出厂默认 warning。 */
export function normalizeLogLevel(value: unknown): LogLevel {
    if (typeof value !== "string") return "warning";
    const key = value.trim().toLowerCase();
    return Object.prototype.hasOwnProperty.call(LEVEL_ALIASES, key)
        ? LEVEL_ALIASES[key]
        : "warning";
}

/** 当前请求生效的日志等级（每次读取 globalThis.settings，面板保存后下一次请求立即生效）。 */
export function getLogLevel(): LogLevel {
    return normalizeLogLevel((globalThis as { settings?: { logLevel?: unknown } }).settings?.logLevel);
}

/** 判断某等级在当前配置下是否应输出；用于昂贵的诊断字符串拼接前短路。 */
export function isLogLevelEnabled(level: ActiveLogLevel): boolean {
    return LEVEL_WEIGHT[level] <= LEVEL_WEIGHT[getLogLevel()];
}

/**
 * 与 console 同名方法对应的等级化后端日志器。
 * info 走 console.log（保持 Workers Logs 既有分类），debug 走 console.debug。
 */
export const logger = {
    debug(...args: unknown[]): void {
        if (isLogLevelEnabled("debug")) console.debug(...args);
    },
    info(...args: unknown[]): void {
        if (isLogLevelEnabled("info")) console.log(...args);
    },
    /**
     * 仅用于显式 env 诊断开关（如 WS_DOWNLINK_STATS=1）：可在非 Disabled 等级下
     * 按 info 输出，但 Disabled（none）始终一票否决，避免后台日志重新漏出。
     */
    forceInfo(...args: unknown[]): void {
        if (getLogLevel() !== "none") console.log(...args);
    },
    warn(...args: unknown[]): void {
        if (isLogLevelEnabled("warning")) console.warn(...args);
    },
    error(...args: unknown[]): void {
        if (isLogLevelEnabled("error")) console.error(...args);
    }
};

/** 协议作用域日志的等级分发（保留统一门控，供 WS / XHTTP 共用）。 */
export function writeBackendLog(level: BackendLogLevel, ...args: unknown[]): void {
    switch (level) {
        case "debug": logger.debug(...args); break;
        case "forceInfo": logger.forceInfo(...args); break;
        case "warning": logger.warn(...args); break;
        case "error": logger.error(...args); break;
        default: logger.info(...args); break;
    }
}
