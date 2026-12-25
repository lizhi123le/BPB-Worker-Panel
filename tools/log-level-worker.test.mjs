/**
 * Worker 端到端日志等级回归：验证 WS(VLESS/Trojan) 与 XHTTP 两条协议入口
 * 在面板 logLevel=none 时不再产生任何应用日志，其余等级按 severity 递增放行。
 *
 * 平台自动生成的 HTTP 请求日志（如 `POST https://.../...`）不在 Worker 控制范围内，
 * 因此测试只捕获 Worker 自己的 console.* 调用。
 *
 * 前提：先构建 .build/worker.reference.js（NODE_ENV=mangle node scripts/build.js）。
 */
import {
    BUNDLE, UUID, TR_PASS, ORIGIN,
    makeKv, makeReporter, installWebStubs, importBundle,
    earlyDataRequest, vlessPacket, trojanPacket
} from './ws-test-harness.mjs';
import { existsSync } from 'node:fs';

if (!existsSync(BUNDLE)) {
    process.stderr.write(`找不到 ${BUNDLE} —— 请先构建：NODE_ENV=mangle node scripts/build.js\n`);
    process.exit(1);
}

const { out, check, failures } = makeReporter();
const levels = ['log', 'info', 'warn', 'error', 'debug'];
const originalConsole = Object.fromEntries(levels.map((name) => [name, console[name]]));
const entries = [];
for (const level of levels) {
    console[level] = (...args) => {
        entries.push({ level, text: args.map((a) => (a && a.message) ? a.message : String(a)).join(' ') });
    };
}
const restoreConsole = () => { for (const level of levels) console[level] = originalConsole[level]; };

globalThis.connect = () => { throw new Error('connect unavailable in log-level test'); };
installWebStubs();
const handler = await importBundle();
const ctx = { waitUntil() {}, passThroughOnException() {} };

/** 先让 Worker 初始化一份完整出厂设置，后续用例只改 logLevel / xpConfigs。 */
const bootstrapKv = makeKv();
const bootstrapEnv = {
    UUID, TR_PASS, SUB_PATH: 'log-level-bootstrap',
    DOH_URL: 'https://cloudflare-dns.com/dns-query', FALLBACK: 'www.hcaptcha.com', kv: bootstrapKv
};
await handler.fetch(new Request(`${ORIGIN}/sub/raw/log-level-bootstrap?app=xray`, {
    headers: { Host: 'panel.example.com' }
}), bootstrapEnv, ctx);
const baseSettings = JSON.parse(bootstrapKv.store.get('proxySettings'));

function envFor(level, xpConfigs) {
    // 清掉 isolate 级 KV 缓存，等价于切到一个新的 isolate，保证读到本次设置的 logLevel。
    delete globalThis.__kvCache;
    return {
        UUID, TR_PASS, SUB_PATH: `log-level-${level}-${xpConfigs ? 'xp' : 'ws'}`,
        DOH_URL: 'https://cloudflare-dns.com/dns-query', FALLBACK: 'www.hcaptcha.com',
        WS_MAX_CONNECTIONS: '64',
        kv: makeKv({
            proxySettings: JSON.stringify({ ...baseSettings, logLevel: level, xpConfigs }),
            proxySettings_ver: `log-level-${level}-${xpConfigs}`
        })
    };
}

async function runWs(level, packet = vlessPacket()) {
    entries.length = 0;
    const response = await handler.fetch(earlyDataRequest(packet), envFor(level, false), ctx);
    await new Promise((resolve) => setTimeout(resolve, 200));
    return { status: response.status, logs: [...entries] };
}

async function runXp(level) {
    entries.length = 0;
    const response = await handler.fetch(new Request(`${ORIGIN}/`, {
        method: 'POST',
        headers: { Host: 'panel.example.com', 'content-type': 'application/octet-stream' },
        body: Uint8Array.from([0x01, 0x02, 0x03])
    }), envFor(level, true), ctx);
    await response.text();
    return { status: response.status, logs: [...entries] };
}

const allowedByLevel = {
    none: new Set(),
    error: new Set(['error']),
    warning: new Set(['error', 'warn']),
    info: new Set(['error', 'warn', 'log']),
    debug: new Set(['error', 'warn', 'log', 'debug'])
};

for (const [name, run, expectedStatus] of [
    ['WS/VLESS', runWs, 101],
    ['WS/Trojan', (level) => runWs(level, trojanPacket()), 101],
    ['XHTTP', runXp, 400]
]) {
    for (const level of ['none', 'error', 'warning', 'info', 'debug']) {
        const r = await run(level);
        const allowed = allowedByLevel[level];
        const unexpected = r.logs.filter((entry) => !allowed.has(entry.level));
        const summary = r.logs.map((entry) => `${entry.level}:${entry.text}`).join(' | ');
        check(`${name} [${level}] 请求正常处理（status=${expectedStatus}）`, r.status === expectedStatus,
            `status=${r.status} logs=${summary}`);
        if (level === 'none') {
            check(`${name} [none] 零应用日志`, r.logs.length === 0, summary);
        } else {
            check(`${name} [${level}] 只输出本等级及更低等级日志`, unexpected.length === 0,
                `unexpected=${JSON.stringify(unexpected)} logs=${summary}`);
        }
    }
}

// 高级别确实包含低级别：info 必须同时看到 warning 与 info，debug 必须看到 debug。
const infoRun = await runXp('info');
check('info 包含更低等级（warning）日志',
    infoRun.logs.some((entry) => entry.level === 'warn'), JSON.stringify(infoRun.logs));

const debugWs = await runWs('debug');
check('debug 包含 debug 诊断日志',
    debugWs.logs.some((entry) => entry.level === 'debug'), JSON.stringify(debugWs.logs));

// ── 面板保存链路：首次设置口令 → 带会话 PUT logLevel=disable → 后续协议请求零日志 ──
const apiKv = makeKv();
delete globalThis.__kvCache;
const apiEnv = {
    UUID, TR_PASS, SUB_PATH: 'log-level-api',
    DOH_URL: 'https://cloudflare-dns.com/dns-query', FALLBACK: 'www.hcaptcha.com', kv: apiKv
};
const setupResponse = await handler.fetch(new Request(`${ORIGIN}/login/set-password`, {
    method: 'POST', headers: { Host: 'panel.example.com' }, body: 'LogLevel-Test-Password'
}), apiEnv, ctx);
const cookie = setupResponse.headers.get('set-cookie')?.split(';')[0] || '';
check('日志等级保存前：可建立管理员会话', setupResponse.status === 200 && cookie.startsWith('jwtToken='),
    `status=${setupResponse.status} cookie=${cookie}`);

const putResponse = await handler.fetch(new Request(`${ORIGIN}/panel/update-settings`, {
    method: 'PUT',
    headers: { Host: 'panel.example.com', cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ logLevel: 'disable' })
}), apiEnv, ctx);
const putBody = await putResponse.json();
const saved = JSON.parse(apiKv.store.get('proxySettings'));
check('面板接口保存 disable 并归一为 none',
    putResponse.status === 200 && putBody.success === true && putBody.body?.logLevel === 'none' && saved.logLevel === 'none',
    `status=${putResponse.status} body=${JSON.stringify(putBody).slice(0, 300)} saved=${saved.logLevel}`);

entries.length = 0;
const afterSave = await handler.fetch(earlyDataRequest(vlessPacket()), apiEnv, ctx);
await new Promise((resolve) => setTimeout(resolve, 200));
check('保存 disable 后同 isolate 的 WS 请求零应用日志',
    afterSave.status === 101 && entries.length === 0,
    `status=${afterSave.status} logs=${entries.map((entry) => `${entry.level}:${entry.text}`).join(' | ')}`);

restoreConsole();
out(failures() === 0 ? '\nlog-level-worker: OK' : `\nlog-level-worker: ${failures()} 项失败`);
process.exit(failures() === 0 ? 0 : 1);
