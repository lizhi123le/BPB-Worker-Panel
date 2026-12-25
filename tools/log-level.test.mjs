/**
 * 日志等级门控回归：
 *   · none / disable   不输出任何应用日志
 *   · error            只输出 error
 *   · warning          输出 error + warning
 *   · info             输出 error + warning + info
 *   · debug            全部输出（info 走 console.log，debug 走 console.debug）
 *   · 未知值回退出厂默认 warning
 *
 * 直接加载 src/common/logger.ts（Node 26 原生 TS 类型擦除），无需先构建 bundle。
 */
import { logger, normalizeLogLevel, getLogLevel, isLogLevelEnabled, writeBackendLog } from '../src/common/logger.ts';

let failures = 0;
function check(name, ok, detail = '') {
    process.stdout.write(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `\n      ${detail}`}\n`);
    if (!ok) failures++;
}

const METHODS = ['log', 'warn', 'error', 'debug'];
const originalConsole = Object.fromEntries(METHODS.map((name) => [name, console[name]]));

function capture(fn) {
    const calls = [];
    for (const name of METHODS) {
        console[name] = (...args) => { calls.push([name, args.join(' ')]); };
    }
    try {
        fn();
    } finally {
        for (const name of METHODS) console[name] = originalConsole[name];
    }
    return calls;
}

function runAt(level) {
    globalThis.settings = { logLevel: level };
    return capture(() => {
        logger.error('e');
        logger.warn('w');
        logger.info('i');
        logger.debug('d');
    });
}

check('disable/none 别名归一为 none', normalizeLogLevel('disable') === 'none' && normalizeLogLevel('none') === 'none');
check('warning/warn 归一为 warning', normalizeLogLevel('warn') === 'warning');
check('未知等级回退 warning', normalizeLogLevel('nonsense') === 'warning' && normalizeLogLevel(undefined) === 'warning');
check('原型链键名按未知值回退 warning', normalizeLogLevel('constructor') === 'warning');

globalThis.settings = { logLevel: 'disable' };
check('Disable 生效时 getLogLevel()=none 且所有等级禁用',
    getLogLevel() === 'none'
    && !isLogLevelEnabled('error') && !isLogLevelEnabled('warning')
    && !isLogLevelEnabled('info') && !isLogLevelEnabled('debug'));

const none = runAt('none');
check('none：后端零日志（平台请求日志不经过本模块）', none.length === 0, JSON.stringify(none));
globalThis.settings = { logLevel: 'none' };
const forcedAtNone = capture(() => { logger.forceInfo('forced'); });
check('none：显式 env 诊断也不能绕过 Disabled', forcedAtNone.length === 0, JSON.stringify(forcedAtNone));
globalThis.settings = { logLevel: 'warning' };
const forcedAtWarning = capture(() => { logger.forceInfo('forced'); });
check('warning：显式 env 诊断可按 info 输出（WS_DOWNLINK_STATS 既有能力）',
    forcedAtWarning.length === 1 && forcedAtWarning[0][0] === 'log', JSON.stringify(forcedAtWarning));

const error = runAt('error');
check('error：只输出 error，且走 console.error',
    error.length === 1 && error[0][0] === 'error' && error[0][1] === 'e', JSON.stringify(error));

const warning = runAt('warning');
check('warning：输出 error + warning',
    warning.length === 2
    && warning[0][0] === 'error' && warning[1][0] === 'warn', JSON.stringify(warning));

const info = runAt('info');
check('info：增加 console.log 的 info，debug 仍隐藏',
    info.length === 3
    && info[0][0] === 'error' && info[1][0] === 'warn' && info[2][0] === 'log', JSON.stringify(info));

const debug = runAt('debug');
check('debug：四级全部输出（debug 走 console.debug）',
    debug.length === 4
    && debug[0][0] === 'error' && debug[1][0] === 'warn'
    && debug[2][0] === 'log' && debug[3][0] === 'debug', JSON.stringify(debug));

globalThis.settings = { logLevel: 'debug' };
const scoped = capture(() => {
    writeBackendLog('debug', 'd');
    writeBackendLog('info', 'i');
    writeBackendLog('warning', 'w');
    writeBackendLog('error', 'e');
});
check('协议作用域日志按指定等级分发（debug/info/warning/error）',
    scoped.length === 4
    && scoped[0][0] === 'debug' && scoped[1][0] === 'log'
    && scoped[2][0] === 'warn' && scoped[3][0] === 'error', JSON.stringify(scoped));

delete globalThis.settings;
const fallback = capture(() => { logger.warn('fallback'); logger.info('hidden'); });
check('未加载配置时按默认 warning 输出', fallback.length === 1 && fallback[0][0] === 'warn', JSON.stringify(fallback));

process.stdout.write(failures === 0 ? '\nlog-level: OK\n' : `\nlog-level: ${failures} 项失败\n`);
process.exit(failures === 0 ? 0 : 1);
