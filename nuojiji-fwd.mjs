#!/usr/bin/env node
// 糯叽机「海外中转」服务器脚本 —— 零依赖，Node 18+ 直接跑
//
// 作用：大陆连不上的服务（音乐 / Fish 语音 / 云端中继 / 海外 AI 等），App 把请求发到你自己的海外服务器，
//       由这个脚本转发给原地址，这样手机平时不用开梯子。
//
// App 发来的地址长这样：https://你的域名/<密钥>/<目标域名>/<原路径>?<原参数>
//   例：https://relay.example.com/k8f2x9/api.fish.audio/v1/tts  → 转发到 https://api.fish.audio/v1/tts
//
// 安全：
//   - 路径里的密钥不对 → 404（别人扫不到这是代理）
//   - 只转发白名单里的域名（含子域名），不会变成谁都能用的开放代理
//
// 启动（任选其一）：
//   FWD_SECRET=你的密钥 node nuojiji-fwd.mjs
//   docker run -d --restart=always --name nuojiji-fwd -p 127.0.0.1:8787:8787 \
//     -e FWD_SECRET=你的密钥 -v "$PWD/nuojiji-fwd.mjs:/app.mjs:ro" node:22-alpine node /app.mjs
// 然后用 Caddy / nginx 给它套 HTTPS（App 页面是 https，必须走 https）：
//   Caddyfile：  relay.example.com { reverse_proxy 127.0.0.1:8787 { flush_interval -1 } }
//
// 可选环境变量：
//   PORT=8787            监听端口
//   HOST=127.0.0.1       监听地址（套了 Caddy/nginx 就保持 127.0.0.1；想直接对外改 0.0.0.0）
//   FWD_HOSTS=a.com,b.com  白名单（逗号分隔，含子域名）；不填用下面默认的
//   FWD_EXTRA_HOSTS=c.com  在默认白名单上再加

import http from 'node:http'
import https from 'node:https'

const VERSION = '1.0.0'
const SECRET = String(process.env.FWD_SECRET || '').trim().replace(/^\/+|\/+$/g, '')
// 【已修改】云平台部署必须监听 0.0.0.0 和动态端口
const PORT = Number(process.env.PORT) || 10000
const HOST = process.env.HOST || '0.0.0.0'

// 与 App 端 utils/overseasRelay.js 的 DEFAULT_RELAY_HOSTS 保持一致
const DEFAULT_HOSTS = [
    'workers.dev', 'pages.dev',
    'fish.audio', 'elevenlabs.io', 'minimax.io',
    'googleapis.com', 'openai.com', 'chatgpt.com', 'anthropic.com', 'x.ai',
    'openrouter.ai', 'groq.com', 'mistral.ai', 'replicate.com', 'huggingface.co',
    'github.com', 'githubusercontent.com',
]

const parseList = (s) => String(s || '').split(/[\s,]+/).map(h => h.trim().toLowerCase().replace(/^\*?\./, '')).filter(Boolean)
const HOSTS = [...new Set([
    ...(process.env.FWD_HOSTS ? parseList(process.env.FWD_HOSTS) : DEFAULT_HOSTS),
    ...parseList(process.env.FWD_EXTRA_HOSTS),
])]

if (!SECRET || SECRET.length < 6 || /[/?#\s]/.test(SECRET)) {
    console.error('[nuojiji-fwd] 请设置 FWD_SECRET（至少 6 位，不能含 / ? # 空格），例：FWD_SECRET=k8f2x9abc node nuojiji-fwd.mjs')
    process.exit(1)
}

const hostAllowed = (h) => {
    const host = String(h || '').toLowerCase().replace(/:\d+$/, '')
    return HOSTS.some(s => host === s || host.endsWith('.' + s))
}

// 不往上游带的请求头：逐跳头 + 会暴露你服务器/用户 IP 的转发头
const DROP_REQ = new Set([
    'host', 'connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te', 'trailer',
    'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-forwarded-port', 'x-real-ip', 'forwarded', 'via',
    'cf-connecting-ip', 'cf-ipcountry', 'cf-ray', 'cf-visitor', 'true-client-ip',
])
// 不回给浏览器的响应头：逐跳头 + 上游自己的 CORS（统一换成我们的）
const DROP_RES = new Set(['connection', 'keep-alive', 'transfer-encoding', 'proxy-connection', 'upgrade', 'trailer'])

function corsHeaders(req) {
    const origin = req.headers.origin
    return {
        'access-control-allow-origin': origin || '*',
        ...(origin ? { 'access-control-allow-credentials': 'true', vary: 'Origin' } : {}),
    }
}

function send(res, req, status, body, type = 'application/json; charset=utf-8') {
    res.writeHead(status, { ...corsHeaders(req), 'content-type': type, 'cache-control': 'no-store' })
    res.end(typeof body === 'string' ? body : JSON.stringify(body))
}

const server = http.createServer((req, res) => {
    let u
    try { u = new URL(req.url, 'http://x') } catch { return send(res, req, 400, { error: 'bad url' }) }
    const parts = u.pathname.split('/') // ['', secret, host, ...rest]
    if (parts[1] !== SECRET) { res.writeHead(404); return res.end() }

    // 预检：放行 App 想带的所有头（Authorization 不在 * 通配里，必须回显）
    if (req.method === 'OPTIONS') {
        res.writeHead(204, {
            ...corsHeaders(req),
            'access-control-allow-methods': req.headers['access-control-request-method'] || 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
            'access-control-allow-headers': req.headers['access-control-request-headers'] || '*',
            'access-control-max-age': '86400',
        })
        return res.end()
    }

    const target = (parts[2] || '').toLowerCase()
    if (target === '__ping' || target === '') {
        return send(res, req, 200, { ok: true, app: 'nuojiji-fwd', version: VERSION, hosts: HOSTS })
    }
    if (!/^[a-z0-9.-]+(:\d+)?$/.test(target) || !hostAllowed(target)) {
        return send(res, req, 403, { error: `host not allowed: ${target}`, hosts: HOSTS })
    }

    const path = '/' + parts.slice(3).join('/') + u.search
    const headers = {}
    for (const [k, v] of Object.entries(req.headers)) {
        if (!DROP_REQ.has(k)) headers[k] = v
    }
    headers.host = target

    const [hostname, port] = target.split(':')
    const up = https.request({ hostname, port: port ? Number(port) : 443, method: req.method, path, headers, servername: hostname }, (upRes) => {
        const out = {}
        for (const [k, v] of Object.entries(upRes.headers)) {
            if (DROP_RES.has(k) || k.startsWith('access-control-')) continue
            out[k] = v
        }
        // 上游重定向到白名单域名 → 也改成走中转（否则浏览器直连被墙的新地址）
        if (out.location) {
            try {
                const loc = new URL(out.location, `https://${target}${path}`)
                if (loc.protocol === 'https:' && hostAllowed(loc.host)) {
                    out.location = `/${SECRET}/${loc.host}${loc.pathname}${loc.search}`
                }
            } catch { /* 原样 */ }
        }
        Object.assign(out, corsHeaders(req))
        out['access-control-expose-headers'] = Object.keys(upRes.headers).filter(k => !DROP_RES.has(k)).join(', ') || '*'
        // 流式（SSE / 音频）别让 nginx 攒着
        out['x-accel-buffering'] = 'no'
        res.writeHead(upRes.statusCode || 502, out)
        upRes.pipe(res)
    })
    up.on('error', (e) => {
        if (!res.headersSent) send(res, req, 502, { error: `upstream: ${e.message}` })
        else res.destroy()
    })
    // App 中途断开（用户按停止）→ 同步掐掉上游，别白跑
    res.on('close', () => { if (!res.writableFinished) up.destroy() })
    req.pipe(up)
})

server.requestTimeout = 0 // AI 慢回复不限时
server.headersTimeout = 60000
server.listen(PORT, HOST, () => {
    console.log(`[nuojiji-fwd] v${VERSION} 已启动 http://${HOST}:${PORT}/${SECRET}/`)
    console.log(`[nuojiji-fwd] 白名单：${HOSTS.join(', ')}`)
})
