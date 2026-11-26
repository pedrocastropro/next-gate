// next-gate: one shared password in front of a whole Next.js app, through proxy.ts.
// GATE_ENABLED=true turns it on, GATE_PASSWORD is the password. Changing the
// password invalidates every cookie already issued (the cookie is an HMAC of it).
import { NextResponse } from 'next/server'

export const GATE_PATH = '/_gate'
const LOGOUT_PATH = `${GATE_PATH}/logout`
const COOKIE = '__gate'
const MAX_AGE = 60 * 60 * 24 * 30 // 30 days
const FAIL_DELAY_MS = 600
const DEFAULT_EXCLUDE = ['/_next/static/', '/_next/image', '/favicon.ico', '/robots.txt']

const encoder = new TextEncoder()

async function hmac(key, message) {
  const k = await crypto.subtle.importKey('raw', encoder.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const sig = await crypto.subtle.sign('HMAC', k, encoder.encode(message))
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('')
}

// Both sides are hex digests of the same length, so this never leaks a length.
function equal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

const token = (password) => hmac(password, 'next-gate:v1')

// Only a path on this same site: never "//evil.com" or "/\evil.com".
function safeNext(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return '/'
  if (value === GATE_PATH || value.startsWith(`${GATE_PATH}/`) || value.startsWith(`${GATE_PATH}?`)) return '/'
  return value
}

const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])

function page({ title, next, error, status }) {
  const html = `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)}</title>
<style>
  *{box-sizing:border-box}
  html,body{height:100%;margin:0}
  body{display:flex;align-items:center;justify-content:center;padding:24px;background:#f4f2ee;color:#1a1a1a;
    font:17px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  form{width:100%;max-width:360px;display:flex;flex-direction:column;gap:16px}
  h1{margin:0 0 8px;font-size:28px;line-height:1.15;font-weight:700}
  label{font-size:15px;font-weight:600}
  input{width:100%;height:56px;padding:0 16px;border:1px solid #cfcac2;border-radius:14px;background:#fff;font:inherit;color:inherit}
  input:focus{outline:2px solid #1a1a1a;outline-offset:1px}
  button{height:56px;border:0;border-radius:999px;background:#1a1a1a;color:#fff;font:inherit;font-weight:600;cursor:pointer}
  .error{margin:0;color:#b3261e;font-size:15px}
</style>
</head>
<body>
<form method="post" action="${GATE_PATH}">
  <h1>${escapeHtml(title)}</h1>
  <label for="password">Contraseña</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
  <input type="hidden" name="next" value="${escapeHtml(next)}">
  ${error ? '<p class="error" role="alert">Contraseña incorrecta</p>' : ''}
  <button type="submit">Entrar</button>
</form>
</body>
</html>`
  return new NextResponse(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-robots-tag': 'noindex, nofollow',
    },
  })
}

function redirect(request, path, status = 303) {
  const res = NextResponse.redirect(new URL(path, request.url), status)
  res.headers.set('cache-control', 'no-store')
  return res
}

/**
 * Call it from proxy.ts. Returns a response when the request must stop at the
 * gate, or undefined to let it through.
 */
export async function gate(request, options = {}) {
  if (process.env.GATE_ENABLED !== 'true') return undefined

  const { pathname, search } = request.nextUrl
  const exclude = [...DEFAULT_EXCLUDE, ...(options.exclude ?? [])]
  if (exclude.some((prefix) => pathname.startsWith(prefix))) return undefined

  const password = process.env.GATE_PASSWORD
  if (!password) {
    return new NextResponse('Gate enabled without GATE_PASSWORD', {
      status: 503,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    })
  }

  const title = options.title ?? process.env.GATE_TITLE ?? 'Acceso privado'
  const expected = await token(password)
  const authorized = equal(request.cookies.get(COOKIE)?.value, expected)
  const secure = request.nextUrl.protocol === 'https:'

  if (pathname === LOGOUT_PATH) {
    const res = redirect(request, GATE_PATH)
    res.cookies.set(COOKIE, '', { path: '/', maxAge: 0, httpOnly: true, sameSite: 'lax', secure })
    return res
  }

  if (pathname === GATE_PATH) {
    if (request.method === 'POST') {
      let form
      try {
        form = await request.formData()
      } catch {
        form = new FormData()
      }
      const next = safeNext(form.get('next'))
      const given = form.get('password')
      if (typeof given === 'string' && equal(await token(given), expected)) {
        const res = redirect(request, next)
        res.cookies.set(COOKIE, expected, { path: '/', maxAge: MAX_AGE, httpOnly: true, sameSite: 'lax', secure })
        return res
      }
      await new Promise((r) => setTimeout(r, FAIL_DELAY_MS))
      return page({ title, next, error: true, status: 401 })
    }
    const next = safeNext(request.nextUrl.searchParams.get('next'))
    if (authorized) return redirect(request, next)
    return page({ title, next, error: false, status: 200 })
  }

  if (authorized) return undefined

  // A page load goes to the password page; anything else (fetch, server
  // action, upload) just gets 401.
  if (request.method === 'GET' || request.method === 'HEAD') {
    const target = `${GATE_PATH}?next=${encodeURIComponent(pathname + search)}`
    return redirect(request, target, 307)
  }
  return new NextResponse('Unauthorized', { status: 401, headers: { 'cache-control': 'no-store' } })
}
