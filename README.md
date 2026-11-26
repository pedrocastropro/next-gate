# next-gate

One shared password in front of a whole Next.js app (16+), through `proxy.ts`. No users, no database, no runtime dependencies.

## Install

```sh
npm i github:pedrocastropro/next-gate#v1.0.0
```

`proxy.ts` at the project root (next to `app/`):

```ts
import type { NextRequest } from 'next/server'
import { gate } from 'next-gate'

export function proxy(request: NextRequest) {
  return gate(request, { exclude: [] }) // path prefixes that skip the gate
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
}
```

## Environment variables

| Variable | |
|---|---|
| `GATE_ENABLED` | `true` turns the gate on. Anything else (or unset): off, every request passes. |
| `GATE_PASSWORD` | The password. Enabled without it, every request gets 503 (it never fails open). |
| `GATE_TITLE` | Optional heading of the password page (default "Acceso privado"). |

On Vercel: `vercel env add GATE_ENABLED production`, `vercel env add GATE_PASSWORD production`, then redeploy.

**Rotate:** change `GATE_PASSWORD` and redeploy. The cookie is an HMAC of the password, so every open session stops working at once.

## How it works

- A page load without a valid cookie goes to `/_gate?next=…`, a plain HTML page served by the proxy itself (no page in `app/`). Any other request (fetch, server action, POST) gets 401.
- The right password sets `__gate` (`HttpOnly`, `SameSite=Lax`, `Secure` on https, 30 days) and goes back to `next` (same-site paths only). A wrong one waits 600 ms and shows the page again with an error.
- `/_gate/logout` clears the cookie.

## Limits

One password for everyone; no user accounts, no rate limiting beyond the delay. Good to keep a small private app out of public view, not to protect sensitive data.
