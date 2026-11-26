import type { NextRequest, NextResponse } from 'next/server'

export declare const GATE_PATH: '/_gate'

export interface GateOptions {
  /** Path prefixes that skip the gate (added to `/_next/static/`, `/_next/image`, `/favicon.ico`, `/robots.txt`). */
  exclude?: string[]
  /** Heading of the password page. Defaults to `GATE_TITLE`, then "Acceso privado". */
  title?: string
}

/**
 * Returns a response when the request must stop at the gate, or `undefined`
 * to let it through. Off unless `GATE_ENABLED=true`; reads `GATE_PASSWORD`.
 */
export declare function gate(request: NextRequest, options?: GateOptions): Promise<NextResponse | undefined>
