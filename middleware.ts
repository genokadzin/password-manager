import { NextRequest, NextResponse } from "next/server";
import { PASSWORDS_EXTENSION_ID } from "@/lib/passwords/shared";

/**
 * Writes only from this site: browsers attach Origin to cross-site requests, so another website can't make its visitors'
 * browsers call these endpoints. The one exception: our own Chrome extension, on its own route (a device token, no
 * cookies). Sign-in itself is checked inside each route (lib/auth/server.ts).
 */
export function middleware(req: NextRequest) {
  if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") {
    const origin = req.headers.get("origin");
    if (origin) {
      let host = "";
      try {
        host = new URL(origin).host;
      } catch {
        /* malformed: refused below */
      }
      const extension = !!PASSWORDS_EXTENSION_ID && origin === `chrome-extension://${PASSWORDS_EXTENSION_ID}` && req.nextUrl.pathname === "/api/passwords/device";
      if (host !== req.nextUrl.host && !extension) return NextResponse.json({ error: "Cross-site requests are not allowed." }, { status: 403 });
    }
  }
  return NextResponse.next();
}

export const config = { matcher: "/api/:path*" };
