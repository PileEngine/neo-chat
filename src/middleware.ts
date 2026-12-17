import { NextRequest, NextResponse } from "next/server";
import {
  ACCESS_ATTEMPTS_COOKIE,
  ACCESS_ERROR_CODES,
  ACCESS_SESSION_COOKIE,
  getAccessAttemptState,
  isAccessLocked,
  isAccessPasswordEnabled,
  isValidAccessSessionCookie,
} from "./lib/security/accessControl";
import { applyRequestGuards } from "./lib/security/requestGuards";
import { getDeploymentMode } from "./lib/security/deployment";
import { getContentSecurityPolicy } from "./lib/security/headers";
import {
  REQUEST_PROOF_SESSION_PATH,
  createRequestProofSessionResponse,
} from "./lib/security/requestProof";
import { isPublicShareRead, SHARE_RESPONSE_HEADERS } from "./lib/sharing/types";

const ACCESS_VERIFY_PATH = "/api/access/verify";
const BASIC_AUTH_COOKIE = "neo_basic_ok";
const BASIC_AUTH_COOKIE_MAX_AGE = 60 * 60 * 24 * 3; // 3 days
const BASIC_AUTH_REALM = 'Basic realm="Neo Chat", charset="UTF-8"';
const encoder = new TextEncoder();

/**
 * 无需 Basic Auth 且不应被 pageResponse 覆盖 CSP 的静态/沙盒路径：
 * - /intelligent-ui/sandbox：无 allow-same-origin 的隔离 iframe，浏览器不发送 SameSite Cookie，且自带独立 CSP
 * - /manifest.webmanifest：浏览器默认 credentials: "omit"
 * - /sw.js、/sw-runtime.js、/offline.html、/heic-to.min.js、/data/skills/* 等公开静态资源
 *
 * 注：若未来启用 Redis 公开分享，可按需放行 /share/ 与 isPublicShareRead。
 */
function isBypassPath(pathname: string): boolean {
  return (
    pathname === "/intelligent-ui/sandbox" ||
    pathname === "/intelligent-ui/sandbox/" ||
    pathname === "/manifest.webmanifest" ||
    pathname === "/sw.js" ||
    pathname === "/sw-runtime.js" ||
    pathname === "/offline.html" ||
    pathname === "/heic-to.min.js" ||
    pathname === "/robots.txt" ||
    pathname === "/sitemap.xml" ||
    pathname === "/favicon.ico" ||
    pathname.startsWith("/data/skills/")
  );
}

async function sha256Bytes(value: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return new Uint8Array(digest);
}

async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  let diff = 0;
  for (let i = 0; i < hashA.length; i++) {
    diff |= hashA[i] ^ hashB[i];
  }
  return diff === 0;
}

async function signBasicCookie(
  secret: string,
  expiresAtSec: number,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(`${BASIC_AUTH_COOKIE}:${expiresAtSec}`),
  );
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function createBasicCookieValue(secret: string): Promise<string> {
  const expiresAtSec =
    Math.floor(Date.now() / 1000) + BASIC_AUTH_COOKIE_MAX_AGE;
  const sig = await signBasicCookie(secret, expiresAtSec);
  return `${expiresAtSec}.${sig}`;
}

async function isValidBasicCookie(
  cookieValue: string | undefined,
  secret: string,
): Promise<boolean> {
  if (!cookieValue) return false;
  const dotIndex = cookieValue.indexOf(".");
  if (dotIndex <= 0) return false;

  const expiresAtSec = Number(cookieValue.slice(0, dotIndex));
  const providedSig = cookieValue.slice(dotIndex + 1);
  if (!Number.isFinite(expiresAtSec) || !providedSig) return false;
  if (expiresAtSec <= Math.floor(Date.now() / 1000)) return false;

  const expectedSig = await signBasicCookie(secret, expiresAtSec);
  return timingSafeEqual(providedSig, expectedSig);
}

function decodeBasicCredentials(
  authHeader: string,
): { user: string; pass: string } | null {
  if (!authHeader.startsWith("Basic ")) return null;
  try {
    const encoded = authHeader.slice(6).trim();
    const binary = atob(encoded);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const decoded = new TextDecoder().decode(bytes);
    const sep = decoded.indexOf(":");
    if (sep < 0) return null;
    return {
      user: decoded.slice(0, sep),
      pass: decoded.slice(sep + 1),
    };
  } catch {
    return null;
  }
}

async function checkBasicAuth(request: NextRequest): Promise<{
  ok: boolean;
  cookieValue?: string;
}> {
  const expectedUser = process.env.BASIC_AUTH_USER?.trim();
  const expectedPass = process.env.BASIC_AUTH_PASS;
  if (!expectedUser || !expectedPass) {
    return { ok: true };
  }

  const secret = `${expectedUser}:${expectedPass}`;
  const existingCookie = request.cookies.get(BASIC_AUTH_COOKIE)?.value;
  if (await isValidBasicCookie(existingCookie, secret)) {
    return { ok: true };
  }

  const authHeader = request.headers.get("authorization");
  if (!authHeader) {
    return { ok: false };
  }

  const creds = decodeBasicCredentials(authHeader);
  if (!creds) {
    return { ok: false };
  }

  const [userOk, passOk] = await Promise.all([
    timingSafeEqual(creds.user, expectedUser),
    timingSafeEqual(creds.pass, expectedPass),
  ]);
  if (!userOk || !passOk) {
    return { ok: false };
  }

  return {
    ok: true,
    cookieValue: await createBasicCookieValue(secret),
  };
}

function unauthorizedBasicResponse(): NextResponse {
  return new NextResponse("Authentication required", {
    status: 401,
    headers: {
      "WWW-Authenticate": BASIC_AUTH_REALM,
      "Cache-Control": "no-store",
    },
  });
}

function pageResponse(request: NextRequest): NextResponse {
  const requestHeaders = new Headers(request.headers);
  const mode = getDeploymentMode();
  if (mode !== "hosted") {
    return NextResponse.next({ request: { headers: requestHeaders } });
  }

  const nonce = crypto.randomUUID().replaceAll("-", "");
  const contentSecurityPolicy = getContentSecurityPolicy(mode, nonce);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", contentSecurityPolicy);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", contentSecurityPolicy);
  return response;
}

function jsonError(
  status: number,
  payload: Record<string, unknown>,
): NextResponse {
  const response = NextResponse.json(
    { ...payload, statusCode: status },
    { status },
  );
  response.headers.set("Cache-Control", "no-store");
  return response;
}

async function enforceLockedModel(
  request: NextRequest,
): Promise<NextResponse | null> {
  const lockedModel = process.env.LOCKED_MODEL?.trim();
  if (!lockedModel || request.method !== "POST") {
    return null;
  }

  const { pathname } = request.nextUrl;

  if (pathname === "/api/providers/models") {
    return NextResponse.json({ models: [lockedModel] });
  }

  if (pathname === "/api/chat" || pathname.startsWith("/api/chat/")) {
    try {
      const contentType = request.headers.get("content-type") ?? "";
      let body: Record<string, unknown> | null = null;

      if (contentType.includes("multipart/form-data")) {
        const formData = await request.clone().formData();
        const rawPayload = formData.get("payload");
        if (typeof rawPayload === "string") {
          body = JSON.parse(rawPayload) as Record<string, unknown>;
        }
      } else if (contentType.includes("application/json")) {
        body = (await request.clone().json()) as Record<string, unknown>;
      }

      if (
        body &&
        typeof body.modelName === "string" &&
        body.modelName.trim() !== lockedModel
      ) {
        return jsonError(403, {
          error: `Only model "${lockedModel}" is allowed on this deployment`,
          code: "MODEL_NOT_ALLOWED",
        });
      }
    } catch {
      // Malformed bodies are handled by downstream route Zod validation.
    }
  }

  return null;
}

async function handleAuthenticatedRequest(
  request: NextRequest,
): Promise<NextResponse> {
  const { pathname } = request.nextUrl;

  if (pathname.startsWith("/share/")) {
    const response = pageResponse(request);
    for (const [name, value] of Object.entries(SHARE_RESPONSE_HEADERS)) {
      response.headers.set(name, value);
    }
    return response;
  }

  if (!pathname.startsWith("/api/")) {
    return pageResponse(request);
  }

  const guardResponse = await applyRequestGuards(request);
  if (guardResponse) return guardResponse;

  // Issue and verify ephemeral proof cookies in the same runtime. Middleware
  // and App Router handlers need not share a global scope, even on one server.
  if (request.method === "GET" && pathname === REQUEST_PROOF_SESSION_PATH) {
    return createRequestProofSessionResponse();
  }

  if (!isAccessPasswordEnabled()) {
    return (await enforceLockedModel(request)) ?? NextResponse.next();
  }

  if (isPublicShareRead(pathname, request.method)) {
    return NextResponse.next();
  }

  if (pathname === ACCESS_VERIFY_PATH || pathname === REQUEST_PROOF_SESSION_PATH) {
    return NextResponse.next();
  }

  const sessionCookie = request.cookies.get(ACCESS_SESSION_COOKIE)?.value;
  if (await isValidAccessSessionCookie(sessionCookie)) {
    return (await enforceLockedModel(request)) ?? NextResponse.next();
  }

  const attemptState = await getAccessAttemptState(
    request.cookies.get(ACCESS_ATTEMPTS_COOKIE)?.value,
  );
  if (isAccessLocked(attemptState)) {
    return jsonError(423, {
      error: "Access is temporarily locked",
      code: ACCESS_ERROR_CODES.locked,
      lockedUntil: attemptState.lockedUntil,
    });
  }

  return jsonError(401, {
    error: "Access password is required",
    code: ACCESS_ERROR_CODES.required,
  });
}

export async function middleware(request: NextRequest) {
  if (isBypassPath(request.nextUrl.pathname)) {
    return NextResponse.next();
  }

  const basicAuth = await checkBasicAuth(request);
  if (!basicAuth.ok) {
    return unauthorizedBasicResponse();
  }

  const response = await handleAuthenticatedRequest(request);

  if (basicAuth.cookieValue) {
    response.cookies.set(BASIC_AUTH_COOKIE, basicAuth.cookieValue, {
      httpOnly: true,
      sameSite: "lax",
      secure: request.nextUrl.protocol === "https:",
      path: "/",
      maxAge: BASIC_AUTH_COOKIE_MAX_AGE,
    });
  }

  return response;
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|intelligent-ui/sandbox|data/skills/|favicon\\.ico|robots\\.txt|sitemap\\.xml|manifest\\.webmanifest|sw\\.js|sw-runtime\\.js|offline\\.html|heic-to\\.min\\.js|.*\\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|eot)$).*)",
  ],
};
