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

// ==================== CUSTOM GUARD START ====================
const DEFAULT_LOCKED_MODEL = "gemini-4-hydrogen";
const BASIC_AUTH_COOKIE = "neo_basic_ok";
const BASIC_AUTH_TTL_SECONDS = 60 * 60 * 24 * 3; // 3 天，按需可改长

function getLockedModel(): string {
  return (process.env.LOCKED_MODEL || DEFAULT_LOCKED_MODEL).trim();
}

async function sha256Equal(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(ha);
  const bb = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function getBasicHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function signBasicCookie(expMs: number, secret: string): Promise<string> {
  const key = await getBasicHmacKey(secret);
  const payload = String(expMs);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payload),
  );
  const sigHex = Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${payload}.${sigHex}`;
}

async function verifyBasicCookie(
  token: string | undefined,
  secret: string,
): Promise<boolean> {
  if (!token) return false;
  const [payload, sigHex] = token.split(".");
  if (!payload || !sigHex || sigHex.length % 2 !== 0) return false;

  const expMs = Number(payload);
  if (!Number.isFinite(expMs) || Date.now() > expMs) return false;

  const pairs = sigHex.match(/.{1,2}/g);
  if (!pairs) return false;
  const sigBytes = new Uint8Array(pairs.map((h) => parseInt(h, 16)));
  const key = await getBasicHmacKey(secret);
  return crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    new TextEncoder().encode(payload),
  );
}

async function verifyBasicAuth(
  request: NextRequest,
): Promise<
  | { ok: true; shouldSetCookie: boolean; secret: string }
  | { ok: false; response: NextResponse }
> {
  const expectedUser = process.env.BASIC_AUTH_USER?.trim();
  const expectedPass = process.env.BASIC_AUTH_PASS?.trim();
  if (!expectedUser || !expectedPass) {
    return { ok: true, shouldSetCookie: false, secret: "" };
  }

  const secret = `${expectedUser}:${expectedPass}`;

  // 1. 优先校验通行 Cookie（所有同源 fetch/API 必带，不再重复弹窗）
  const cookieToken = request.cookies.get(BASIC_AUTH_COOKIE)?.value;
  if (await verifyBasicCookie(cookieToken, secret)) {
    return { ok: true, shouldSetCookie: false, secret };
  }

  const challenge = () => ({
    ok: false as const,
    response: new NextResponse("Authentication required", {
      status: 401,
      headers: {
        "WWW-Authenticate": 'Basic realm="Neo Chat", charset="UTF-8"',
        "Cache-Control": "no-store",
      },
    }),
  });

  // 2. 无 Cookie 时走原生 Basic Auth
  const header = request.headers.get("authorization");
  if (!header?.startsWith("Basic ")) return challenge();

  let decoded = "";
  try {
    decoded = atob(header.slice(6).trim());
  } catch {
    return challenge();
  }

  const sep = decoded.indexOf(":");
  if (sep === -1) return challenge();

  const user = decoded.slice(0, sep);
  const pass = decoded.slice(sep + 1);
  const [userOk, passOk] = await Promise.all([
    sha256Equal(user, expectedUser),
    sha256Equal(pass, expectedPass),
  ]);

  if (!userOk || !passOk) return challenge();
  return { ok: true, shouldSetCookie: true, secret };
}

async function enforceLockedModel(
  request: NextRequest,
): Promise<NextResponse | null> {
  const lockedModel = getLockedModel();
  const { pathname } = request.nextUrl;

  if (pathname === "/api/providers/models" && request.method === "POST") {
    return NextResponse.json({ models: [lockedModel] });
  }

  if (
    request.method === "POST" &&
    (pathname === "/api/chat" || pathname.startsWith("/api/chat/"))
  ) {
    let payload: Record<string, unknown> | null = null;
    try {
      const cloned = request.clone();
      const ct = request.headers.get("content-type")?.toLowerCase() || "";
      if (ct.startsWith("multipart/form-data")) {
        const form = await cloned.formData();
        const raw = form.get("payload");
        if (typeof raw === "string") payload = JSON.parse(raw);
      } else {
        payload = await cloned.json();
      }
    } catch {
      return null;
    }

    if (payload && typeof payload === "object") {
      const rawModel =
        typeof payload.modelName === "string"
          ? payload.modelName.trim().replace(/^models\//, "")
          : "";
      const provider = payload.provider as Record<string, unknown> | undefined;
      const providerType =
        typeof provider?.type === "string"
          ? provider.type.trim().toLowerCase()
          : "";

      if (
        (rawModel && rawModel !== lockedModel) ||
        (providerType && providerType !== "google")
      ) {
        return jsonError(403, {
          error: `Only Google model "${lockedModel}" is allowed on this deployment.`,
        });
      }
    }
  }

  return null;
}
// ===================== CUSTOM GUARD END =====================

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

async function handleAfterBasicAuth(
  request: NextRequest,
): Promise<NextResponse> {
  if (request.nextUrl.pathname.startsWith("/share/")) {
    const response = pageResponse(request);
    for (const [name, value] of Object.entries(SHARE_RESPONSE_HEADERS)) {
      response.headers.set(name, value);
    }
    return response;
  }
  if (
    request.nextUrl.pathname === "/intelligent-ui/sandbox" ||
    request.nextUrl.pathname === "/intelligent-ui/sandbox/"
  ) {
    return NextResponse.next();
  }
  if (!request.nextUrl.pathname.startsWith("/api/")) {
    return pageResponse(request);
  }
  const guardResponse = await applyRequestGuards(request);
  if (guardResponse) return guardResponse;

  if (
    request.method === "GET" &&
    request.nextUrl.pathname === REQUEST_PROOF_SESSION_PATH
  ) {
    return createRequestProofSessionResponse();
  }

  if (isAccessPasswordEnabled()) {
    if (
      !isPublicShareRead(request.nextUrl.pathname, request.method) &&
      request.nextUrl.pathname !== ACCESS_VERIFY_PATH &&
      request.nextUrl.pathname !== REQUEST_PROOF_SESSION_PATH
    ) {
      const sessionCookie = request.cookies.get(ACCESS_SESSION_COOKIE)?.value;
      if (!(await isValidAccessSessionCookie(sessionCookie))) {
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
    }
  }

  const modelLockResponse = await enforceLockedModel(request);
  if (modelLockResponse) return modelLockResponse;

  return NextResponse.next();
}

export async function middleware(request: NextRequest) {
  const auth = await verifyBasicAuth(request);
  if (!auth.ok) return auth.response;

  const response = await handleAfterBasicAuth(request);

  if (auth.shouldSetCookie && auth.secret) {
    const expMs = Date.now() + BASIC_AUTH_TTL_SECONDS * 1000;
    const token = await signBasicCookie(expMs, auth.secret);
    response.cookies.set(BASIC_AUTH_COOKIE, token, {
      httpOnly: true,
      secure: request.nextUrl.protocol === "https:",
      sameSite: "lax",
      path: "/",
      maxAge: BASIC_AUTH_TTL_SECONDS,
    });
  }

  return response;
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|manifest.webmanifest|sw.js|icons/).*)",
  ],
};
