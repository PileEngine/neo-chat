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

async function verifyBasicAuth(
  request: NextRequest,
): Promise<NextResponse | null> {
  const expectedUser = process.env.BASIC_AUTH_USER?.trim();
  const expectedPass = process.env.BASIC_AUTH_PASS?.trim();
  if (!expectedUser || !expectedPass) return null;

  const challenge = () =>
    new NextResponse("Authentication required", {
      status: 401,
      headers: {
        "WWW-Authenticate": 'Basic realm="Neo Chat", charset="UTF-8"',
        "Cache-Control": "no-store",
      },
    });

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

  return userOk && passOk ? null : challenge();
}

async function enforceLockedModel(
  request: NextRequest,
): Promise<NextResponse | null> {
  const lockedModel = getLockedModel();
  const { pathname } = request.nextUrl;

  // 1. 拦截「拉取模型列表」接口，强制只返回锁定模型
  if (pathname === "/api/providers/models" && request.method === "POST") {
    return NextResponse.json({ models: [lockedModel] });
  }

  // 2. 拦截所有 /api/chat 及子路由，校验 modelName 与 provider.type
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
      return null; // 交给下游路由自身做格式报错
    }

    if (payload && typeof payload === "object") {
      const rawModel =
        typeof payload.modelName === "string"
          ? payload.modelName.trim().replace(/^models\//, "")
          : "";
      const provider = payload.provider as Record<string, unknown> | undefined;
      const providerType =
        typeof provider?.type === "string" ? provider.type.trim().toLowerCase() : "";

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

export async function middleware(request: NextRequest) {
  // === CUSTOM: 1. 全局 Basic Auth ===
  const basicAuthResponse = await verifyBasicAuth(request);
  if (basicAuthResponse) return basicAuthResponse;

  if (request.nextUrl.pathname.startsWith("/share/")) {
    const response = pageResponse(request);
    for (const [name, value] of Object.entries(SHARE_RESPONSE_HEADERS)) {
      response.headers.set(name, value);
    }
    return response;
  }
  if (!request.nextUrl.pathname.startsWith("/api/")) {
    return pageResponse(request);
  }
  const guardResponse = await applyRequestGuards(request);
  if (guardResponse) return guardResponse;

  // Issue and verify ephemeral proof cookies in the same runtime. Middleware
  // and App Router handlers need not share a global scope, even on one server.
  if (
    request.method === "GET" &&
    request.nextUrl.pathname === REQUEST_PROOF_SESSION_PATH
  ) {
    return createRequestProofSessionResponse();
  }

  // === CUSTOM: 2. 模型白名单拦截（置于 ACCESS_PASSWORD 校验之后或之前均可；放此处避免未认证请求读 body） ===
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

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|manifest.webmanifest|sw.js|icons/).*)",
  ],
};
