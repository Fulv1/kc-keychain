import crypto from "node:crypto";

export interface JwtInfo {
  isJwt: boolean;
  expEpochSec?: number;
  expDate?: string;
  iatDate?: string;
  daysLeft?: number;
  status?: "valid" | "expiring_soon" | "expired";
  issuer?: string;
  subject?: string;
}

export function computeSha8(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex").slice(0, 8);
}

export function refreshJwtDynamicFields(jwt: JwtInfo, nowMs = Date.now()): JwtInfo {
  if (!jwt.isJwt) return { isJwt: false };
  let expMs: number | undefined;
  if (typeof jwt.expEpochSec === "number") {
    expMs = jwt.expEpochSec * 1000;
  } else if (jwt.expDate) {
    const parsed = Date.parse(`${jwt.expDate}T23:59:59Z`);
    if (!Number.isNaN(parsed)) expMs = parsed;
  }
  if (expMs === undefined) {
    return { ...jwt, status: "valid" };
  }
  const daysLeft = Math.ceil((expMs - nowMs) / 86_400_000);
  let status: JwtInfo["status"] = "valid";
  if (expMs <= nowMs) status = "expired";
  else if (daysLeft <= 14) status = "expiring_soon";
  return { ...jwt, daysLeft, status };
}

export function inspectJwt(value: string, nowMs = Date.now()): JwtInfo {
  const parts = value.split(".");
  if (parts.length !== 3 || !value.startsWith("eyJ")) {
    return { isJwt: false };
  }
  const payloadPart = parts[1];
  if (!payloadPart) return { isJwt: false };
  try {
    const payloadRaw = Buffer.from(payloadPart, "base64url").toString("utf8");
    const payload = JSON.parse(payloadRaw) as Record<string, unknown>;
    const exp = typeof payload.exp === "number" ? payload.exp : undefined;
    const iat = typeof payload.iat === "number" ? payload.iat : undefined;
    const issuer = typeof payload.iss === "string" ? payload.iss : undefined;
    const subject = typeof payload.sub === "string" ? payload.sub : undefined;
    const iatDate = iat ? new Date(iat * 1000).toISOString().slice(0, 10) : undefined;
    if (exp === undefined) {
      return { isJwt: true, iatDate, status: "valid", issuer, subject };
    }
    const expDate = new Date(exp * 1000).toISOString().slice(0, 10);
    return refreshJwtDynamicFields(
      { isJwt: true, expEpochSec: exp, expDate, iatDate, issuer, subject },
      nowMs,
    );
  } catch {
    return { isJwt: false };
  }
}
