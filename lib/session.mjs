import { createHmac, timingSafeEqual } from "node:crypto";

export const SESSION_COOKIE = "shogi_auth";
export const SESSION_MAX_AGE = 12 * 60 * 60;

export function createSessionToken(secret, now = Date.now()) {
  const expiresAt = Math.floor(now / 1000) + SESSION_MAX_AGE;
  const payload = Buffer.from(String(expiresAt)).toString("base64url");
  const signature = createHmac("sha256", secret).update(payload).digest("base64url");

  return `${payload}.${signature}`;
}

export function isValidSessionToken(token, secret, now = Date.now()) {
  if (!token || !secret) return false;

  const parts = token.split(".");
  if (parts.length !== 2 || !/^[A-Za-z0-9_-]+$/.test(parts[0]) || !/^[A-Za-z0-9_-]{43}$/.test(parts[1])) {
    return false;
  }

  const expected = createHmac("sha256", secret).update(parts[0]).digest();
  const supplied = Buffer.from(parts[1], "base64url");
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
    return false;
  }

  const expiresAt = Number(Buffer.from(parts[0], "base64url").toString("utf8"));
  const nowInSeconds = Math.floor(now / 1000);
  return Number.isSafeInteger(expiresAt) &&
    expiresAt > nowInSeconds &&
    expiresAt <= nowInSeconds + SESSION_MAX_AGE;
}
