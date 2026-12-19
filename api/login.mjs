import { timingSafeEqual } from "node:crypto";
import { createSessionToken, SESSION_COOKIE, SESSION_MAX_AGE } from "../lib/session.mjs";

function jsonResponse(body, status) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "cache-control": "no-store",
      "content-type": "application/json; charset=utf-8",
    },
  });
}

export default {
  async fetch(request) {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "cache-control": "no-store" },
      });
    }

    const requestUrl = new URL(request.url);
    if (
      requestUrl.hostname !== "authority.shogisystems.com" ||
      request.headers.get("origin") !== "https://authority.shogisystems.com"
    ) {
      return new Response(null, { status: 403 });
    }

    const expectedPassword = process.env.SHOGI_LOGIN_PASSWORD;
    const sessionSecret = process.env.SHOGI_SESSION_SECRET;
    if (!expectedPassword || !sessionSecret || Buffer.byteLength(sessionSecret) < 32) {
      console.error("Sign-in requires SHOGI_LOGIN_PASSWORD and a 32-byte SHOGI_SESSION_SECRET.");
      return jsonResponse({ error: "Sign-in is not configured." }, 500);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ error: "Invalid request." }, 400);
    }

    if (!body || typeof body.password !== "string") {
      return jsonResponse({ error: "Invalid request." }, 400);
    }

    const submitted = Buffer.from(body.password, "utf8");
    const expected = Buffer.from(expectedPassword, "utf8");
    const passwordMatches = submitted.length === expected.length && timingSafeEqual(submitted, expected);

    if (!passwordMatches) {
      return jsonResponse({ error: "Invalid password." }, 401);
    }

    const token = createSessionToken(sessionSecret);
    return new Response(null, {
      status: 204,
      headers: {
        "set-cookie": `${SESSION_COOKIE}=${token}; Domain=shogisystems.com; Path=/; Max-Age=${SESSION_MAX_AGE}; HttpOnly; Secure; SameSite=Lax`,
        "cache-control": "no-store",
      },
    });
  },
};
