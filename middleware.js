import { next } from "@vercel/functions";
import { isValidSessionToken, SESSION_COOKIE } from "./lib/session.mjs";

function getCookie(request, name) {
  const cookies = request.headers.get("cookie") || "";
  for (const cookie of cookies.split(";")) {
    const separator = cookie.indexOf("=");
    if (separator !== -1 && cookie.slice(0, separator).trim() === name) {
      return cookie.slice(separator + 1).trim();
    }
  }
  return null;
}

export default function middleware(request) {
  const url = new URL(request.url);
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(url.pathname);
  } catch {
    return new Response("Invalid URL.", { status: 400 });
  }

  const protectedResource =
    url.hostname === "overview.shogisystems.com" ||
    decodedPath === "/shogi-investor-page-v19.html" ||
    decodedPath.toLowerCase().endsWith(".pdf");

  if (!protectedResource) return next();

  const sessionSecret = process.env.SHOGI_SESSION_SECRET;
  const token = getCookie(request, SESSION_COOKIE);
  if (sessionSecret && isValidSessionToken(token, sessionSecret)) {
    return next();
  }

  return new Response(null, {
    status: 302,
    headers: {
      location: "https://authority.shogisystems.com/",
      "cache-control": "no-store",
    },
  });
}
