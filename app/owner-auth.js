// @ts-check
import { OWNER_AUTH_PATHS, SIGN_IN_METHODS } from "./client.js";

/** @typedef {import('./client.js').ConsoleBootstrap} ConsoleBootstrap */
export const CONSOLE_HOME = "/app/";
export const CONSOLE_AUTH_TARGET = "#console-header";
const BOOKMARK_KEY = "tauth.console.apple_bookmark";
const BOOKMARK_TTL = 10 * 60 * 1000;
export const APPLE_CONFIRMATION_KEY = "tauth.console.apple_confirmation";
export const APPLE_LINK_APPROVAL_KEY = "tauth.console.apple_link_approval";
export const OWNER_METHODS_MENU = "sign-in-methods";
/** @typedef {"success"|"cancelled"|"failed"} AppleStatus */
/** @typedef {{purpose:"link"|"confirmation",status:AppleStatus,linkID:string}|{purpose:"link-confirmation",status:AppleStatus,provider:import('./client.js').SignInMethod}} AppleReturn */

export const AUTHENTICATED = "mpr-ui:auth:authenticated";
export const AUTH_STATUS = "mpr-ui:auth:status-change";
export const OWNER_READY = "tauth-console:owner-ready";
export const OWNER_GOOGLE_VERIFIED = "tauth-console:owner-google-verified";
export const METHOD_LABELS = Object.freeze({
  google: "Google",
  apple: "Apple",
  password: "Email and password",
});

/** @param {string} origin @param {ConsoleBootstrap} bootstrap @param {boolean} [challengePage] */
export function ownerAuthOptions(origin, bootstrap, challengePage = false) {
  return {
    tauthUrl: origin,
    tenantId: bootstrap.tenantId,
    logoutPath: "/auth/logout",
    sessionPath: "/auth/session",
    providers: {
      google: challengePage
        ? { enabled: false }
        : {
            enabled: true,
            clientId: bootstrap.clientId,
            loginPath: "/auth/google",
            noncePath: "/auth/nonce",
          },
      apple:
        !challengePage && bootstrap.appleEnabled
          ? {
              enabled: true,
              startPath: OWNER_AUTH_PATHS.appleStart,
              label: "Sign in with Apple",
              returnTo: CONSOLE_HOME,
            }
          : { enabled: false },
      password: { enabled: bootstrap.passwordEnabled },
    },
    password: {
      loginPath: "/auth/password/login",
      signupPath: "/auth/password/signup",
      verifyEmailPath: "/auth/password/verify-email",
      resetStartPath: "/auth/password/reset/start",
      resetCompletePath: "/auth/password/reset/complete",
    },
    account: {
      passwordChangePath: "/auth/account/password/change",
      passwordLinkStartPath: "/auth/account/password/link/start",
      passwordLinkVerifyPath: "/auth/account/password/link/verify",
      googleLinkPath: "/auth/account/google/link",
      unlinkPath: "/auth/account/unlink",
      disablePath: "/auth/account/disable",
    },
  };
}

/** @type {Promise<void>|null} */
let accountControls = null;

/** Loads the shared header, footer, and account controls once per page. */
export function loadAccountControls() {
  accountControls ??= new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = new URL("./vendor/mpr-ui.js", import.meta.url).href;
    script.onload = () => resolve();
    script.onerror = () =>
      reject(new Error("Account controls could not load."));
    document.head.append(script);
  });
  return accountControls;
}

/** @param {HTMLElement} surface @param {string} config */
export function mountOwnerAuth(surface, config) {
  surface.setAttribute("auth-config", config);
  return loadAccountControls();
}

/** @param {string} hash */
export function workspaceBookmark(hash) {
  const incoming = new URLSearchParams(hash.slice(1));
  const bookmark = new URLSearchParams();
  for (const key of ["app", "tenant"]) {
    const value = incoming.get(key);
    if (value && /^[a-zA-Z0-9_-]{1,126}$/.test(value)) bookmark.set(key, value);
  }
  const section = incoming.get("section");
  if (
    section &&
    ["configuration", "integration", "invitations"].includes(section)
  )
    bookmark.set("section", section);
  return bookmark.size ? "#" + bookmark : "";
}

/** @param {string} hash */
export function appleReturnURL(hash) {
  return new URL(CONSOLE_HOME + workspaceBookmark(hash), location.origin).href;
}

export function saveSignInBookmark() {
  const bookmark = workspaceBookmark(location.hash);
  if (bookmark)
    sessionStorage.setItem(
      BOOKMARK_KEY,
      JSON.stringify({ bookmark, expires: Date.now() + BOOKMARK_TTL }),
    );
}

/**
 * Reads and removes one session value; unreadable values read as null.
 * @param {string} key
 * @returns {any}
 */
export function takeStoredJSON(key) {
  const raw = sessionStorage.getItem(key);
  sessionStorage.removeItem(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function restoreSignInBookmark() {
  const stored = takeStoredJSON(BOOKMARK_KEY);
  if (!stored || location.hash) return;
  const { bookmark, expires } = stored;
  if (
    typeof bookmark !== "string" ||
    !Number.isFinite(expires) ||
    expires <= Date.now()
  )
    return;
  const hash = workspaceBookmark(bookmark);
  if (hash)
    history.replaceState(null, "", location.pathname + location.search + hash);
}

export function clearSignInBookmark() {
  sessionStorage.removeItem(BOOKMARK_KEY);
}

/** @returns {AppleReturn|null} */
export function readAppleReturn() {
  const url = new URL(location.href);
  const purpose = url.searchParams.get("apple_return");
  const status = url.searchParams.get("apple_status");
  const linkID = url.searchParams.get("apple_link_id") || "";
  const provider = url.searchParams.get("apple_provider");
  if (purpose === null && status === null && !linkID && provider === null)
    return null;
  url.searchParams.delete("apple_return");
  url.searchParams.delete("apple_status");
  url.searchParams.delete("apple_link_id");
  url.searchParams.delete("apple_provider");
  history.replaceState(null, "", url.pathname + url.search + url.hash);
  if (status !== "success" && status !== "failed" && status !== "cancelled")
    return null;
  if (purpose === "link-confirmation") {
    const method = SIGN_IN_METHODS.find((item) => item === provider);
    return method ? { purpose, status, provider: method } : null;
  }
  if (purpose !== "link" && purpose !== "confirmation") return null;
  const outcome =
    purpose === "link" && status === "success" && !linkID ? "failed" : status;
  return { purpose, status: outcome, linkID };
}
