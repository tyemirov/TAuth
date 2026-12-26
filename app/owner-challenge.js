// @ts-check
import { loadClient } from "./client.js";
import {
  CONSOLE_HOME,
  mountOwnerAuth,
  ownerAuthOptions,
} from "./owner-auth.js";

const status = document.getElementById("challenge-status");
const control = document.getElementById("challenge-control");
const header = document.getElementById("console-header");
const mode = control.closest("[data-challenge]").getAttribute("data-challenge");
const isLink = mode === "password-link-verify";

/** @param {CustomEvent} event */
function handleChallenge(event) {
  if (event.detail.status === "success") location.replace(CONSOLE_HOME);
  if (event.detail.status === "error")
    status.textContent =
      "This request could not be completed. Check the link and the console account, or request a fresh link.";
}

async function start() {
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  if (!token) {
    status.textContent = "Open the link from your email to continue.";
    return;
  }
  const client = await loadClient();
  const bootstrap = await client.bootstrap(new AbortController().signal);
  if (!bootstrap.passwordEnabled)
    throw new Error("Email sign-in is unavailable for this console.");
  const options = JSON.stringify(
    ownerAuthOptions(client.origin, bootstrap, true),
  );
  const component = document.createElement(
    isLink ? "mpr-account-panel" : "mpr-password-auth",
  );
  component.setAttribute(isLink ? "action" : "mode", mode);
  component.setAttribute("auth-target", "#console-header");
  component.setAttribute("auth-config", options);
  component.setAttribute("token-fragment-parameter", "token");
  component.addEventListener(
    isLink ? "mpr-ui:account-panel:status" : "mpr-ui:password-auth:status",
    handleChallenge,
  );
  if (isLink) {
    header.addEventListener("mpr-ui:account:updated", (event) => {
      if (/** @type {CustomEvent} */ (event).detail.action === mode)
        location.replace(CONSOLE_HOME);
    });
    header.addEventListener("mpr-ui:auth:authenticated", () => {
      status.textContent = "";
    });
    header.addEventListener("mpr-ui:auth:unauthenticated", () => {
      status.textContent =
        "Sign in to the account that requested this link, then reopen it from your email.";
    });
  }
  // Upgrade the owning header before the form resolves its auth target.
  await mountOwnerAuth(header, options);
  control.replaceChildren(component);
}

void start().catch((error) => {
  status.textContent =
    error instanceof Error ? error.message : "The email link could not open.";
});
