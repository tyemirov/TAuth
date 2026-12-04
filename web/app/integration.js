// @ts-check
import {
  RequestError,
  integrationView,
  configurationETag,
  reauthentication,
  exportedKey,
  setupCheck,
  tenantPath,
} from "./client.js";
import {
  APPLE_CONFIRMATION_KEY,
  OWNER_READY,
  appleReturnURL,
} from "./owner-auth.js";
/** @typedef {{accounts:{id:{initialize:(options:{client_id:string,nonce:string,auto_select:boolean,callback:(response:{credential:string})=>void})=>void,renderButton:(element:HTMLElement,options:{type:string,size:string})=>void}}}} GoogleIdentity */
/** @typedef {{tenant:import('./client.js').Tenant,config:import('./client.js').Configuration,apiOrigin:string,client:import('./client.js').Client,consoleConfig:import('./client.js').ConsoleBootstrap,ownerID:string,signal:AbortSignal}} Selection */
/** @typedef {import('./client.js').SignInMethod} SignInMethod */
/** @typedef {{ownerID:string,tenantID:string,revision:number,id:string,expiresAt:number}} PendingAppleConfirmation */
/** @param {string} id */
const element = (id) => {
  const value = document.getElementById(id);
  if (!value) throw new Error(`Missing integration element ${id}`);
  return value;
};
const dialog = /** @type {HTMLDialogElement} */ (element("export-dialog"));
let selection = /** @type {Selection|null} */ (null),
  view = /** @type {import('./client.js').IntegrationView|null} */ (null);
const passwordForm = /** @type {HTMLFormElement} */ (
  element("reauth-password")
);
const methodButtons = {
  google: button("choose-google"),
  apple: button("choose-apple"),
  password: button("choose-password"),
};
let etag = "",
  generation = 0,
  exportController = /** @type {AbortController|null} */ (null),
  expiryTimer = 0;
function clearSecret() {
  exportController?.abort();
  exportController = null;
  clearTimeout(expiryTimer);
  element("export-key").textContent = "";
  resetConfirmationControls();
  element("export-message").textContent = "";
  element("export-key-panel").hidden = true;
  element("dismiss-export").textContent = "Cancel";
}
function resetConfirmationControls() {
  element("reauth-google").replaceChildren();
  element("export-methods").hidden = true;
  for (const control of Object.values(methodButtons)) {
    control.onclick = null;
    control.disabled = false;
    control.hidden = true;
  }
  passwordForm.onsubmit = null;
  passwordForm.reset();
  passwordForm.hidden = true;
  button("confirm-password").disabled = false;
}
function clearSelection() {
  generation++;
  selection = null;
  view = null;
  etag = "";
  clearSecret();
  dialog.close();
  element("browser-example").textContent = "";
  element("backend-example").textContent = "";
  element("proxy-routes").textContent = "";
  element("integration-ready").hidden = true;
  element("key-export-ready").hidden = true;
  element("setup-result").textContent = "";
  button("run-setup-check").disabled = false;
  element("integration-status").textContent =
    "Select an active tenant to prepare its integration.";
}
dialog.addEventListener("close", clearSecret);
const integration = /** @type {HTMLDetailsElement} */ (
  element("integration-settings")
);
integration.addEventListener("toggle", () => {
  if (!integration.open) {
    clearSecret();
    dialog.close();
  }
});
element("dismiss-export").onclick = () => {
  dialog.close();
  element("export-session-key").focus();
};
document.addEventListener("tauth-console:clear-secrets", clearSelection);
window.addEventListener("pagehide", clearSelection);
document.addEventListener("tauth-console:selected", (event) => {
  clearSelection();
  selection = /** @type {CustomEvent<Selection>} */ (event).detail;
  const version = generation;
  const selected = selection;
  const { client } = selected;
  if (selected.tenant.state !== "active") {
    element("integration-status").textContent =
      "Activate a saved configuration to prepare its integration.";
    return;
  }
  element("key-export-ready").hidden = false;
  void client
    .request(
      "GET",
      tenantPath(selected.tenant.id) + "/integration",
      selected.signal,
    )
    .then((result) => {
      if (version !== generation || selected.signal.aborted) return;
      view = integrationView(result.value);
      if (!result.etag) throw new Error("Active revision is unavailable");
      etag = result.etag;
      element("integration-status").textContent =
        `Settings from active revision ${view.revision}. Session lifetime: ${view.session_ttl}.`;
      element("browser-example").textContent = view.browser_html;
      element("backend-example").textContent = JSON.stringify(
        view.backend_configuration,
        null,
        2,
      );
      element("proxy-routes").textContent = view.auth_routes.join("\n");
      element("integration-ready").hidden = false;
      return client
        .collection(
          tenantPath(selected.tenant.id) + "/setup-checks",
          setupCheck,
          selected.signal,
        )
        .then((checks) => {
          if (version !== generation || selected.signal.aborted) return;
          checks.sort(
            (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at),
          );
          const current = checks.find(
            (check) => check.revision === view?.revision,
          );
          renderCheck(current || null);
        });
    })
    .catch((error) => {
      if (version !== generation || selected.signal.aborted) return;
      element("integration-status").textContent =
        error instanceof RequestError &&
        error.code === "management.customer_api_configuration_required"
          ? "Set a customer API origin and Google client ID for browser examples and setup checks."
          : error instanceof RequestError &&
              error.code === "management.google_web_sign_in_disabled"
            ? "Allow Google web sign-in in Configuration to generate the Google browser example."
            : error.message;
    });
});
/** @param {Selection} chosen */
function openExport(chosen) {
  clearSecret();
  const abort = new AbortController();
  exportController = abort;
  chosen.signal.addEventListener("abort", () => abort.abort(), {
    once: true,
    signal: abort.signal,
  });
  if (!dialog.open) dialog.showModal();
  return abort.signal;
}

/** @param {number} expiresAt */
function expireExportAt(expiresAt) {
  expiryTimer = window.setTimeout(
    () => {
      clearSecret();
      exportMessage("Confirmation expired. Start a new export.");
    },
    Math.max(0, expiresAt - Date.now()),
  );
}

/** @param {string} message */
function exportMessage(message) {
  element("export-message").textContent = message;
}

/** @param {unknown} error */
function exportFailure(error) {
  exportMessage(error instanceof Error ? error.message : "Export failed.");
}

/** @param {Selection} chosen @param {AbortSignal} signal @param {string} id @param {string} [credential] */
async function revealKey(chosen, signal, id, credential) {
  const revision = /** @type {number} */ (chosen.tenant.active_revision);
  const result = await chosen.client.request(
    "POST",
    tenantPath(chosen.tenant.id) + "/key-exports",
    signal,
    {
      reauthentication_id: id,
      ...(credential ? { google_id_token: credential } : {}),
    },
    configurationETag(revision),
    crypto.randomUUID(),
  );
  if (signal.aborted) return;
  resetConfirmationControls();
  element("export-key").textContent = exportedKey(result.value);
  element("export-key-panel").hidden = false;
  element("dismiss-export").textContent = "Clear key";
  exportMessage(
    "Install this base64 key in your backend secret store, then clear it.",
  );
}

element("export-session-key").onclick = async () => {
  const chosen = selection;
  if (!chosen || chosen.tenant.state !== "active") return;
  const { client: api, consoleConfig } = chosen;
  const revision = /** @type {number} */ (chosen.tenant.active_revision);
  const signal = openExport(chosen);
  exportMessage("Preparing confirmation…");
  try {
    const linked = await api.ownerSignInMethods(signal);
    if (signal.aborted) return;
    const methods = linked.filter((method) =>
      method === "apple"
        ? consoleConfig.appleEnabled
        : method === "password"
          ? consoleConfig.passwordEnabled
          : true,
    );
    if (methods.length === 0)
      throw new Error(
        "Add a sign-in method to your owner account before exporting a key.",
      );
    const result = await api.request(
      "POST",
      tenantPath(chosen.tenant.id) + "/reauthentications",
      signal,
      { revision, operation: "session-key-export" },
      configurationETag(revision),
      crypto.randomUUID(),
    );
    const challenge = reauthentication(result.value);
    if (signal.aborted) return;
    if (challenge.revision !== revision)
      throw new Error("The active revision changed. Start a new export.");
    const expiresAt = Date.parse(challenge.expires_at);
    expireExportAt(expiresAt);
    exportMessage("Confirm with a linked sign-in method within five minutes.");
    let verifying = false;

    /** @param {boolean} busy */
    function setBusy(busy) {
      verifying = busy;
      passwordForm.setAttribute("aria-busy", String(busy));
      button("confirm-password").disabled = busy;
      for (const control of Object.values(methodButtons))
        control.disabled = busy;
    }
    /** @param {() => Promise<void>} action */
    async function verify(action) {
      if (verifying || signal.aborted) return;
      setBusy(true);
      exportMessage("Verifying your owner account…");
      try {
        await action();
      } catch (error) {
        if (!signal.aborted) exportFailure(error);
      } finally {
        if (!signal.aborted) setBusy(false);
      }
    }
    function useGoogle() {
      passwordForm.hidden = true;
      passwordForm.reset();
      try {
        const identity =
          /** @type {Window & typeof globalThis & {google?:GoogleIdentity}} */ (
            window
          ).google;
        if (!identity)
          throw new Error(
            "Google sign-in could not load. Try again or use another linked method.",
          );
        identity.accounts.id.initialize({
          client_id: consoleConfig.clientId,
          nonce: challenge.nonce,
          auto_select: false,
          callback: (response) => {
            void verify(() =>
              revealKey(chosen, signal, challenge.id, response.credential),
            );
          },
        });
        identity.accounts.id.renderButton(element("reauth-google"), {
          type: "standard",
          size: "large",
        });
      } catch (error) {
        exportFailure(error);
      }
    }
    function usePassword() {
      element("reauth-google").replaceChildren();
      passwordForm.hidden = false;
      /** @type {HTMLInputElement} */ (element("reauth-email")).focus();
    }
    passwordForm.onsubmit = (event) => {
      event.preventDefault();
      const email = /** @type {HTMLInputElement} */ (element("reauth-email"));
      const field = /** @type {HTMLInputElement} */ (
        element("reauth-password-input")
      );
      const password = field.value;
      field.value = "";
      void verify(async () => {
        await api.confirmPassword(challenge.id, email.value, password, signal);
        if (!signal.aborted) await revealKey(chosen, signal, challenge.id);
      });
    };
    methodButtons.google.onclick = useGoogle;
    methodButtons.password.onclick = usePassword;
    methodButtons.apple.onclick = () => {
      void verify(async () => {
        const target = await api.authorizeApple(
          "confirmation",
          appleReturnURL(location.hash),
          signal,
          challenge.id,
        );
        if (signal.aborted) return;
        /** @type {PendingAppleConfirmation} */
        const pending = {
          ownerID: chosen.ownerID,
          tenantID: chosen.tenant.id,
          revision,
          id: challenge.id,
          expiresAt,
        };
        sessionStorage.setItem(APPLE_CONFIRMATION_KEY, JSON.stringify(pending));
        location.assign(target);
      });
    };
    for (const method of methods) methodButtons[method].hidden = false;
    element("export-methods").hidden =
      methods.length === 1 && !methods.includes("apple");
    if (methods.includes("google")) useGoogle();
    else if (methods.includes("password")) usePassword();
  } catch (error) {
    if (!signal.aborted) exportFailure(error);
  }
};

document.addEventListener(OWNER_READY, (event) => {
  const raw = sessionStorage.getItem(APPLE_CONFIRMATION_KEY);
  sessionStorage.removeItem(APPLE_CONFIRMATION_KEY);
  const returned =
    /** @type {CustomEvent<import('./owner-auth.js').AppleReturn|null>} */ (
      event
    ).detail;
  const chosen = selection;
  if (!raw || !chosen || returned?.purpose !== "confirmation") return;
  const pending = /** @type {PendingAppleConfirmation} */ (JSON.parse(raw));
  if (
    pending.ownerID !== chosen.ownerID ||
    pending.tenantID !== chosen.tenant.id
  )
    return;
  const signal = openExport(chosen);
  if (returned.status !== "success") {
    exportMessage(
      returned.status === "cancelled"
        ? "Apple confirmation was cancelled."
        : "Apple confirmation failed. Start a new export.",
    );
    return;
  }
  if (
    pending.revision !== chosen.tenant.active_revision ||
    pending.expiresAt <= Date.now()
  ) {
    exportMessage(
      "The confirmation expired or the active revision changed. Start a new export.",
    );
    return;
  }
  expireExportAt(pending.expiresAt);
  exportMessage("Verifying your owner account…");
  void revealKey(chosen, signal, pending.id).catch((error) => {
    if (!signal.aborted) exportFailure(error);
  });
});

/** @param {string} id */
function button(id) {
  return /** @type {HTMLButtonElement} */ (element(id));
}
/** @param {import('./client.js').SetupCheck|null} check */
function renderCheck(check) {
  element("setup-result").textContent = check
    ? `Revision ${check.revision}: ${check.state} at ${new Date(check.created_at).toLocaleString()}\n${check.evidence.map((e) => `${e.path || "Destination"}: ${e.code} (${e.status})`).join("\n")}${selection?.config.revision !== check.revision ? "\nConfiguration changed. Run a new check." : ""}`
    : "No setup check for this active revision.";
}
button("run-setup-check").onclick = async () => {
  const selected = selection,
    active = view,
    api = selected?.client,
    version = generation;
  if (!selected || !active || !api) return;
  button("run-setup-check").disabled = true;
  element("setup-result").textContent = "Checking the active revision…";
  try {
    const result = await api.request(
      "POST",
      tenantPath(selected.tenant.id) + "/setup-checks",
      selected.signal,
      { revision: active.revision },
      etag,
      crypto.randomUUID(),
    );
    if (version === generation && !selected.signal.aborted)
      renderCheck(setupCheck(result.value));
  } catch (error) {
    if (version === generation && !selected.signal.aborted)
      element("setup-result").textContent =
        error instanceof Error ? error.message : "Setup check failed.";
  } finally {
    if (version === generation) button("run-setup-check").disabled = false;
  }
};
