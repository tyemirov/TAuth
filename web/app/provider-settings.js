// @ts-check
import {
  Client,
  RequestError,
  providerSettings,
  tenantPath,
} from "./client.js";

/** @param {string} id */
function element(id) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing provider settings element ${id}`);
  return node;
}

const googleSwitch = /** @type {HTMLInputElement} */ (
  element("google-sign-in")
);
const appleSwitch = /** @type {HTMLInputElement} */ (element("apple-sign-in"));
const appleStatus = element("apple-settings-status");
const RETRY_DELAY = 5000;
let generation = 0;
let retryTimer = 0;

function clearSettings() {
  generation++;
  clearTimeout(retryTimer);
  googleSwitch.disabled = true;
  appleSwitch.disabled = true;
  appleStatus.textContent = "";
  for (const id of ["apple-settings", "invitation-delivery"]) {
    const details = /** @type {HTMLDetailsElement} */ (element(id));
    details.open = false;
  }
  for (const id of ["apple-identity-settings", "delivery-settings"]) {
    const settings = element(id);
    settings.hidden = true;
    settings.querySelectorAll("dd").forEach((field) => field.replaceChildren());
  }
}

/** @param {import('./integration.js').Selection} selected */
async function loadSettings(selected) {
  clearTimeout(retryTimer);
  const { tenant, config, signal, apiOrigin } = selected;
  const version = ++generation;
  googleSwitch.disabled = !(
    config.google_web_client_id || config.google_sign_in
  );
  try {
    const response = await new Client(apiOrigin).request(
      "GET",
      tenantPath(tenant.id) + "/configuration/providers",
      signal,
    );
    if (version !== generation || signal.aborted) return;
    const provider = providerSettings(response.value);
    const { apple } = provider;
    const pending = provider.revision !== tenant.active_revision;
    googleSwitch.disabled = !(
      config.google_web_client_id || provider.nativeGoogleConfigured
    );
    appleSwitch.disabled = !apple.configured;
    appleStatus.textContent = !apple.configured
      ? "Configure Apple credentials to allow sign-in."
      : pending
        ? `Apple settings are from draft revision ${provider.revision}.`
        : "";
    element("apple-client-id").textContent = apple.clientID;
    element("apple-native-clients").textContent =
      apple.nativeClientIDs.join(", ") || "None configured";
    element("apple-team-id").textContent = apple.teamID;
    element("apple-key-id").textContent = apple.keyID;
    element("apple-redirect-uri").textContent = apple.redirectURI;
    element("apple-private-key").textContent = apple.keyConfigured
      ? "Configured"
      : "Setup required";
    element("apple-identity-settings").hidden = !apple.configured;
    element("invitation-url").textContent =
      provider.invitationURL || "Setup required";
    element("invitation-email-delivery").textContent =
      provider.emailDeliveryConfigured ? "Configured" : "Setup required";
    element("delivery-settings").hidden = false;
  } catch (error) {
    if (version !== generation || signal.aborted) return;
    if (error instanceof RequestError && error.status === 401) {
      document.dispatchEvent(new CustomEvent("mpr-ui:auth:unauthenticated"));
      return;
    }
    appleStatus.textContent = "Apple settings could not load.";
    if (
      error instanceof TypeError ||
      (error instanceof RequestError &&
        (error.status >= 500 || [408, 429].includes(error.status)))
    ) {
      retryTimer = window.setTimeout(() => {
        void loadSettings(selected);
      }, RETRY_DELAY);
    }
  }
}

document.addEventListener("tauth-console:clear-secrets", clearSettings);
document.addEventListener("tauth-console:selected", (event) => {
  void loadSettings(
    /** @type {CustomEvent<import('./integration.js').Selection>} */ (event)
      .detail,
  );
});
