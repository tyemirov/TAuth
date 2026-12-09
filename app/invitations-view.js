// @ts-check
import { Client, INVITATION_STATUSES, invitationStatus } from "./client.js";
import { Invitations } from "./invitations.js";
/** @typedef {import('./integration.js').Selection} Selection */
const REFRESH_INTERVAL = 15000;
const SECTION_EVENT = "tauth-console:section";
/** @param {string} id */
function element(id) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing invitation element ${id}`);
  return node;
}
const form = /** @type {HTMLFormElement} */ (element("invitation-form"));
const email = /** @type {HTMLInputElement} */ (element("invitation-email"));
const submit = /** @type {HTMLButtonElement} */ (element("send-invitation"));
let client = /** @type {Client|null} */ (null);
let tenantState = /** @type {Selection['tenant']['state']} */ ("draft");
let activationPending = false;
const inviteSetupActions = {
  draft: [
    "Activate the saved configuration to apply its pending changes.",
    "Review pending configuration",
    "activate-configuration",
  ],
  suspended: [
    "Resume authentication to send invitations.",
    "Go to authentication status",
    "authentication-toggle",
  ],
  password_disabled: [
    "Allow email and password sign-in to invite users.",
    "Set up email sign-in",
    "password-sign-in",
  ],
  invitation_url_required: [
    "Set an invitation setup URL on one of this tenant's frontend origins.",
    "Enter the setup URL",
    "delivery-invitation-url",
  ],
  email_delivery_required: [
    "Set up Pingwin email delivery and an invitation URL for this tenant.",
    "Set up delivery",
    "delivery-server-address",
  ],
};
/** @param {import('./invitations.js').InvitationState} state */
function render(state) {
  if (email.value !== state.email) email.value = state.email;
  email.disabled = !state.enabled || state.sending;
  submit.disabled = !state.enabled || state.loading || state.sending;
  form.setAttribute("aria-busy", String(state.sending));
  form.hidden = !state.enabled;
  element("invitations-status").textContent = state.sending
    ? "Sending invitation…"
    : state.loading
      ? "Loading invitations…"
      : state.message;
  element("invitations-error").textContent = state.error;
  // A saved draft blocks invitations until activation, and changes to an
  // active setup take effect only after activation. Show one prompt for both.
  const reason =
    tenantState === "suspended" && state.unavailable_reason
      ? "suspended"
      : activationPending ||
          state.unavailable_reason === "configuration_inactive"
        ? "draft"
        : state.unavailable_reason;
  const pending = element("invitations-unavailable");
  pending.hidden = !reason;
  if (reason) {
    const [message, label, target] = inviteSetupActions[reason];
    element("invitations-requirement").textContent = message;
    const action = element("invitation-setup-action");
    action.textContent = label;
    action.dataset.setting = target;
  }
  element("invitations-empty").hidden =
    !state.enabled || !state.loaded || state.items.length > 0 || state.loading;
  const list = element("invitation-list");
  list.replaceChildren(
    ...state.items.map((item) => {
      const row = document.createElement("li");
      row.dataset.invitation = item.id;
      const address = document.createElement("span");
      address.className = "invitation-recipient";
      address.textContent = item.email;
      const status = document.createElement("span");
      status.className = "invitation-status";
      status.dataset.status = invitationStatus(item, Date.now());
      status.textContent = INVITATION_STATUSES[status.dataset.status];
      const dates = document.createElement("span");
      dates.className = "metadata";
      dates.textContent = `Created ${new Date(item.created_at).toLocaleString()} · Expires ${new Date(item.expires_at).toLocaleString()}`;
      row.append(address, status, dates);
      return row;
    }),
  );
}
const invitations = new Invitations({
  read: (id, signal) => client.invitations(id, signal),
  create: (id, address, key, signal) => client.invite(id, address, key, signal),
  render,
  newKey: () => crypto.randomUUID(),
  now: () => Date.now(),
  onUnauthorized: () =>
    document.dispatchEvent(new CustomEvent("mpr-ui:auth:unauthenticated")),
});
email.addEventListener("input", () => invitations.setEmail(email.value));
form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (form.reportValidity()) void invitations.send();
});
document.addEventListener("tauth-console:selected", (event) => {
  const selected = /** @type {CustomEvent<Selection>} */ (event).detail;
  tenantState = selected.tenant.state;
  activationPending =
    selected.tenant.active_revision !== selected.config.revision;
  client = new Client(selected.apiOrigin);
  void invitations.select(selected.tenant.id, selected.signal);
});
document.addEventListener("tauth-console:clear-secrets", () =>
  invitations.clear(),
);
document.addEventListener(SECTION_EVENT, (event) => {
  void invitations.setVisible(
    /** @type {CustomEvent<string>} */ (event).detail === "invitations",
  );
});
function synchronize() {
  if (!document.hidden) void invitations.refresh();
}
window.addEventListener("focus", synchronize);
window.addEventListener("online", synchronize);
document.addEventListener("visibilitychange", synchronize);
const timer = window.setInterval(synchronize, REFRESH_INTERVAL);
window.addEventListener("pagehide", () => {
  clearInterval(timer);
  invitations.clear();
  window.removeEventListener("focus", synchronize);
  window.removeEventListener("online", synchronize);
  document.removeEventListener("visibilitychange", synchronize);
});
