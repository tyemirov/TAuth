// @ts-check
import { Client, INVITATION_STATUSES, invitationStatus } from "./client.js";
import { Invitations } from "./invitations.js";
import { ApplicationInvitations } from "./application-invitations.js";
import { providerState } from "./provider-settings.js";
import { recipientNeed } from "./requirements.js";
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
const accessPanel = /** @type {HTMLDetailsElement} */ (
  element("application-invitations")
);
const permission = /** @type {HTMLInputElement} */ (
  element("application-invitations-enabled")
);
const issue = /** @type {HTMLButtonElement} */ (
  element("issue-invitation-credential")
);
const revoke = /** @type {HTMLButtonElement} */ (
  element("revoke-invitation-credential")
);
const credential = /** @type {HTMLInputElement} */ (
  element("application-invitation-credential")
);
/** @param {string} value */
function revealCredential(value) {
  credential.value = value;
  element("invitation-credential-panel").hidden = !value;
  if (value) {
    credential.focus();
    credential.select();
  }
}
const applicationInvitations = new ApplicationInvitations({
  reveal: revealCredential,
  newKey: () => crypto.randomUUID(),
  onUnauthorized: () =>
    document.dispatchEvent(new CustomEvent("mpr-ui:auth:unauthenticated")),
  render: ({ policy, busy, message }) => {
    accessPanel.setAttribute("aria-busy", String(busy));
    permission.checked = Boolean(policy?.enabled);
    permission.disabled = issue.disabled = busy || !policy;
    revoke.disabled = busy || !policy?.credential_configured;
    issue.textContent = policy?.credential_configured
      ? "Rotate credential"
      : "Issue credential";
    element("application-invitations-status").textContent = message;
  },
});
function syncInvitationAccess() {
  void applicationInvitations.setVisible(
    accessPanel.open && !element("invitations").hidden,
  );
}
accessPanel.addEventListener("toggle", syncInvitationAccess);
permission.addEventListener(
  "change",
  () =>
    void applicationInvitations.change(
      permission.checked ? "enable" : "disable",
    ),
);
issue.addEventListener("click", () => {
  if (
    applicationInvitations.policy?.credential_configured &&
    !window.confirm(
      "Rotate this credential? The current credential will stop working immediately.",
    )
  )
    return;
  void applicationInvitations.change("rotate");
});
revoke.addEventListener("click", () => {
  if (
    window.confirm(
      "Revoke this credential? The backend will lose access to invitations and their status immediately.",
    )
  )
    void applicationInvitations.change("revoke");
});
element("clear-invitation-credential").addEventListener("click", () => {
  revealCredential("");
  issue.focus();
});
let client = /** @type {Client|null} */ (null);
let tenantState = /** @type {Selection['tenant']['state']} */ ("draft");
let provisioned = false;
let activating = false;
const setup = element("invitation-setup");
const passwordSwitch = /** @type {HTMLInputElement} */ (
  element("password-sign-in")
);
const deliveryDisclosure = /** @type {HTMLDetailsElement} */ (
  element("invitation-delivery")
);
const deliveryGuide = element("delivery-guide");
/** In-place targets for the delivery steps, with the reason each one matters. */
const deliverySteps = {
  delivery: [
    "delivery-api-key",
    "Invitations need a Pingwin API key. In Pingwin, add your SMTP relay and create a key, then enter it here.",
  ],
  url: [
    "delivery-invitation-url",
    "Invitations need a setup page. Enter an HTTPS page on one of this tenant's frontend origins that serves the invitation form.",
  ],
};
/** @param {string} name */
function step(name) {
  const node = setup.querySelector(`[data-step="${name}"]`);
  if (!(node instanceof HTMLElement))
    throw new Error(`Missing invitation step ${name}`);
  return node;
}
/** @param {HTMLElement} node @param {string} selector */
function part(node, selector) {
  const child = node.querySelector(selector);
  if (!(child instanceof HTMLElement))
    throw new Error(`Missing invitation step part ${selector}`);
  return child;
}
const steps = /** @type {HTMLElement[]} */ (
  Array.from(setup.querySelectorAll("[data-step]"))
);
const stepDetails = new Map(
  steps.map((node) => [
    node.dataset.step ?? "",
    part(node, ".step-detail").textContent ?? "",
  ]),
);
/** @param {import('./invitations.js').InvitationState} state */
function renderSetup(state) {
  const remaining = new Set(state.requirements);
  setup.hidden = !state.loaded || remaining.size === 0;
  if (setup.hidden) return;
  element("invitation-setup-title").textContent = state.enabled
    ? "Apply saved invitation changes"
    : "Finish invitation setup";
  element("invitation-setup-summary").textContent = state.enabled
    ? "Invitations use the active configuration until you activate the saved changes."
    : `Invitations need ${remaining.size === 1 ? "one more step" : `${remaining.size} more steps`}. Complete each step here.`;
  const editsLocked = Boolean(passwordSwitch.closest("fieldset")?.disabled);
  for (const item of steps) {
    const name = item.dataset.step ?? "";
    const done = !remaining.has(
      /** @type {import('./client.js').InvitationRequirement} */ (name),
    );
    const managed =
      provisioned &&
      (name === "email_delivery_required" ||
        name === "invitation_url_required");
    item.dataset.done = String(done);
    part(item, ".step-state").textContent = done ? "Done" : "To do";
    const action = /** @type {HTMLButtonElement} */ (
      part(item, "[data-step-action]")
    );
    action.hidden = done || managed;
    let detail = stepDetails.get(name) ?? "";
    if (managed && !done)
      detail = "This tenant's deployment manifest manages this setting.";
    const deliveryLock =
      name === "email_delivery_required" || name === "invitation_url_required"
        ? providerState().deliveryLock
        : "";
    if (name === "password_disabled" && !done && editsLocked) {
      detail = "Activate the pending configuration first.";
      action.disabled = true;
    } else if (deliveryLock && !done && !managed) {
      detail = deliveryLock;
      action.disabled = true;
    } else if (name === "configuration_inactive") {
      action.disabled = activating;
    } else {
      action.disabled = false;
    }
    part(item, ".step-detail").textContent = detail;
  }
  const suspended = tenantState === "suspended";
  const activation = step("configuration_inactive");
  part(activation, ".step-title").textContent = suspended
    ? "Resume authentication"
    : "Activate the configuration";
  if (remaining.has("configuration_inactive"))
    part(activation, ".step-detail").textContent = suspended
      ? "This tenant is suspended. Resuming applies the latest saved configuration."
      : (stepDetails.get("configuration_inactive") ?? "");
  part(activation, "[data-step-action]").textContent = activating
    ? "Activating…"
    : suspended
      ? "Resume"
      : "Activate";
}
/** Enables Send invitation, or explains what the recipient address needs. */
function paintRecipient() {
  const { state } = invitations;
  const need = recipientNeed(
    email.value,
    email.validity.valid,
    state.items,
    Date.now(),
  );
  submit.disabled =
    !state.enabled || state.loading || state.sending || need !== "";
  element("invitation-need").textContent = state.sending ? "" : need;
}
/** @param {import('./invitations.js').InvitationState} state */
function render(state) {
  if (email.value !== state.email) email.value = state.email;
  email.disabled = !state.enabled || state.sending;
  paintRecipient();
  form.setAttribute("aria-busy", String(state.sending));
  form.hidden = !state.enabled;
  element("invitations-status").textContent = state.sending
    ? "Sending invitation…"
    : state.loading
      ? "Loading invitations…"
      : state.message;
  element("invitations-error").textContent = state.error;
  renderSetup(state);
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
email.addEventListener("input", () => {
  invitations.setEmail(email.value);
  paintRecipient();
});
form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!submit.disabled) void invitations.send();
});
document.addEventListener("tauth-console:providers", () =>
  invitations.publish(),
);
document.addEventListener("tauth-console:selected", (event) => {
  const selected = /** @type {CustomEvent<Selection>} */ (event).detail;
  tenantState = selected.tenant.state;
  provisioned = selected.config.provisioned;
  client = new Client(selected.apiOrigin);
  void invitations.select(selected.tenant.id, selected.signal);
  void applicationInvitations.select(
    selected.tenant.id,
    selected.signal,
    selected.client,
  );
});
document.addEventListener("tauth-console:clear-secrets", () => {
  activating = false;
  element("invitation-setup-error").textContent = "";
  clearGuide();
  invitations.clear();
  applicationInvitations.clear();
});
function clearGuide() {
  deliveryGuide.textContent = "";
  deliveryGuide.hidden = true;
  document
    .querySelectorAll(".setup-target")
    .forEach((node) => node.classList.remove("setup-target"));
}
setup.addEventListener("click", (event) => {
  const button = /** @type {HTMLElement} */ (event.target).closest(
    "[data-step-action]",
  );
  if (!(button instanceof HTMLButtonElement) || button.disabled) return;
  const name = button.dataset.stepAction ?? "";
  element("invitation-setup-error").textContent = "";
  if (name === "password") {
    // The configuration form saves the switch like a direct edit. When another
    // edit there is incomplete, the console opens the field that it needs.
    passwordSwitch.checked = true;
    passwordSwitch.dispatchEvent(new Event("input", { bubbles: true }));
    document.dispatchEvent(new Event("tauth-console:save"));
    return;
  }
  if (name === "activate") {
    activating = true;
    invitations.publish();
    document.dispatchEvent(new Event("tauth-console:activate"));
    return;
  }
  const [target, reason] = deliverySteps[name];
  clearGuide();
  deliveryDisclosure.open = true;
  deliveryGuide.textContent = reason;
  deliveryGuide.hidden = false;
  const field = element(target);
  field.classList.add("setup-target");
  field.scrollIntoView({ block: "center" });
  field.focus();
});
document.addEventListener("focusout", (event) => {
  const node = /** @type {HTMLElement} */ (event.target);
  if (node.classList?.contains("setup-target"))
    node.classList.remove("setup-target");
});
document.addEventListener("tauth-console:activation", (event) => {
  // Only an activation that this checklist started reports here.
  if (!activating) return;
  const { message } = /** @type {CustomEvent<{message:string}>} */ (event)
    .detail;
  activating = false;
  element("invitation-setup-error").textContent = message;
  invitations.publish();
  if (!message) void invitations.refresh();
});
document.addEventListener(SECTION_EVENT, (event) => {
  syncInvitationAccess();
  void invitations.setVisible(
    /** @type {CustomEvent<string>} */ (event).detail === "invitations",
  );
});
function synchronize() {
  if (document.hidden) return;
  void invitations.refresh();
  void applicationInvitations.refresh();
}
window.addEventListener("focus", synchronize);
window.addEventListener("online", synchronize);
document.addEventListener("visibilitychange", synchronize);
const timer = window.setInterval(synchronize, REFRESH_INTERVAL);
window.addEventListener("pagehide", () => {
  clearInterval(timer);
  invitations.clear();
  applicationInvitations.clear();
  window.removeEventListener("focus", synchronize);
  window.removeEventListener("online", synchronize);
  document.removeEventListener("visibilitychange", synchronize);
});
