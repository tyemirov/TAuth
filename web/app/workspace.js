// @ts-check
import "./integration.js";
import "./invitations-view.js";
import { describe, showNeed, undescribe } from "./need.js";
import { providerState, saveProviderEdits } from "./provider-settings.js";
import {
  allowedUsersSummary,
  cleanOrigin,
  configurationNeed,
  durationSeconds,
  localDevelopmentNeed,
  nameNeed,
  switchNeeds,
  tenantNeed,
} from "./requirements.js";
import { initializePalette } from "./palette.js";
import { serializeWrite, writesSettled } from "./write-queue.js";
import {
  APPLE_CONFIRMATION_KEY,
  APPLE_LINK_APPROVAL_KEY,
  AUTHENTICATED,
  AUTH_STATUS,
  CONSOLE_AUTH_TARGET,
  OWNER_GOOGLE_VERIFIED,
  OWNER_METHODS_MENU,
  OWNER_READY,
  clearSignInBookmark,
  mountOwnerAuth,
  ownerAuthOptions,
  readAppleReturn,
  restoreSignInBookmark,
  saveSignInBookmark,
} from "./owner-auth.js";
import { ownerMethodsDialog } from "./owner-methods.js";
import {
  Client,
  app,
  PATHS,
  RequestError,
  SIGN_IN_METHODS,
  configuration,
  loadClient,
  ownerAccount,
  tenant,
  tenantPath,
} from "./client.js";
/** @typedef {import('./client.js').Tenant} Tenant */
/** @typedef {Awaited<ReturnType<Client['selected']>>} Selected */
/** @param {string} id */
const el = (id) => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing workspace element ${id}`);
  return node;
};
/** @param {string} id */ const input = (id) =>
  /** @type {HTMLInputElement} */ (el(id));
const form = /** @type {HTMLFormElement} */ (el("configuration"));
const dialog = /** @type {HTMLDialogElement} */ (el("tenant-dialog"));
const suspendDialog = /** @type {HTMLDialogElement} */ (el("suspend-dialog"));
const adminDialog = /** @type {HTMLDialogElement} */ (el("admin-dialog"));
const appDialog = /** @type {HTMLDialogElement} */ (el("app-dialog"));
const integration = /** @type {HTMLDetailsElement} */ (
  el("integration-settings")
);
let apps = /** @type {import('./client.js').App[]} */ ([]);
let expandedAppID = "";
let appID = "",
  appKey = "";
const userMenu = el("console-user");
const ADMIN_MENU_ACTION = "admin";
let appleReturn = readAppleReturn();
let ownerID = "";
let consoleConfig = /** @type {import('./client.js').ConsoleBootstrap|null} */ (
  null
);
let ownerMethods = /** @type {ReturnType<typeof ownerMethodsDialog>|null} */ (
  null
);
const AUTO_SAVE_DELAY = 500;
const AUTO_REFRESH_DELAY = 15000;
const RETRY_DELAY = 5000;
let saveTimer = 0,
  renameTimer = 0,
  editVersion = 0;
let editBase = /** @type {import('./client.js').ConfigurationInput|null} */ (
  null
);
const configurationFields = /** @type {Map<string,number>} */ (new Map());
let configurationSnapshot =
  /** @type {import('./client.js').ConfigurationInput|null} */ (null);
let nameSnapshot = "";
let editingName =
  /** @type {{kind:"tenant"|"app",id:string,labelID:string,buttonID:string}|null} */ (
    null
  );
let finishNameRequested = false;
let restoreNameFocus = false;
let nameVersion = 0;
let saveOperation = /** @type {Promise<boolean>|null} */ (null);
let nameDraft =
  /** @type {{kind:"tenant"|"app",id:string,name:string}|null} */ (null);
let nameOperation = /** @type {Promise<boolean>|null} */ (null);
let nameBlocked = false;
let saveBlock = /** @type {"invalid"|"activation"|null} */ (null),
  synchronizing = false;
// The Configuration field that keeps the current edits from saving.
let heldNeed = /** @type {import('./requirements.js').Need|null} */ (null);
// The field that TAuth rejected, and the element that shows its message.
let rejected = /** @type {{field:string,message:string}|null} */ (null);
let idleWaiters = /** @type {(()=>void)[]} */ ([]);
/** Units of the lifetime fields. TAuth stores each lifetime as a duration. */
const LIFETIMES = /** @type {const} */ ({
  "session-ttl": { seconds: 60, unit: "m" },
  "refresh-ttl": { seconds: 3600, unit: "h" },
});
const sections = ["configuration", "integration", "invitations"];
const configurationMessages = Object.freeze({
  "management.customer_api_configuration_required":
    "Apple sign-in returns through the customer API. Keep a customer API origin while Apple is configured.",
  "management.sign_in_provider_not_configured":
    "Configure the provider's credentials before allowing sign-in.",
  "management.sign_in_provider_required":
    "Allow at least one sign-in method. Use Pause authentication to stop all sign-ins.",
  "management.oauth_sign_in_provider_required":
    "Allow Google web, email and password, or GitHub sign-in for the OAuth authorization page.",
  "management.allowed_users_invalid":
    "Enter one complete email address per line under Allowed users.",
  "management.configuration_draft_conflict":
    "Activate the pending provider configuration before changing these settings.",
  "management.configuration_provisioning_pending":
    "Activate the pending deployment configuration before changing these settings.",
});
const AUTHENTICATION = Object.freeze({
  active: {
    label: "Authentication active",
    explanation:
      "TAuth accepts sign-ins using this configuration. Continue with integration setup.",
  },
  suspended: {
    label: "Authentication suspended",
    explanation:
      "TAuth is not accepting sign-ins for this tenant. Resume tenant to use the saved configuration.",
  },
  draft: {
    label: "Authentication unavailable",
    explanation:
      "This tenant has no active configuration. Activate the saved settings to start authentication.",
  },
});
let client = /** @type {Client|null} */ (null),
  selected = /** @type {Selected|null} */ (null);
let tenants = /** @type {Tenant[]} */ ([]),
  controller = new AbortController(),
  epoch = 0,
  hasSession = false,
  authenticated = false,
  awaitingAppleSignIn = false,
  administrator = false,
  busy = false;
let section = "configuration",
  dialogKey = "",
  returnFocus = /** @type {HTMLElement|null} */ (null);
/** @param {string} message */ const notice = (message) => {
  el("notice").textContent = message;
  el("notice").hidden = message === "";
};
function clearProtected() {
  clearTimeout(saveTimer);
  clearTimeout(renameTimer);
  nameDraft = null;
  nameSnapshot = "";
  closeNameEditor(false);
  nameVersion++;
  configurationFields.clear();
  configurationSnapshot = null;
  nameOperation = null;
  nameBlocked = false;
  editBase = null;
  saveBlock = null;
  saveOperation = null;
  editVersion++;
  adminDialog.close();
  ownerMethods?.close();
  ownerID = "";
  controller.abort();
  controller = new AbortController();
  epoch++;
  selected = null;
  tenants = [];
  apps = [];
  appID = "";
  appDialog.close();
  input("app-name").value = "";
  expandedAppID = "";
  el("app-list").replaceChildren();
  clearRejection();
  releaseConfiguration();
  pending(false);
  form.reset();
  form.setAttribute("aria-busy", "false");
  /** @type {HTMLFormElement} */ (el("tenant-form")).reset();
  el("workspace").hidden = true;
  el("tenant-detail").hidden = true;
  el("inventory-summary").textContent = "";
  el("selected-app-name").textContent = "";
  el("empty-app-name").textContent = "";
  administrator = false;
  userMenu.setAttribute("menu-items", "[]");
  el("account-list").replaceChildren();
  el("accounts-status").textContent = "";
  for (const id of [
    "tenant-name",
    "tenant-id",
    "tenant-id-status",
    "field-error",
    "google-origins",
    "tenant-state",
    "next-step",
    "dialog-error",
  ])
    el(id).replaceChildren();
  dialog.close();
  suspendDialog.close();
  document.dispatchEvent(new Event("tauth-console:clear-secrets"));
}
function signOut() {
  if (hasSession) {
    history.replaceState(null, "", location.pathname + location.search);
    clearSignInBookmark();
    sessionStorage.removeItem(APPLE_CONFIRMATION_KEY);
    sessionStorage.removeItem(APPLE_LINK_APPROVAL_KEY);
  }
  hasSession = false;
  authenticated = false;
  clearProtected();
  el("signed-out").hidden = false;
  notice("");
}
/** @param {unknown} error */
function errorMessage(error) {
  return error instanceof RequestError && error.status === 412
    ? "This configuration changed in another session. Checking current values…"
    : error instanceof RequestError && configurationMessages[error.code]
      ? configurationMessages[error.code]
      : error instanceof Error
        ? error.message
        : "The request failed.";
}
/** @param {string} message */
function reportActivation(message) {
  document.dispatchEvent(
    new CustomEvent("tauth-console:activation", { detail: { message } }),
  );
}
/** @param {unknown} error */
function showError(error) {
  if (error instanceof DOMException && error.name === "AbortError") return;
  if (error instanceof RequestError && error.status === 401) {
    signOut();
    return;
  }
  const message = errorMessage(error);
  notice(message);
  el("field-error").textContent = message;
  el("dialog-error").textContent = message;
  if (error instanceof RequestError) {
    const fields = {
      "management.session_ttl_invalid": ["session-ttl", "configuration"],
      "management.refresh_ttl_invalid": ["refresh-ttl", "configuration"],
      "management.password_policy_invalid": [
        "password-minimum-length",
        "configuration",
      ],
      "management.allowed_users_invalid": ["allowed-users", "configuration"],
      "management.origin_invalid": ["frontend-origins", "configuration"],
      "management.name_invalid": ["new-name", ""],
    };
    const field = fields[error.code];
    if (field) {
      if (field[1]) showSection(field[1]);
      clearRejection();
      rejected = {
        field: field[0],
        message: field[0] === "new-name" ? "dialog-error" : "field-error",
      };
      input(rejected.field).setAttribute("aria-invalid", "true");
      describe(input(rejected.field), rejected.message);
      const disclosure = input(field[0]).closest("details");
      if (disclosure) disclosure.open = true;
      input(field[0]).focus();
    }
  }
}
/** Removes the mark of the last rejected field. */
function clearRejection() {
  if (!rejected) return;
  input(rejected.field).removeAttribute("aria-invalid");
  undescribe(input(rejected.field), rejected.message);
  rejected = null;
}
/** Whether the active tenant has saved changes that wait for activation. */
function hasPendingDraft() {
  return (
    selected !== null &&
    selected.tenant.state === "active" &&
    selected.tenant.active_revision !== selected.config.revision
  );
}
function canResume() {
  return (
    selected &&
    selected.tenant.state === "suspended" &&
    (!editBase || saveBlock === "activation")
  );
}
/** The values in the tenant dialog. */
function tenantEntry() {
  return {
    name: input("new-name").value.trim(),
    environment: input("new-environment").value.trim(),
    origin: cleanOrigin(input("new-origin").value),
    googleClientID: input("new-google-client").value.trim(),
  };
}
/** Enables each Create button, or names the field that it still needs. */
function paintDialogs() {
  const tenantMissing = tenantNeed(tenantEntry());
  showNeed(
    el("tenant-need"),
    tenantMissing && input(tenantMissing.field),
    tenantMissing ? tenantMissing.message : "",
  );
  input("confirm-tenant").disabled = busy || tenantMissing !== null;
  const appMissing = nameNeed(input("app-name").value.trim());
  showNeed(el("app-need"), input("app-name"), appMissing);
  input("confirm-app").disabled = busy || appMissing !== "";
}
/** Locks each control that cannot change now and shows what it needs. */
function paintSwitches() {
  if (!selected) return;
  const values = readConfiguration();
  const { loaded, appleLock, facts } = providerState();
  const needs = switchNeeds(
    values,
    {
      google:
        values.google_web_client_id !== "" || facts.nativeGoogleConfigured,
      apple: facts.appleConfigured,
      github: selected.config.providers.includes("github"),
    },
    appleLock || "Add the Apple credentials first.",
  );
  for (const method of SIGN_IN_METHODS) {
    const unknown = method === "apple" && !loaded;
    input(`${method}-sign-in`).disabled = unknown || needs[method] !== "";
    // The Apple title also explains why its form is locked.
    const reasons = new Set([
      method === "apple" ? appleLock : "",
      unknown ? "" : needs[method],
    ]);
    el(`${method}-settings-status`).textContent = [...reasons]
      .filter(Boolean)
      .join(" ");
  }
  // An unsaved list restricts nobody, so the title shows the stored list.
  el("allowed-users-status").textContent = allowedUsersSummary(
    selected.config.allowed_users,
  );
  el("allowed-users-list").hidden = !values.allowed_users;
  // The owner can be using the checkbox, so it locks after the focus leaves.
  const checkbox = input("local-development");
  const localNeed =
    document.activeElement === checkbox ? "" : localDevelopmentNeed(values);
  checkbox.disabled = localNeed !== "";
  el("local-development-help").textContent = localNeed;
}
/** What keeps these Configuration values from saving. @param {import('./client.js').ConfigurationInput} values */
function neededBy(values) {
  return configurationNeed(
    values,
    editBase,
    providerState().facts,
    selected.config.providers.includes("github"),
  );
}
/** Keeps the edits on the page until the named field is complete. @param {import('./requirements.js').Need} need */
function holdConfiguration(need) {
  if (heldNeed) input(heldNeed.field).removeAttribute("aria-invalid");
  heldNeed = need;
  saveBlock = "invalid";
  showNeed(el("configuration-need"), input(need.field), need.message);
  input(need.field).setAttribute("aria-invalid", "true");
  form.setAttribute("aria-busy", "false");
  pending(busy);
  paintNextStep();
}
function releaseConfiguration() {
  if (heldNeed) input(heldNeed.field).removeAttribute("aria-invalid");
  heldNeed = null;
  showNeed(el("configuration-need"), null, "");
  paintNextStep();
}
/** Checks held edits again after a setting that they depend on changes. */
function recheckConfiguration() {
  if (!selected || !editBase || !heldNeed) return;
  const need = neededBy(readConfiguration());
  if (need) {
    holdConfiguration(need);
    return;
  }
  saveBlock = hasPendingDraft() ? "activation" : null;
  releaseConfiguration();
  pending(busy);
  if (!saveBlock) saveSoon();
}
/** Saves the Configuration edits after a short pause. */
function saveSoon() {
  form.setAttribute("aria-busy", "true");
  clearTimeout(saveTimer);
  saveTimer = window.setTimeout(
    () => void saveAutomatically(),
    AUTO_SAVE_DELAY,
  );
}
/**
 * Saves the Configuration edits, except while the owner types the allowed
 * users. TAuth applies a saved list to signed-in users immediately, so a partial
 * list would end the access of the users who are not listed yet.
 */
async function saveAutomatically() {
  const typingList =
    configurationFields.has("allowed_users") &&
    document.activeElement === input("allowed-users");
  if (!typingList) {
    await persistConfiguration();
    return;
  }
  if (!selected || !editBase || busy || saveBlock) return;
  const need = neededBy(readConfiguration());
  if (need) holdConfiguration(need);
}
/** Opens the field that keeps the Configuration edits from saving. */
function showHeldField() {
  if (!heldNeed) return;
  const field = input(heldNeed.field);
  showSection("configuration");
  const disclosure = field.closest("details");
  if (disclosure) disclosure.open = true;
  field.focus();
}
/** Saves the Configuration edits, or shows the field that they still need. */
async function finishConfiguration() {
  if (!selected || !editBase || (await persistConfiguration())) return true;
  showHeldField();
  return false;
}
/** Resolves when no console change is saving. */
async function idle() {
  while (busy)
    await /** @type {Promise<void>} */ (
      new Promise((resolve) => idleWaiters.push(resolve))
    );
}
/** @param {boolean} pending */
function pending(pending) {
  busy = pending;
  document
    .querySelectorAll(
      "#configuration button,#confirm-suspend,#authentication-toggle",
    )
    .forEach((node) => {
      /** @type {HTMLButtonElement} */ (node).disabled =
        pending ||
        (node.id === "authentication-toggle" &&
          (!selected ||
            selected.tenant.state === "draft" ||
            (selected.tenant.state === "suspended" && !canResume()))) ||
        node.getAttribute("data-expired") === "true";
    });
  paintDialogs();
  if (pending) return;
  const waiting = idleWaiters;
  idleWaiters = [];
  waiting.forEach((resume) => resume());
}
/** @param {(api:Client,signal:AbortSignal)=>Promise<void>} operation */
async function action(operation) {
  if (!client || busy) return;
  const version = epoch;
  const signal = controller.signal;
  pending(true);
  el("field-error").textContent = "";
  clearRejection();
  el("dialog-error").textContent = "";
  notice("Saving…");
  try {
    await operation(client, signal);
  } catch (error) {
    if (version === epoch) showError(error);
  } finally {
    if (version === epoch) pending(false);
  }
}
/** @param {Tenant} item */
function tenantLabel(item) {
  return item.name === "" ? item.id : item.name;
}
/** @param {"app"|"tenant"} kind */
function resourceIcon(kind) {
  const icon = document.createElement("span");
  icon.className = `${kind}-icon`;
  icon.setAttribute("aria-hidden", "true");
  return icon;
}
function drawCollection() {
  const active = /** @type {HTMLElement|null} */ (document.activeElement);
  const focusSelector = active?.dataset.app
    ? `[data-app="${CSS.escape(active.dataset.app)}"]`
    : active?.dataset.tenant
      ? `[data-tenant="${CSS.escape(active.dataset.tenant)}"]`
      : "";
  const list = el("app-list");
  list.replaceChildren();
  el("inventory-summary").textContent =
    `${apps.length} Apps · ${tenants.length} tenants`;
  for (const item of [...apps].sort((a, b) => a.name.localeCompare(b.name))) {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.app = item.id;
    const members = tenants.filter((value) => value.app_id === item.id);
    const expanded = expandedAppID === item.id;
    button.setAttribute("aria-expanded", String(expanded));
    button.setAttribute("aria-controls", `app-tenants-${item.id}`);
    button.setAttribute(
      "aria-label",
      `App ${item.name}, ${members.length} ${members.length === 1 ? "tenant" : "tenants"}`,
    );
    const title = document.createElement("span");
    title.className = "app-name";
    title.textContent = item.name;
    const count = document.createElement("span");
    count.className = "tenant-count";
    count.textContent = String(members.length);
    button.append(resourceIcon("app"), title, count);
    button.onclick = () => {
      if (appID === item.id) {
        expandedAppID = expanded ? "" : item.id;
        drawCollection();
      } else void selectApp(item.id);
    };
    row.append(button);
    const children = document.createElement("ul");
    children.id = `app-tenants-${item.id}`;
    children.className = "app-tenants";
    children.hidden = !expanded;
    // Render children only for the expanded App. Counts expose the complete inventory.
    if (expanded) {
      for (const member of members) {
        const child = document.createElement("li");
        const tenantButton = document.createElement("button");
        tenantButton.type = "button";
        tenantButton.dataset.tenant = member.id;
        tenantButton.setAttribute(
          "aria-label",
          ["Tenant " + tenantLabel(member), member.environment]
            .filter(Boolean)
            .join(", "),
        );
        const label = document.createElement("span");
        label.className = "tenant-row-label";
        const name = document.createElement("span");
        name.className = "tenant-row-name";
        name.textContent = tenantLabel(member);
        label.append(name);
        if (member.environment) {
          const environment = document.createElement("span");
          environment.className = "tenant-row-environment";
          environment.textContent = member.environment;
          label.append(environment);
        }
        tenantButton.append(resourceIcon("tenant"), label);
        tenantButton.setAttribute(
          "aria-current",
          selected?.tenant.id === member.id ? "page" : "false",
        );
        tenantButton.onclick = () => void selectTenant(member.id, true);
        child.append(tenantButton);
        children.append(child);
      }
      const child = document.createElement("li");
      const create = document.createElement("button");
      create.type = "button";
      create.dataset.create = "";
      create.className = "create-tenant";
      create.textContent = "+ Create tenant";
      create.onclick = () => openTenantDialog();
      child.append(create);
      children.append(child);
    }
    row.append(children);
    list.append(row);
  }
  const visibleTenants = tenants.filter((item) => item.app_id === appID);
  el("empty").hidden = visibleTenants.length > 0;
  el("empty-title").textContent = appID
    ? "Create your first tenant"
    : "Create your first App";
  const appName = apps.find((item) => item.id === appID)?.name || "";
  el("selected-app-name").textContent = appName;
  el("empty-app-name").textContent = appName;
  el("empty-app-heading").hidden = !appID;
  if (focusSelector)
    /** @type {HTMLElement|null} */ (list.querySelector(focusSelector))?.focus({
      preventScroll: true,
    });
}
/** @param {string} next */
function showSection(next) {
  section = sections.includes(next) ? next : "configuration";
  const panel = section === "invitations" ? section : "configuration";
  document.querySelectorAll("[data-panel]").forEach((node) => {
    /** @type {HTMLElement} */ (node).hidden =
      node.getAttribute("data-panel") !== panel;
  });
  document
    .querySelectorAll("[data-section]")
    .forEach((node) =>
      node.setAttribute(
        "aria-current",
        node.getAttribute("data-section") === panel ? "page" : "false",
      ),
    );
  form.hidden = panel === "invitations";
  integration.open = section === "integration";
  document.dispatchEvent(
    new CustomEvent("tauth-console:section", { detail: section }),
  );
  if (selected)
    history.replaceState(
      null,
      "",
      `#${new URLSearchParams({ app: appID, tenant: selected.tenant.id, section })}`,
    );
}
integration.addEventListener("toggle", () => {
  if (!selected || section === "invitations") return;
  const next = integration.open ? "integration" : "configuration";
  if (next !== section) showSection(next);
});
el("copy-tenant-id").addEventListener("click", async () => {
  const id = selected?.tenant.id;
  if (id === undefined) return;
  const signal = controller.signal;
  let message;
  try {
    await navigator.clipboard.writeText(id);
    message = "Copied tenant ID.";
  } catch {
    message = "Clipboard unavailable. Select the tenant ID to copy it.";
  }
  if (!signal.aborted) el("tenant-id-status").textContent = message;
});
document.addEventListener("tauth-console:activate", async () => {
  const version = epoch;
  await idle();
  // The checklist follows the header toggle: no resume over unsaved edits.
  const ready =
    selected?.tenant.state !== "suspended" ||
    canResume() ||
    (await finishConfiguration());
  await idle();
  if (version !== epoch) return;
  if (ready && selected) activateConfiguration();
  else
    reportActivation(
      heldNeed
        ? ""
        : el("field-error").textContent ||
            "The Configuration changes are not saved yet. Try again after they save.",
    );
});
// The checklist changes a Configuration switch from the Invitations section.
document.addEventListener(
  "tauth-console:save",
  () => void finishConfiguration(),
);
/** Explains the tenant state and what the next configuration change needs. */
function paintNextStep() {
  if (!selected) return;
  const { tenant: current, config } = selected;
  const explanation = hasPendingDraft()
    ? `Revision ${config.revision} is saved. Activate it to apply the pending changes. Other settings unlock after activation.`
    : AUTHENTICATION[current.state].explanation;
  el("next-step").textContent =
    saveBlock === "activation"
      ? `${explanation} Your edits will save after activation.`
      : heldNeed && current.state === "suspended"
        ? `${explanation} Complete the marked field first.`
        : explanation;
}
function render() {
  if (!selected) return;
  const { tenant: current, config } = selected;
  const needsActivation =
    current.state !== "suspended" &&
    current.active_revision !== config.revision;
  const authentication = AUTHENTICATION[current.state];
  el("tenant-detail").hidden = false;
  el("tenant-name").textContent = tenantLabel(current);
  el("tenant-id").textContent = current.id;
  el("tenant-environment").textContent = current.environment;
  el("tenant-environment").hidden = current.environment === "";
  el("tenant-state").textContent = authentication.label;
  el("tenant-state").dataset.state = current.state;
  el("authentication-toggle").dataset.state = current.state;
  const authenticationAction =
    current.state === "active"
      ? "Pause authentication"
      : "Resume authentication";
  el("authentication-toggle").setAttribute(
    "aria-label",
    current.state === "draft" ? authentication.label : authenticationAction,
  );
  el("authentication-toggle").title =
    current.state === "draft" ? authentication.label : authenticationAction;
  el("authentication-icon").setAttribute(
    "d",
    current.state === "active" ? "M8 5v14 M16 5v14" : "m8 5 11 7-11 7Z",
  );
  el("configuration-status").hidden =
    current.state === "active" && !needsActivation;
  paintNextStep();
  el("activate-configuration").hidden = !needsActivation;
  document.querySelectorAll(".configuration-edits").forEach((node) => {
    /** @type {HTMLFieldSetElement} */ (node).disabled =
      hasPendingDraft() || saveBlock === "activation";
  });
  if (!editBase) writeConfiguration(config);
  el("google-origins").textContent = config.frontend_origins.join("\n");
  paintSwitches();
  drawCollection();
  showSection(section);
  pending(busy);
  document.dispatchEvent(
    new CustomEvent("tauth-console:selected", {
      detail: {
        tenant: current,
        config,
        apiOrigin: client.origin,
        client,
        consoleConfig,
        ownerID,
        prepareAppleRedirect: persistWorkspaceEdits,
        signal: controller.signal,
      },
    }),
  );
}
/** @param {string} id @param {AbortSignal} signal @param {boolean} [includePendingEdits] */
async function refreshSelected(id, signal, includePendingEdits = false) {
  const result = await client.selected(id, signal);
  if (signal.aborted || selected?.tenant.id !== id) return;
  if (editBase && !includePendingEdits) return;
  const changed = !same(selected, result);
  selected = result;
  tenants = tenants.map((item) => (item.id === id ? result.tenant : item));
  if (editBase) {
    editBase = result.config;
    updateUneditedConfiguration(result.config);
    if (
      saveBlock === "activation" &&
      result.tenant.state === "active" &&
      result.config.revision === result.tenant.active_revision
    ) {
      saveBlock = null;
      saveSoon();
    }
  }
  if (changed) render();
  else drawCollection();
}
/** Saves Apple and delivery edits, or shows the field that needs attention. */
async function persistProviderEdits() {
  const attention = await saveProviderEdits();
  if (!attention) return true;
  showSection(
    attention.closest("#invitations") ? "invitations" : "configuration",
  );
  attention.focus();
  return false;
}
/** Saves every edit before a dialog continues. The dialog reports a held edit. */
async function persistWorkspaceEdits() {
  if (selected && editBase && !(await persistConfiguration())) return false;
  if (!(await persistProviderEdits())) return false;
  await writesSettled();
  return !nameDraft || (await persistName());
}

/** @param {string} id @param {boolean} focus */
async function selectTenant(id, focus) {
  if (!(await finishConfiguration())) {
    drawCollection();
    return;
  }
  if (nameDraft && !(await persistName())) return;
  if (!(await persistProviderEdits())) {
    drawCollection();
    return;
  }
  await writesSettled();
  closeNameEditor(false);
  clearTimeout(renameTimer);
  clearTimeout(saveTimer);
  editBase = null;
  configurationFields.clear();
  configurationSnapshot = null;
  saveBlock = null;
  releaseConfiguration();
  controller.abort();
  controller = new AbortController();
  epoch++;
  const version = epoch;
  selected = null;
  busy = false;
  pending(false);
  document.dispatchEvent(new Event("tauth-console:clear-secrets"));
  dialog.close();
  suspendDialog.close();
  el("tenant-detail").hidden = true;
  el("tenant-id").textContent = "";
  el("tenant-id-status").textContent = "";
  form.reset();
  form.setAttribute("aria-busy", "false");
  el("field-error").textContent = "";
  notice("Loading tenant…");
  try {
    const result = await client.selected(id, controller.signal);
    if (version !== epoch) return;
    selected = result;
    appID = result.tenant.app_id;
    expandedAppID = appID;
    render();
    notice("");
    if (focus) el("tenant-name").focus();
  } catch (error) {
    if (version === epoch) showError(error);
  }
}
async function openWorkspace() {
  if (authenticated) return;
  authenticated = true;
  clearProtected();
  el("signed-out").hidden = true;
  restoreSignInBookmark();
  notice("Loading your tenants…");
  const version = epoch;
  try {
    const owner = await client.enroll(controller.signal);
    const items = await client.collection(
      PATHS.tenants,
      tenant,
      controller.signal,
    );
    if (version !== epoch) return;
    ownerID = owner.id;
    updateOwnerMenu(owner);
    const completedApple = appleReturn;
    appleReturn = null;
    let appleLinkMessage = "";
    if (completedApple?.purpose === "link") {
      if (completedApple.status === "success") {
        try {
          await client.linkApple(completedApple.linkID, controller.signal);
          appleLinkMessage = "Apple sign-in linked to this owner account.";
        } catch (error) {
          appleLinkMessage =
            error instanceof Error
              ? error.message
              : "Apple sign-in could not be linked.";
        }
      } else {
        appleLinkMessage =
          completedApple.status === "cancelled"
            ? "Apple sign-in linking was cancelled."
            : "Apple sign-in could not be linked. Try again from Sign-in methods.";
      }
    }
    const appItems = await client.collection(
      PATHS.apps,
      app,
      controller.signal,
    );
    if (version !== epoch) return;
    apps = appItems;
    const requestedApp = new URLSearchParams(location.hash.slice(1)).get("app");
    appID =
      apps.find((item) => item.id === requestedApp)?.id || apps[0]?.id || "";
    expandedAppID = appID;
    tenants = items;
    el("workspace").hidden = false;
    drawCollection();
    const state = new URLSearchParams(location.hash.slice(1));
    section = state.get("section") || "configuration";
    const requested = state.get("tenant");
    if (requested) await selectTenant(requested, false);
    else if (items.some((item) => item.app_id === appID))
      await selectTenant(items.find((item) => item.app_id === appID).id, false);
    else notice("");
    if (!authenticated || ownerID !== owner.id) return;
    if (appleLinkMessage) ownerMethods.open(appleLinkMessage);
    document.dispatchEvent(
      new CustomEvent(OWNER_READY, { detail: completedApple }),
    );
  } catch (error) {
    if (version === epoch) {
      authenticated = false;
      showError(error);
    }
  }
}
async function loadAccounts() {
  const version = epoch;
  el("accounts-status").textContent = "Loading accounts…";
  try {
    const accounts = await client.collection(
      PATHS.accounts,
      ownerAccount,
      controller.signal,
    );
    if (version !== epoch) return;
    el("account-list").replaceChildren(
      ...accounts.map((account) => {
        const item = document.createElement("li");
        item.textContent = `${account.displayName} · ${account.email}${account.administrator ? " · Administrator" : ""}`;
        return item;
      }),
    );
    el("accounts-status").textContent =
      `${accounts.length} ${accounts.length === 1 ? "account" : "accounts"}`;
  } catch (error) {
    if (version !== epoch) return;
    el("account-list").replaceChildren();
    el("accounts-status").textContent =
      error instanceof Error ? error.message : "Accounts could not load.";
    if (error instanceof RequestError && error.status === 401) signOut();
  }
}
/** @param {ReturnType<typeof ownerAccount>} owner */
function updateOwnerMenu(owner) {
  administrator = owner.administrator;
  const items = [];
  if (consoleConfig.appleEnabled || consoleConfig.passwordEnabled)
    items.push({ label: "Sign-in methods", action: OWNER_METHODS_MENU });
  if (administrator) items.push({ label: "Admin", action: ADMIN_MENU_ACTION });
  userMenu.setAttribute("menu-items", JSON.stringify(items));
}
el("console-header").addEventListener("mpr-user:menu-item", (event) => {
  const { action } = /** @type {CustomEvent} */ (event).detail;
  if (action === OWNER_METHODS_MENU && authenticated) ownerMethods.open();
  if (action !== ADMIN_MENU_ACTION || !administrator) return;
  adminDialog.showModal();
  void loadAccounts();
});
function refreshOwnerMenu() {
  if (!authenticated) return;
  const { signal } = controller;
  void client
    .readOwnerAccount(signal)
    .then((owner) => {
      if (!signal.aborted && ownerID === owner.id) updateOwnerMenu(owner);
    })
    .catch((error) => {
      if (!signal.aborted) showError(error);
    });
}
document.addEventListener(OWNER_GOOGLE_VERIFIED, refreshOwnerMenu);
document.addEventListener("mpr-ui:account:updated", (event) => {
  if (/** @type {CustomEvent} */ (event).detail.action === "google-link")
    refreshOwnerMenu();
});
adminDialog.addEventListener("close", () => {
  el("account-list").replaceChildren();
  if (authenticated)
    /** @type {HTMLElement} */ (
      userMenu.querySelector('[data-mpr-user="trigger"]')
    ).focus();
});
async function openTenantDialog() {
  if (nameDraft && !(await persistName())) return;
  closeNameEditor(false);
  dialogKey = crypto.randomUUID();
  returnFocus = /** @type {HTMLElement} */ (document.activeElement);
  input("new-name").value = "";
  input("new-environment").value = "";
  input("new-origin").value = "";
  input("new-google-client").value = "";
  paintDialogs();
  clearRejection();
  el("dialog-error").textContent = "";
  dialog.showModal();
  input("new-name").focus();
}
document
  .querySelectorAll("[data-create]")
  .forEach((node) => node.addEventListener("click", () => openTenantDialog()));
document.querySelectorAll("[data-close]").forEach((node) =>
  node.addEventListener("click", () => {
    node.closest("dialog").close();
    returnFocus?.focus();
  }),
);
document
  .querySelectorAll("[data-section]")
  .forEach((node) =>
    node.addEventListener("click", () =>
      showSection(node.getAttribute("data-section")),
    ),
  );
el("rename").onclick = () =>
  void startNameEditing("tenant", "tenant-name", "rename");
el("rename-app").onclick = () =>
  void startNameEditing("app", "selected-app-name", "rename-app");
el("rename-empty-app").onclick = () =>
  void startNameEditing("app", "empty-app-name", "rename-empty-app");
el("tenant-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const entry = tenantEntry();
  if (tenantNeed(entry)) return;
  void action(async (api, signal) => {
    const body = {
      app_id: appID,
      name: entry.name,
      environment: entry.environment,
      application_origin: entry.origin,
      google_web_client_id: entry.googleClientID,
    };
    const result = await api.request(
      "POST",
      PATHS.tenants,
      signal,
      body,
      undefined,
      dialogKey,
    );
    if (signal.aborted) return;
    const item = tenant(result.value);
    tenants = tenants.filter((t) => t.id !== item.id).concat(item);
    dialog.close();
    await selectTenant(item.id, true);
    notice("Tenant created.");
  });
});
/** Shows a stored duration as a number in the unit of its field. @param {keyof typeof LIFETIMES} id @param {string} value */
function showLifetime(id, value) {
  if (readLifetime(id) === value) return;
  input(id).dataset.duration = value;
  input(id).value = lifetimeNumber(id, value);
}
/** @param {keyof typeof LIFETIMES} id @param {string} value */
const lifetimeNumber = (id, value) =>
  String(Number((durationSeconds(value) / LIFETIMES[id].seconds).toFixed(4)));
/** Reads a lifetime. An unchanged number keeps the exact stored duration. @param {keyof typeof LIFETIMES} id */
function readLifetime(id) {
  const { value, dataset } = input(id);
  const stored = dataset.duration || "";
  if (value === "") return "";
  return stored && value === lifetimeNumber(id, stored)
    ? stored
    : `${Number(value)}${LIFETIMES[id].unit}`;
}
/** Reads each origin as TAuth stores it. @param {string} id */
const readOrigins = (id) => [
  ...new Set(input(id).value.split("\n").map(cleanOrigin).filter(Boolean)),
];
/**
 * Shows stored origins. Text that already means them stays as it is, because
 * the owner can still be typing.
 * @param {string} id @param {string[]} origins
 */
function showOrigins(id, origins) {
  if (!same(readOrigins(id), origins)) input(id).value = origins.join("\n");
}
/** Reads each allowed email as TAuth stores it, or null when all emails can sign in. */
function readAllowedUsers() {
  if (!input("restrict-users").checked) return null;
  const emails = input("allowed-users")
    .value.split("\n")
    .map((email) => email.trim().toLowerCase())
    .filter(Boolean);
  return [...new Set(emails)];
}
/**
 * Shows the allowed emails. The text stays when the restriction turns off, so
 * the owner can turn it on again with the same list.
 * @param {string[]|null} emails
 */
function showAllowedUsers(emails) {
  input("restrict-users").checked = emails !== null;
  if (emails && !same(readAllowedUsers(), emails))
    input("allowed-users").value = emails.join("\n");
}
/** @param {import('./client.js').ConfigurationInput} value */
function writeConfiguration(value) {
  input("google-client").value = value.google_web_client_id;
  showOrigins("frontend-origins", value.frontend_origins);
  showOrigins("api-base", value.api_base_url ? [value.api_base_url] : []);
  input("local-development").checked = value.local_development;
  showLifetime("session-ttl", value.session_ttl);
  showLifetime("refresh-ttl", value.refresh_ttl);
  if (!Number.isNaN(value.password_policy.minimum_length)) {
    input("password-minimum-length").value = value.password_policy
      .minimum_length
      ? String(value.password_policy.minimum_length)
      : "";
  }
  input("password-character-mix").checked =
    value.password_policy.require_character_mix;
  for (const method of SIGN_IN_METHODS)
    input(`${method}-sign-in`).checked = value[`${method}_sign_in`];
  showAllowedUsers(value.allowed_users);
  configurationSnapshot = readConfiguration();
}
function readConfiguration() {
  const minimum = input("password-minimum-length");
  return {
    google_web_client_id: input("google-client").value.trim(),
    frontend_origins: readOrigins("frontend-origins"),
    api_base_url: readOrigins("api-base")[0] || "",
    local_development: input("local-development").checked,
    session_ttl: readLifetime("session-ttl"),
    refresh_ttl: readLifetime("refresh-ttl"),
    google_sign_in: input("google-sign-in").checked,
    apple_sign_in: input("apple-sign-in").checked,
    password_sign_in: input("password-sign-in").checked,
    password_policy: {
      minimum_length: minimum.validity.badInput ? NaN : Number(minimum.value),
      require_character_mix: input("password-character-mix").checked,
    },
    allowed_users: readAllowedUsers(),
  };
}
/** @param {unknown} a @param {unknown} b */
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
/** @param {import('./client.js').ConfigurationInput} current */
function updateUneditedConfiguration(current) {
  const next = readConfiguration();
  for (const key of Object.keys(next))
    if (!configurationFields.has(key)) next[key] = current[key];
  writeConfiguration(next);
}
async function persistConfiguration() {
  if (saveOperation) return saveOperation;
  if (!selected || !editBase) return true;
  if (busy || saveBlock) return false;
  clearTimeout(saveTimer);
  const version = epoch,
    id = selected.tenant.id,
    signal = controller.signal;
  const local = readConfiguration(),
    fields = new Map(configurationFields),
    edits = editVersion;
  // Edits that TAuth would reject stay on the page with the field they need.
  const need = neededBy(local);
  if (need) {
    holdConfiguration(need);
    return false;
  }
  saveOperation = (async () => {
    pending(true);
    form.setAttribute("aria-busy", "true");
    el("field-error").textContent = "";
    let current = /** @type {Selected|null} */ (null);
    try {
      const changed = await serializeWrite(async () => {
        current = await client.selected(id, signal);
        if (version !== epoch) return false;
        const merged = { ...local };
        for (const key of Object.keys(local))
          if (!fields.has(key)) merged[key] = current.config[key];
        const changed = Object.keys(merged).some(
          (key) => !same(merged[key], current.config[key]),
        );
        if (!changed) return false;
        const {
          google_sign_in,
          apple_sign_in,
          password_sign_in,
          ...configurationInput
        } = merged;
        const signInPolicy = { ...current.config.sign_in_policy };
        let policyChanged = false;
        for (const method of SIGN_IN_METHODS) {
          const key = `${method}_sign_in`;
          if (fields.has(key) && merged[key] !== current.config[key]) {
            if (merged[key] && method !== "password")
              delete signInPolicy[method];
            else signInPolicy[method] = merged[key];
            policyChanged = true;
          }
        }
        const result = await client.request(
          "PUT",
          tenantPath(id) + "/configuration",
          signal,
          policyChanged
            ? { ...configurationInput, sign_in_policy: signInPolicy }
            : configurationInput,
          current.configETag,
        );
        configuration(result.value);
        return true;
      });
      if (version !== epoch) return false;
      const latest = changed ? await client.selected(id, signal) : current;
      if (version !== epoch) return false;
      selected = latest;
      for (const [key, revision] of fields)
        if (configurationFields.get(key) === revision)
          configurationFields.delete(key);
      updateUneditedConfiguration(latest.config);
      editBase = configurationFields.size ? latest.config : null;
      render();
      form.setAttribute("aria-busy", String(Boolean(editBase) && !saveBlock));
      notice("");
      return !editBase;
    } catch (error) {
      if (version !== epoch) return false;
      if (error instanceof RequestError && error.status === 401) {
        showError(error);
      } else if (
        edits === editVersion &&
        !(error instanceof RequestError && error.status === 412)
      ) {
        if (
          current &&
          error instanceof RequestError &&
          [
            "management.configuration_draft_conflict",
            "management.configuration_provisioning_pending",
          ].includes(error.code)
        ) {
          selected = current;
          editBase = current.config;
          saveBlock = "activation";
          updateUneditedConfiguration(current.config);
          render();
        } else {
          saveBlock = permanentFailure(error) ? "invalid" : null;
        }
        showError(error);
        form.setAttribute("aria-busy", String(!saveBlock));
      }
      return false;
    } finally {
      if (version === epoch) {
        saveOperation = null;
        pending(false);
        if (editBase && !saveBlock)
          saveTimer = window.setTimeout(
            () => void saveAutomatically(),
            edits !== editVersion ? AUTO_SAVE_DELAY : RETRY_DELAY,
          );
      }
    }
  })();
  return saveOperation;
}
form.addEventListener("submit", (event) => event.preventDefault());
form.addEventListener("input", () => {
  if (!selected) return;
  const values = readConfiguration();
  const changed = Object.keys(values).filter(
    (key) => !same(values[key], configurationSnapshot[key]),
  );
  if (!changed.length) return;
  if (!editBase) editBase = selected.config;
  editVersion++;
  for (const key of changed) configurationFields.set(key, editVersion);
  configurationSnapshot = values;
  el("field-error").textContent = "";
  clearRejection();
  saveBlock = null;
  releaseConfiguration();
  notice("");
  pending(busy);
  paintSwitches();
  saveSoon();
});
// An origin shows as TAuth stores it after the owner leaves its field.
for (const id of ["frontend-origins", "api-base"])
  input(id).addEventListener("blur", () => {
    input(id).value = readOrigins(id).join("\n");
  });
input("allowed-users").addEventListener("blur", () => {
  if (editBase && !saveBlock) saveSoon();
});
input("local-development").addEventListener("blur", () => {
  // The browser moves the focus after this event.
  setTimeout(paintSwitches);
});
document.addEventListener("tauth-console:providers", () => {
  paintSwitches();
  recheckConfiguration();
});
/** @param {unknown} error */
function permanentFailure(error) {
  return (
    error instanceof RequestError &&
    error.status < 500 &&
    ![408, 412, 429].includes(error.status)
  );
}
async function persistName() {
  if (nameOperation) return nameOperation;
  if (!nameDraft || nameBlocked) return !nameDraft;
  if (busy) {
    renameTimer = window.setTimeout(() => void persistName(), AUTO_SAVE_DELAY);
    return false;
  }
  clearTimeout(renameTimer);
  const draft = nameDraft,
    version = epoch,
    edits = nameVersion,
    signal = controller.signal;
  const body = { name: draft.name };
  nameOperation = (async () => {
    pending(true);
    try {
      const path =
        draft.kind === "app"
          ? `${PATHS.apps}/${encodeURIComponent(draft.id)}`
          : tenantPath(draft.id);
      const current = await client.request("GET", path, signal);
      if (!current.etag)
        throw new Error("Revision precondition is unavailable");
      if (version !== epoch) return false;
      const result = await client.request(
        "PATCH",
        path,
        signal,
        body,
        current.etag,
      );
      if (version !== epoch) return false;
      const item =
        draft.kind === "app" ? app(result.value) : tenant(result.value);
      if (draft.kind === "app") {
        apps = apps.map((value) =>
          value.id === item.id
            ? /** @type {import('./client.js').App} */ (item)
            : value,
        );
      } else {
        const updated = /** @type {Tenant} */ (item);
        tenants = tenants.map((value) =>
          value.id === item.id ? updated : value,
        );
        if (selected?.tenant.id === item.id) {
          selected.tenant = updated;
          selected.tenantETag = result.etag;
        }
      }
      if (edits === nameVersion) {
        nameDraft = null;
        nameSnapshot = item.name;
        el("name-error").textContent = "";
        input("edited-name").removeAttribute("aria-invalid");
        el("name-editor").setAttribute("aria-busy", "false");
      }
      if (selected) render();
      else drawCollection();

      return !nameDraft;
    } catch (error) {
      if (version === epoch) {
        if (error instanceof RequestError && error.status === 401)
          showError(error);
        else if (edits === nameVersion) {
          nameBlocked = permanentFailure(error);
          el("name-error").textContent =
            error instanceof Error ? error.message : "Name update failed.";
          input("edited-name").setAttribute(
            "aria-invalid",
            String(nameBlocked),
          );
          el("name-editor").setAttribute("aria-busy", String(!nameBlocked));
        }
      }
      return false;
    } finally {
      if (version === epoch) {
        nameOperation = null;
        pending(false);
        if (!nameDraft && finishNameRequested)
          closeNameEditor(restoreNameFocus);
        if (nameDraft && !nameBlocked)
          renameTimer = window.setTimeout(
            () => void persistName(),
            edits !== nameVersion ? AUTO_SAVE_DELAY : RETRY_DELAY,
          );
      }
    }
  })();
  return nameOperation;
}
/** @param {boolean} restoreFocus */
function closeNameEditor(restoreFocus) {
  if (!editingName) return;
  const previous = editingName;
  editingName = null;
  finishNameRequested = false;
  el(previous.labelID).hidden = false;
  el(previous.buttonID).hidden = false;
  el("name-editor").hidden = true;
  input("edited-name").value = "";
  el("name-error").textContent = "";
  el("name-need").textContent = "";
  if (restoreFocus) el(previous.buttonID).focus();
}
/** @param {"tenant"|"app"} kind @param {string} labelID @param {string} buttonID */
async function startNameEditing(kind, labelID, buttonID) {
  const version = epoch;
  const id = kind === "app" ? appID : selected.tenant.id;
  if (editingName?.kind === kind && editingName.id === id) {
    input("edited-name").focus();
    return;
  }
  if (nameDraft && !(await persistName())) return;
  if (version !== epoch) return;
  closeNameEditor(false);
  const item =
    kind === "app" ? apps.find((item) => item.id === id) : selected.tenant;
  editingName = { kind, id, labelID, buttonID };
  nameSnapshot = item.name;
  input("edited-name").value = item.name;
  input("edited-name").setAttribute(
    "aria-label",
    kind === "app" ? "App name" : "Tenant name",
  );
  input("edited-name").removeAttribute("aria-invalid");
  el("name-editor").setAttribute("aria-busy", "false");
  el(labelID).after(el("name-editor"));
  el(labelID).hidden = true;
  el(buttonID).hidden = true;
  el("name-editor").hidden = false;
  input("edited-name").focus();
  input("edited-name").select();
}
/** @param {boolean} restoreFocus */
function finishNameEditing(restoreFocus) {
  if (!editingName) return;
  finishNameRequested = true;
  restoreNameFocus = restoreFocus;
  if (nameDraft) void persistName();
  else closeNameEditor(restoreFocus);
}
input("edited-name").addEventListener("blur", () => finishNameEditing(false));
input("edited-name").addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === "Escape") {
    event.preventDefault();
    finishNameEditing(true);
  }
});
input("edited-name").addEventListener("input", () => {
  const name = input("edited-name").value.trim();
  if (name === nameSnapshot) return;
  clearTimeout(renameTimer);
  nameVersion++;
  nameSnapshot = name;
  finishNameRequested = false;
  nameBlocked = false;
  input("edited-name").removeAttribute("aria-invalid");
  el("name-error").textContent = "";
  // An incomplete name is not sent. Leaving the field restores the saved name.
  const need = nameNeed(name);
  el("name-need").textContent = need && `${need} The saved name stays.`;
  nameDraft = need
    ? null
    : { kind: editingName.kind, id: editingName.id, name };
  el("name-editor").setAttribute("aria-busy", String(!need));
  if (need) return;
  renameTimer = window.setTimeout(() => void persistName(), AUTO_SAVE_DELAY);
});
el("tenant-form").addEventListener("input", paintDialogs);
el("app-form").addEventListener("input", paintDialogs);
async function synchronize() {
  if (document.hidden || synchronizing || busy || saveOperation || !client)
    return;
  synchronizing = true;
  const version = epoch;
  try {
    if (!authenticated) {
      if (hasSession) await openWorkspace();
      return;
    }
    if (adminDialog.open) await loadAccounts();
    if (editBase) {
      if (saveBlock === "activation")
        await refreshSelected(selected.tenant.id, controller.signal, true);
      else await saveAutomatically();
      return;
    }
    const items = await client.collection(
      PATHS.tenants,
      tenant,
      controller.signal,
    );
    const appItems = await client.collection(
      PATHS.apps,
      app,
      controller.signal,
    );
    if (version !== epoch || editBase) return;
    apps = appItems;
    if (!appID) appID = apps[0]?.id || "";
    tenants = items;
    if (selected) await refreshSelected(selected.tenant.id, controller.signal);
    else if (items.some((item) => item.app_id === appID))
      await selectTenant(items.find((item) => item.app_id === appID).id, false);
    else drawCollection();
  } catch (error) {
    if (version === epoch) showError(error);
  } finally {
    synchronizing = false;
  }
}
window.addEventListener("focus", () => void synchronize());
window.addEventListener("online", () => void synchronize());
document.addEventListener("visibilitychange", () => void synchronize());
const startWorkspaceRefresh = () =>
  window.setInterval(() => void synchronize(), AUTO_REFRESH_DELAY);
let refreshTimer = startWorkspaceRefresh();
/** @type {Map<string,number>} Latest revision each tenant's provider forms saved here. */
const providerRevisions = new Map();
function activateConfiguration() {
  const { tenant: current, config, configETag } = selected;
  void action(async (api, signal) => {
    try {
      await activateRevision(api, signal);
    } catch (error) {
      if (!signal.aborted) reportActivation(errorMessage(error));
      throw error;
    }
    if (signal.aborted) return;
    reportActivation("");
    if (current.state !== "suspended" && section !== "invitations")
      el("tenant-name").focus();
    notice(
      current.state === "suspended"
        ? "Tenant resumed."
        : "Configuration activated.",
    );
  });
  /** @param {Client} api @param {AbortSignal} signal */
  async function activateRevision(api, signal) {
    try {
      await serializeWrite(async () => {
        // A provider save from this page can land first. Activate its newer
        // revision; a revision from elsewhere still fails the ETag check.
        const latest = await api.selected(current.id, signal);
        const own =
          latest.config.revision === config.revision ||
          latest.config.revision === providerRevisions.get(current.id);
        await api.request(
          "POST",
          tenantPath(current.id) + "/activations",
          signal,
          { revision: own ? latest.config.revision : config.revision },
          own ? latest.configETag : configETag,
          crypto.randomUUID(),
        );
      });
    } catch (error) {
      if (
        error instanceof RequestError &&
        error.status === 412 &&
        !signal.aborted
      ) {
        await refreshSelected(current.id, signal, true);
      }
      throw error;
    }
    await refreshSelected(current.id, signal, true);
  }
}
el("activate-configuration").onclick = activateConfiguration;
document.addEventListener("tauth-console:providers-saved", (event) => {
  const { id, revision } =
    /** @type {CustomEvent<{id:string,revision:number}>} */ (event).detail;
  providerRevisions.set(id, revision);
  if (!client || selected?.tenant.id !== id) return;
  const version = epoch,
    signal = controller.signal;
  refreshSelected(id, signal, true).catch((error) => {
    if (version === epoch) showError(error);
  });
});
el("authentication-toggle").onclick = () => {
  if (selected.tenant.state === "suspended") {
    activateConfiguration();
    return;
  }
  returnFocus = /** @type {HTMLElement} */ (document.activeElement);
  suspendDialog.showModal();
};
el("confirm-suspend").onclick = () =>
  void action(async (api, signal) => {
    const id = selected.tenant.id;
    await api.request(
      "PATCH",
      tenantPath(id),
      signal,
      { state: "suspended" },
      selected.tenantETag,
    );
    suspendDialog.close();
    await refreshSelected(id, signal, true);
    returnFocus?.focus();
    notice("Tenant suspended.");
  });
document.addEventListener(AUTHENTICATED, () => {
  awaitingAppleSignIn = false;
  hasSession = true;
  void openWorkspace();
});
document.addEventListener("mpr-ui:auth:unauthenticated", signOut);
document.addEventListener(AUTH_STATUS, (event) => {
  const { status, source, provider } = /** @type {CustomEvent} */ (event)
    .detail;
  if (status === "unauthenticated") {
    awaitingAppleSignIn = false;
    signOut();
  }
  if (
    status === "authenticating" &&
    source === "redirect-provider" &&
    provider === "apple"
  ) {
    awaitingAppleSignIn = true;
    saveSignInBookmark();
  }
});
window.addEventListener("hashchange", () => {
  if (authenticated) {
    const state = new URLSearchParams(location.hash.slice(1));
    const id = state.get("tenant");
    section = state.get("section") || "configuration";
    if (id && id !== selected?.tenant.id) void selectTenant(id, true);
    else showSection(section);
  }
});
window.addEventListener("pagehide", () => {
  el("console-header")
    .querySelectorAll('input[type="password"]')
    .forEach((field) => {
      /** @type {HTMLInputElement} */ (field).value = "";
    });
  clearInterval(refreshTimer);
  authenticated = false;
  clearProtected();
});
window.addEventListener("pageshow", (event) => {
  if (!event.persisted) return;
  if (awaitingAppleSignIn) {
    el("console-header").hidden = true;
    location.reload();
    return;
  }
  refreshTimer = startWorkspaceRefresh();
  if (hasSession) void openWorkspace();
});
async function start() {
  try {
    const disposePalette = initializePalette(
      document.querySelector("mpr-footer"),
      showError,
    );
    window.addEventListener("pagehide", (event) => {
      if (!event.persisted) disposePalette();
    });
    client = await loadClient();
    consoleConfig = await client.bootstrap(controller.signal);
    const surface = /** @type {HTMLElement} */ (
      document.querySelector(CONSOLE_AUTH_TARGET)
    );
    const options = JSON.stringify(
      ownerAuthOptions(client.origin, consoleConfig),
    );
    surface.dataset.emailEnrollment = consoleConfig.passwordSignupEnabled
      ? "open"
      : "closed";
    ownerMethods = ownerMethodsDialog(
      client,
      consoleConfig,
      options,
      persistWorkspaceEdits,
      () => ownerID,
    );
    await mountOwnerAuth(surface, options);
  } catch (error) {
    showError(error);
  }
}
void start();

/** @param {string} id */
async function selectApp(id) {
  if (!(await finishConfiguration())) {
    drawCollection();
    return;
  }
  if (nameDraft && !(await persistName())) {
    drawCollection();
    return;
  }
  closeNameEditor(false);
  appID = id;
  expandedAppID = id;
  const first = tenants.find((item) => item.app_id === id);
  if (first) {
    await selectTenant(first.id, false);
    return;
  }
  if (!(await persistProviderEdits())) {
    drawCollection();
    return;
  }
  await writesSettled();
  controller.abort();
  controller = new AbortController();
  epoch++;
  selected = null;
  busy = false;
  pending(false);
  document.dispatchEvent(new Event("tauth-console:clear-secrets"));
  dialog.close();
  suspendDialog.close();
  form.reset();
  form.setAttribute("aria-busy", "false");
  el("tenant-detail").hidden = true;
  el("tenant-id").textContent = "";
  el("tenant-id-status").textContent = "";
  history.replaceState(null, "", `#${new URLSearchParams({ app: id })}`);
  drawCollection();
  notice("");
}
document.querySelectorAll("#create-app,[data-create-app]").forEach((node) =>
  node.addEventListener("click", () => {
    returnFocus = /** @type {HTMLElement} */ (document.activeElement);
    input("app-name").value = "";
    el("app-error").textContent = "";
    appKey = crypto.randomUUID();
    paintDialogs();
    appDialog.showModal();
    input("app-name").focus();
  }),
);
el("app-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (nameNeed(input("app-name").value.trim())) return;
  void action(async (api, signal) => {
    try {
      const result = await api.request(
        "POST",
        PATHS.apps,
        signal,
        { name: input("app-name").value.trim() },
        undefined,
        appKey,
      );
      if (signal.aborted) return;
      const item = app(result.value);
      apps = apps.filter((value) => value.id !== item.id).concat(item);
      appDialog.close();
      await selectApp(item.id);
    } catch (error) {
      if (!signal.aborted)
        el("app-error").textContent =
          error instanceof Error ? error.message : "App creation failed";
      throw error;
    }
  });
});

document.querySelectorAll("dialog").forEach((modal) => {
  modal.addEventListener("click", (event) => {
    if (event.target !== modal) return;
    const box = modal.getBoundingClientRect();
    if (
      event.clientX < box.left ||
      event.clientX > box.right ||
      event.clientY < box.top ||
      event.clientY > box.bottom
    )
      modal.close();
  });
});
