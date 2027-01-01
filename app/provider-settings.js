// @ts-check
import { RequestError, providerSettings, tenantPath } from "./client.js";
import {
  KEY_FILE_LIMIT,
  applePatch,
  deliveryPatch,
  keyIDFromFileName,
  readKeyFile,
} from "./provider-payloads.js";
import { showNeed } from "./need.js";
import { API_ORIGIN_NEEDED, FRONTEND_ORIGIN_NEEDED } from "./requirements.js";
import { serializeWrite } from "./write-queue.js";

/** @typedef {import('./integration.js').Selection} Selection */
/** @typedef {ReturnType<typeof providerSettings>} ProviderView */
/** @typedef {import('./provider-payloads.js').PatchResult} PatchResult */
/** @typedef {""|"provisioned"|"conflict"|"origin"|"inactive"} Block */
/** Form values captured when a save starts. @typedef {{fields:Record<string,string>,edited:Set<string>,secret:string}} Entry */
/**
 * @typedef {{
 *   subject:string,
 *   details:HTMLDetailsElement,
 *   fields:HTMLFieldSetElement,
 *   status:HTMLElement,
 *   need:HTMLElement,
 *   error:HTMLElement,
 *   inputs:string[],
 *   dirty:Set<string>,
 *   block:Block,
 *   conflictRevision:number,
 *   originNeeded:string,
 *   hasOrigin:(config:Selection["config"])=>boolean,
 *   incomplete:boolean,
 *   saving:boolean,
 *   queued:boolean,
 *   running:Promise<void>,
 *   retryTimer:number,
 *   leaveWarned:boolean,
 *   secret:()=>string,
 *   clearSecret:(sent:string)=>void,
 *   build:(view:ProviderView, entry:Entry)=>PatchResult,
 *   stored:(view:ProviderView)=>Record<string,string>,
 *   fill:(view:ProviderView)=>void,
 * }} ProviderForm
 */

/** @param {string} id */
function element(id) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing provider settings element ${id}`);
  return node;
}
/** @param {string} id */
const field = (id) => /** @type {HTMLInputElement} */ (element(id));

const appleKeyInput = field("apple-private-key");
const apiKeyInput = field("delivery-api-key");
const recoveryInput = field("delivery-recovery-enabled");
const RETRY_DELAY = 5000;
const STALE_RETRY_DELAY = 500;

let selection = /** @type {Selection|null} */ (null);
let view = /** @type {ProviderView|null} */ (null);
let generation = 0;
let loadTimer = 0;
let loadFailed = false;
// The chosen Apple key stays in memory only until TAuth stores it.
let appleKey = "";
// The Key ID is typed only for a chosen key file whose name does not carry it.
let appleKeyIDTyped = false;

/** @param {string} id @param {string} value */
function show(id, value) {
  const node = field(id);
  if (node.type === "checkbox") node.checked = value === "true";
  else if (node.value !== value) node.value = value;
}

/** @param {string} id */
function inputValue(id) {
  const node = field(id);
  return node.type === "checkbox" ? String(node.checked) : node.value;
}

/** TAuth accepts http and loopback addresses only for local development. */
const local = () => Boolean(selection?.config.local_development);

/** @param {ProviderForm} form @param {ProviderView} current */
function fillFields(form, current) {
  for (const [id, value] of Object.entries(form.stored(current)))
    if (!form.dirty.has(id)) show(id, value);
}

/** @param {ProviderForm} form @returns {Entry} */
function read(form) {
  return {
    fields: Object.fromEntries(form.inputs.map((id) => [id, inputValue(id)])),
    edited: new Set(form.dirty),
    secret: form.secret(),
  };
}

/**
 * Shows the values TAuth and Apple derive: the Return URL follows the customer
 * API origin, and the Key ID follows the key file name.
 * @param {ProviderView} current
 */
function showAppleDerivedValues(current) {
  const returnURL = current.apple.redirectURI;
  // A provisioning contribution owns the Return URL of a bound tenant.
  const bound = selection?.config.provisioned ?? false;
  const origin = selection?.config.api_base_url ?? "";
  const derived = origin && !bound ? `${origin}/auth/apple/callback` : "";
  element("apple-return-url").textContent = returnURL;
  element("copy-apple-return-url").hidden = !returnURL;
  // A Return URL entered before TAuth derived it stays until the next Apple save.
  element("apple-return-help").textContent =
    current.apple.configured && derived && returnURL !== derived
      ? `Your next Apple credential save changes the Return URL to ${derived}. Register it for the Services ID at Apple first.`
      : returnURL
        ? "Register this Return URL for the Services ID at Apple. Your customer API forwards it to TAuth."
        : "The Return URL follows the Customer API origin.";
  element("api-base-help").textContent =
    current.apple.configured && !bound
      ? "Apple sign-in returns through this origin. After you change it, register the new Return URL at Apple."
      : "";
  field("apple-key-id").readOnly = !appleKeyIDTyped;
  element("apple-key-id-help").textContent = appleKeyIDTyped
    ? "This file name has no Key ID. Enter the Key ID that Apple shows for the key."
    : "Read from the key file name, AuthKey_<Key ID>.p8.";
}

/** @type {ProviderForm} */
const apple = {
  subject: "Apple credentials",
  details: /** @type {HTMLDetailsElement} */ (element("apple-settings")),
  fields: /** @type {HTMLFieldSetElement} */ (element("apple-credentials")),
  status: element("apple-credentials-status"),
  need: element("apple-need"),
  error: element("apple-credentials-error"),
  inputs: [
    "apple-client-id",
    "apple-team-id",
    "apple-key-id",
    "apple-native-clients",
    "apple-android-redirects",
  ],
  dirty: new Set(),
  block: "",
  conflictRevision: 0,
  originNeeded: API_ORIGIN_NEEDED,
  hasOrigin: (config) => config.api_base_url !== "",
  incomplete: false,
  saving: false,
  queued: false,
  running: Promise.resolve(),
  retryTimer: 0,
  leaveWarned: false,
  secret: () => appleKey,
  clearSecret: (sent) => {
    if (appleKey === sent) {
      appleKey = "";
      appleKeyIDTyped = false;
    }
    appleKeyInput.value = "";
  },
  build: (current, { fields, secret }) =>
    applePatch(current.apple, {
      clientID: fields["apple-client-id"],
      teamID: fields["apple-team-id"],
      keyID: fields["apple-key-id"],
      nativeClientIDs: fields["apple-native-clients"],
      androidRedirectURIs: fields["apple-android-redirects"],
      privateKey: secret,
    }),
  stored: (current) => ({
    "apple-client-id": current.apple.clientID,
    "apple-team-id": current.apple.teamID,
    "apple-key-id": current.apple.keyID,
    "apple-native-clients": current.apple.nativeClientIDs.join("\n"),
    "apple-android-redirects": current.apple.androidRedirectURIs.join("\n"),
  }),
  fill: (current) => {
    fillFields(apple, current);
    showAppleDerivedValues(current);
    element("apple-key-state").textContent = appleKey
      ? "The chosen key file saves with these credentials."
      : current.apple.keyConfigured
        ? "A private key is saved. Choose a new .p8 file only to replace it."
        : "Choose the .p8 file that Apple provided for this Key ID.";
  },
};

/** @type {ProviderForm} */
const delivery = {
  subject: "delivery settings",
  details: /** @type {HTMLDetailsElement} */ (element("invitation-delivery")),
  fields: /** @type {HTMLFieldSetElement} */ (element("delivery-fields")),
  status: element("delivery-status"),
  need: element("delivery-need"),
  error: element("delivery-error"),
  inputs: [
    "delivery-invitation-url",
    "delivery-reset-url",
    "delivery-recovery-enabled",
  ],
  dirty: new Set(),
  block: "",
  conflictRevision: 0,
  originNeeded: FRONTEND_ORIGIN_NEEDED,
  hasOrigin: (config) => config.frontend_origins.length > 0,
  incomplete: false,
  saving: false,
  queued: false,
  running: Promise.resolve(),
  retryTimer: 0,
  leaveWarned: false,
  secret: () => apiKeyInput.value,
  clearSecret: (sent) => {
    if (apiKeyInput.value === sent) apiKeyInput.value = "";
  },
  build: (current, { fields, edited, secret }) => {
    // A newer draft may have changed an unrelated delivery setting.
    const stored = delivery.stored(current);
    /** @param {string} id */
    const value = (id) => (edited.has(id) ? fields[id] : stored[id]);
    return deliveryPatch(
      {
        ...current.delivery,
        passwordEnabled: Boolean(selection?.config.password_sign_in),
      },
      {
        invitationURL: value("delivery-invitation-url"),
        resetURL: value("delivery-reset-url"),
        recoveryEnabled: value("delivery-recovery-enabled") === "true",
        apiKey: secret,
      },
      selection ? selection.config.frontend_origins : [],
      local(),
    );
  },
  stored: ({ delivery: stored }) => ({
    "delivery-invitation-url": stored.invitationURL,
    "delivery-reset-url": stored.resetURL,
    "delivery-recovery-enabled": String(
      stored.accountManagementEnabled || stored.recoveryEnabled,
    ),
  }),
  fill: (current) => {
    const stored = current.delivery;
    fillFields(delivery, current);
    const signIn = selection?.config.password_sign_in;
    recoveryInput.disabled =
      stored.accountManagementEnabled || (!signIn && !recoveryInput.checked);
    element("delivery-recovery-help").textContent =
      stored.accountManagementEnabled
        ? "Full account management includes password recovery."
        : !signIn
          ? "Turn on password sign-in under Configuration to use recovery."
          : "Existing users can request a reset link. This leaves signup and account management unchanged.";
    element("delivery-key-state").textContent = stored.keyConfigured
      ? "A key is saved. Enter a new key only to replace it."
      : "TAuth stores the key encrypted and never shows it again.";
    const setup = /** @type {HTMLAnchorElement} */ (
      element("delivery-key-setup")
    );
    setup.href = stored.keySetupURL || "#";
    setup.hidden = !stored.keySetupURL;
  },
};
const forms = [apple, delivery];

/** Why the form is locked. @param {ProviderForm} form */
function lockMessage(form) {
  if (loadFailed && !view) return "Provider settings could not load.";
  return {
    "": "",
    provisioned: `This tenant's deployment contribution manages its ${form.subject}. Change them in the deployment manifest.`,
    conflict: `Activate the pending configuration revision before you change ${form.subject}.`,
    origin: form.originNeeded,
    inactive: `Activate the saved configuration before you change ${form.subject}.`,
  }[form.block];
}

/** Reports the provider state to the other console modules. */
function publishProviders() {
  document.dispatchEvent(new Event("tauth-console:providers"));
}

/** What other console modules need to know about the saved providers. */
export function providerState() {
  return {
    loaded: view !== null,
    appleLock: lockMessage(apple),
    deliveryLock: lockMessage(delivery),
    facts: {
      appleConfigured: view?.apple.configured ?? false,
      // A provisioning contribution owns the Return URL of a bound tenant.
      appleNeedsOrigin:
        (view?.apple.configured ?? false) && !selection?.config.provisioned,
      nativeGoogleConfigured: view?.nativeGoogleConfigured ?? false,
      googleRedirectConfigured: view?.googleRedirectConfigured ?? false,
      invitationURL: view?.delivery.invitationURL ?? "",
      resetURL: view?.delivery.resetURL ?? "",
    },
  };
}

/** @param {ProviderForm} form */
function paint(form) {
  form.fields.disabled = form.block !== "" || view === null;
  form.fields.setAttribute("aria-busy", String(form.saving));
  if (form.block) showNeed(form.need, null, "");
  if (form === delivery) {
    const lock = element("delivery-lock");
    lock.textContent = lockMessage(form);
    lock.hidden = !lock.textContent;
  }
  const draft =
    view && selection && view.revision !== selection.tenant.active_revision;
  form.status.textContent = form.saving
    ? "Saving…"
    : draft && !form.block
      ? `Revision ${view?.revision} is saved but not active. Activate configuration to apply it.`
      : "";
}

/**
 * Shows what a field needs next to it. The form saves when nothing is needed.
 * @param {ProviderForm} form @param {import('./provider-payloads.js').FieldProblem|null} problem
 */
function showProblem(form, problem) {
  form.incomplete = problem !== null;
  form.error.textContent = "";
  for (const id of [
    ...form.inputs,
    form === apple ? "apple-private-key" : "delivery-api-key",
  ])
    field(id).removeAttribute("aria-invalid");
  showNeed(
    form.need,
    problem && field(problem.field),
    problem ? problem.message : "",
  );
  if (problem && !problem.missing)
    field(problem.field).setAttribute("aria-invalid", "true");
  paint(form);
  return problem !== null;
}

/** Edits that differ from the stored values, or a typed secret. @param {ProviderForm} form */
function unsaved(form) {
  if (form.secret()) return true;
  if (!view) return false;
  const stored = form.stored(view);
  return [...form.dirty].some((id) => inputValue(id) !== stored[id]);
}

/** @param {ProviderForm} form @param {unknown} error @param {number} revision */
function failed(form, error, revision) {
  if (error instanceof DOMException && error.name === "AbortError") return;
  if (error instanceof RequestError && error.status === 401) {
    document.dispatchEvent(new CustomEvent("mpr-ui:auth:unauthenticated"));
    return;
  }
  if (
    error instanceof RequestError &&
    error.code === "management.customer_api_configuration_required"
  ) {
    // Another session removed the origin. The next configuration read unlocks
    // the form when the tenant has one again.
    form.block = "origin";
    paint(form);
    publishProviders();
    return;
  }
  if (error instanceof RequestError && error.status === 409) {
    const block =
      error.code === "management.configuration_provisioning_bound"
        ? "provisioned"
        : "conflict";
    // A read-only form cannot use a typed secret, so drop it now.
    for (const each of forms) {
      each.block = block;
      each.conflictRevision = revision;
      each.clearSecret(each.secret());
      if (view) each.fill(view);
      paint(each);
    }
    publishProviders();
    return;
  }
  const retry =
    error instanceof TypeError ||
    (error instanceof RequestError &&
      (error.status >= 500 || [408, 412, 429].includes(error.status)));
  if (retry) {
    form.error.textContent = `${form.subject[0].toUpperCase()}${form.subject.slice(1)} are not saved yet. Retrying…`;
    form.retryTimer = window.setTimeout(
      () => void persist(form),
      error instanceof RequestError && error.status === 412
        ? STALE_RETRY_DELAY
        : RETRY_DELAY,
    );
    return;
  }
  form.error.textContent =
    error instanceof RequestError && error.status === 422
      ? `TAuth could not use these ${form.subject}. Check each value and try again.`
      : error instanceof Error
        ? error.message
        : `The ${form.subject} could not be saved.`;
}

/**
 * Saves a complete, valid form after a committed edit. A call during a save
 * runs once more after it and resolves when that run ends.
 * @param {ProviderForm} form @returns {Promise<void>}
 */
function persist(form) {
  if (form.saving) {
    form.queued = true;
    return form.running;
  }
  form.running = save(form);
  return form.running;
}

/** @param {ProviderForm} form */
async function save(form) {
  clearTimeout(form.retryTimer);
  if (!selection || !view || form.block) return;
  // The body comes from these values, so a later edit waits for the next save.
  const entry = read(form);
  const draft = form.build(view, entry);
  if (showProblem(form, draft.problem)) return;
  if (!draft.body) {
    form.dirty.clear();
    form.fill(view);
    return;
  }
  const { client, signal } = selection;
  const id = selection.tenant.id;
  const path = tenantPath(id) + "/configuration/providers";
  let readRevision = view.revision;
  form.saving = true;
  form.error.textContent = "";
  paint(form);
  try {
    const result = await serializeWrite(async () => {
      const read = await client.request("GET", path, signal);
      const fresh = providerSettings(read.value);
      readRevision = fresh.revision;
      const next = form.build(fresh, entry);
      if (next.problem || !next.body) return { fresh, next, saved: null };
      const written = await client.request(
        "PATCH",
        path,
        signal,
        next.body,
        read.etag,
      );
      return { fresh, next, saved: providerSettings(written.value) };
    });
    if (signal.aborted || selection?.tenant.id !== id) return;
    view = result.saved || result.fresh;
    if (result.next.problem) {
      showProblem(form, result.next.problem);
      return;
    }
    form.clearSecret(entry.secret);
    form.leaveWarned = false;
    for (const name of [...form.dirty])
      if (inputValue(name) === entry.fields[name]) form.dirty.delete(name);
    for (const each of forms) each.fill(view);
    if (result.saved)
      document.dispatchEvent(
        new CustomEvent("tauth-console:providers-saved", {
          detail: { id, revision: result.saved.revision },
        }),
      );
  } catch (error) {
    if (signal.aborted || selection?.tenant.id !== id) return;
    failed(form, error, readRevision);
  } finally {
    form.saving = false;
    if (selection?.tenant.id === id && !signal.aborted) {
      paint(form);
      if (form.queued) {
        form.queued = false;
        await persist(form);
      }
    }
  }
}

/**
 * Saves provider edits before the owner leaves the tenant. Returns the field
 * that still needs attention, or null when the owner can leave. A second
 * attempt to leave discards edits that cannot be saved, also in a locked form.
 * @returns {Promise<HTMLElement|null>}
 */
export async function saveProviderEdits() {
  for (const form of forms)
    if (!form.block && unsaved(form)) await persist(form);
  for (const form of forms) {
    if (!unsaved(form) || form.leaveWarned) continue;
    form.leaveWarned = true;
    form.details.open = true;
    const subject = `${form.subject[0].toUpperCase()}${form.subject.slice(1)}`;
    form.error.textContent = form.block
      ? `${subject} are not saved. ${lockMessage(form)} Leave again to discard them.`
      : `${subject} are not saved. Complete them, or leave again to discard them.`;
    const problem =
      view && !form.block ? form.build(view, read(form)).problem : null;
    return problem
      ? field(problem.field)
      : /** @type {HTMLElement} */ (form.details.querySelector("summary"));
  }
  return null;
}

function clearSecrets() {
  appleKey = "";
  appleKeyIDTyped = false;
  appleKeyInput.value = "";
  apiKeyInput.value = "";
  for (const form of forms) {
    clearTimeout(form.retryTimer);
    if (view) form.fill(view);
  }
}

function clearForms() {
  generation++;
  clearTimeout(loadTimer);
  loadFailed = false;
  view = null;
  clearSecrets();
  for (const form of forms) {
    form.dirty.clear();
    form.block = "";
    form.saving = false;
    form.queued = false;
    form.leaveWarned = false;
    form.details.open = false;
    for (const id of form.inputs) show(id, "");
    showProblem(form, null);
  }
  element("apple-key-state").textContent = "";
  element("apple-return-url").textContent = "";
  element("copy-apple-return-url").hidden = true;
  element("apple-return-help").textContent = "";
  element("api-base-help").textContent = "";
  element("delivery-key-state").textContent = "";
  element("delivery-recovery-help").textContent = "";
  element("delivery-key-setup").hidden = true;
}

function clearSettings() {
  selection = null;
  clearForms();
  publishProviders();
}

/** @param {Selection} selected */
function updateBlocks(selected) {
  for (const form of forms) {
    if (
      form.block === "conflict" &&
      (form.conflictRevision !== selected.config.revision ||
        selected.tenant.active_revision === selected.config.revision)
    )
      form.block = "";
    if (form.block !== "conflict")
      form.block = selected.config.provisioned
        ? "provisioned"
        : !form.hasOrigin(selected.config)
          ? "origin"
          : selected.tenant.active_revision === null
            ? "inactive"
            : "";
  }
}

/** @param {Selection} selected */
async function loadSettings(selected) {
  clearTimeout(loadTimer);
  const { tenant, signal, client } = selected;
  const version = ++generation;
  const blocked = forms.map((form) => form.block !== "");
  updateBlocks(selected);
  forms.forEach(paint);
  publishProviders();
  try {
    const response = await client.request(
      "GET",
      tenantPath(tenant.id) + "/configuration/providers",
      signal,
    );
    if (version !== generation || signal.aborted) return;
    const provider = providerSettings(response.value);
    loadFailed = false;
    // A read that started before a save can finish after it.
    if (view && provider.revision < view.revision) return;
    const firstLoad = view === null;
    view = provider;
    for (const form of forms) {
      form.fill(provider);
      paint(form);
    }
    publishProviders();
    if (firstLoad)
      delivery.details.open =
        !delivery.block &&
        !(provider.delivery.invitationURL && provider.delivery.keyConfigured);
    // Edits kept while a form was read-only save once it unlocks. Incomplete
    // edits check again, because a saved configuration change, such as a new
    // frontend origin, can complete them.
    forms.forEach((form, index) => {
      if (!form.block && unsaved(form) && (blocked[index] || form.incomplete))
        void persist(form);
    });
  } catch (error) {
    if (version !== generation || signal.aborted) return;
    if (error instanceof RequestError && error.status === 401) {
      document.dispatchEvent(new CustomEvent("mpr-ui:auth:unauthenticated"));
      return;
    }
    loadFailed = true;
    forms.forEach(paint);
    publishProviders();
    if (
      error instanceof TypeError ||
      (error instanceof RequestError &&
        (error.status >= 500 || [408, 429].includes(error.status)))
    ) {
      loadTimer = window.setTimeout(() => {
        void loadSettings(selected);
      }, RETRY_DELAY);
    }
  }
}

for (const form of forms) {
  form.fields.addEventListener("input", (event) => {
    event.stopPropagation();
    const target = /** @type {HTMLInputElement} */ (event.target);
    if (form.inputs.includes(target.id)) form.dirty.add(target.id);
    form.leaveWarned = false;
    target.removeAttribute("aria-invalid");
    if (form.need.previousElementSibling === target)
      showNeed(form.need, null, "");
    form.error.textContent = "";
  });
  // Enter saves the form instead of submitting the enclosing form.
  form.fields.addEventListener("keydown", (event) => {
    if (
      event.key !== "Enter" ||
      !(event.target instanceof HTMLInputElement) ||
      event.target.type === "file"
    )
      return;
    event.preventDefault();
    event.stopPropagation();
    void persist(form);
  });
  form.fields.addEventListener("change", (event) => {
    event.stopPropagation();
    if (event.target !== appleKeyInput) void persist(form);
  });
}
appleKeyInput.addEventListener("change", async () => {
  const file = appleKeyInput.files?.[0];
  appleKeyInput.value = "";
  const chosenFor = selection;
  if (!file || !chosenFor) return;
  const contents = file.size > KEY_FILE_LIMIT ? "" : await file.text();
  if (selection?.tenant.id !== chosenFor.tenant.id || chosenFor.signal.aborted)
    return;
  const { key, problem } = readKeyFile(contents, file.size);
  if (problem) {
    showProblem(apple, {
      field: "apple-private-key",
      message: problem,
      missing: false,
    });
    return;
  }
  appleKey = key;
  apple.leaveWarned = false;
  // Apple names each key file after its Key ID, and a new key has a new ID.
  const keyID = keyIDFromFileName(file.name);
  appleKeyIDTyped = !keyID;
  if (field("apple-key-id").value.trim() !== keyID) {
    field("apple-key-id").value = keyID;
    apple.dirty.add("apple-key-id");
  }
  if (view) apple.fill(view);
  void persist(apple);
});

element("copy-apple-return-url").addEventListener("click", async () => {
  const returnURL = view?.apple.redirectURI;
  if (!returnURL) return;
  const shown = view;
  let message;
  try {
    await navigator.clipboard.writeText(returnURL);
    message = "Copied the Return URL.";
  } catch {
    message = "Clipboard unavailable. Select the Return URL to copy it.";
  }
  if (view === shown) element("apple-return-help").textContent = message;
});

document.addEventListener("tauth-console:clear-secrets", clearSettings);
window.addEventListener("pagehide", clearSecrets);
document.addEventListener("tauth-console:selected", (event) => {
  const selected = /** @type {CustomEvent<Selection>} */ (event).detail;
  if (selection?.tenant.id !== selected.tenant.id) clearForms();
  if (selection?.signal !== selected.signal)
    selected.signal.addEventListener("abort", clearSecrets, { once: true });
  selection = selected;
  void loadSettings(selected);
});
