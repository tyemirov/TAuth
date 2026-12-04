// @ts-check
import {
  appleReturnURL,
  CONSOLE_AUTH_TARGET,
  METHOD_LABELS,
} from "./owner-auth.js";

/** @param {string} id */
const element = (id) => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing owner sign-in element ${id}`);
  return node;
};
/** @param {string} id */
const button = (id) => /** @type {HTMLButtonElement} */ (element(id));

/** @param {import('./client.js').Client} client @param {import('./client.js').ConsoleBootstrap} config @param {string} options */
export function ownerMethodsDialog(client, config, options) {
  const dialog = /** @type {HTMLDialogElement} */ (
    element("owner-methods-dialog")
  );
  const form = element("owner-method-form");
  const status = element("owner-methods-status");
  const list = element("owner-methods-list");
  const google = button("link-google");
  const apple = button("link-apple");
  const password = button("link-password");
  const actions = [google, apple, password];
  let controller = /** @type {AbortController|null} */ (null);
  let trigger = /** @type {HTMLElement|null} */ (null);

  function clear() {
    controller?.abort();
    controller = null;
    form.replaceChildren();
    list.replaceChildren();
    status.textContent = "";
    for (const action of actions) {
      action.hidden = true;
      action.disabled = false;
    }
  }
  /** @param {unknown} error */
  function report(error) {
    status.textContent =
      error instanceof Error
        ? error.message
        : "The sign-in method could not be updated.";
  }
  /** @param {AbortSignal} signal */
  async function render(signal) {
    const methods = await client.ownerSignInMethods(signal);
    if (signal.aborted) return;
    list.replaceChildren(
      ...methods.map((method) => {
        const item = document.createElement("li");
        item.textContent = METHOD_LABELS[method];
        return item;
      }),
    );
    google.hidden = methods.includes("google");
    apple.hidden = !config.appleEnabled || methods.includes("apple");
    password.hidden = !config.passwordEnabled || methods.includes("password");
    status.textContent = methods.length > 0 ? "" : "No linked sign-in methods.";
  }
  /** @param {"google-link"|"password-link-start"} action */
  function accountPanel(action) {
    status.textContent = "";
    const panel = document.createElement("mpr-account-panel");
    panel.setAttribute("action", action);
    panel.setAttribute("auth-target", CONSOLE_AUTH_TARGET);
    panel.setAttribute("auth-config", options);
    form.replaceChildren(panel);
    /** @type {HTMLElement|null} */ (
      panel.querySelector("input, button")
    )?.focus();
  }
  google.onclick = () => accountPanel("google-link");
  password.onclick = () => accountPanel("password-link-start");
  apple.onclick = async () => {
    const signal = controller?.signal;
    if (!signal) return;
    apple.disabled = true;
    status.textContent = "Opening Apple sign-in…";
    try {
      const url = await client.authorizeApple(
        "link",
        appleReturnURL(location.hash),
        signal,
      );
      if (!signal.aborted) location.assign(url);
    } catch (error) {
      if (!signal.aborted) {
        apple.disabled = false;
        report(error);
      }
    }
  };
  document.addEventListener("mpr-ui:account:challenge-issued", (event) => {
    if (
      dialog.open &&
      /** @type {CustomEvent} */ (event).detail.action === "password-link-start"
    ) {
      form.replaceChildren();
      status.textContent =
        "Check your email for a link to add this method. Keep this console account signed in.";
    }
  });
  document.addEventListener("mpr-ui:account:updated", (event) => {
    if (
      !dialog.open ||
      !controller ||
      /** @type {CustomEvent} */ (event).detail.action !== "google-link"
    )
      return;
    form.replaceChildren();
    const { signal } = controller;
    void render(signal)
      .then(() => {
        if (!signal.aborted) status.textContent = "Google sign-in linked.";
      })
      .catch((error) => {
        if (!signal.aborted) report(error);
      });
  });
  dialog.addEventListener("close", () => {
    clear();
    trigger?.focus();
    trigger = null;
  });
  return {
    /** @param {string} [message] */
    open(message = "") {
      clear();
      controller = new AbortController();
      const { signal } = controller;
      trigger = document.querySelector(
        '#console-user [data-mpr-user="trigger"]',
      );
      dialog.showModal();
      status.textContent = "Loading linked sign-in methods…";
      void render(signal)
        .then(() => {
          if (!signal.aborted && message) status.textContent = message;
        })
        .catch((error) => {
          if (!signal.aborted) report(error);
        });
    },
    close() {
      trigger = null;
      clear();
      dialog.close();
    },
  };
}
