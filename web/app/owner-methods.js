// @ts-check
import {
  appleReturnURL,
  APPLE_LINK_APPROVAL_KEY,
  CONSOLE_AUTH_TARGET,
  METHOD_LABELS,
  OWNER_GOOGLE_VERIFIED,
  OWNER_READY,
} from "./owner-auth.js";

/** @typedef {import('./client.js').SignInMethod} SignInMethod */
/** @typedef {{accounts:{id:{initialize:(options:{client_id:string,nonce:string,auto_select:boolean,callback:(response:{credential:string})=>void})=>void,renderButton:(element:HTMLElement,options:{type:string,size:string})=>void}}}} GoogleIdentity */

/** @param {string} id */
const element = (id) => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing owner sign-in element ${id}`);
  return node;
};
/** @param {string} id */
const button = (id) => /** @type {HTMLButtonElement} */ (element(id));

/**
 * @param {import('./client.js').Client} client
 * @param {import('./client.js').ConsoleBootstrap} config
 * @param {string} options
 * @param {() => Promise<boolean>} prepareAppleRedirect
 * @param {() => string} ownerID
 */
export function ownerMethodsDialog(
  client,
  config,
  options,
  prepareAppleRedirect,
  ownerID,
) {
  const dialog = /** @type {HTMLDialogElement} */ (
    element("owner-methods-dialog")
  );
  const form = element("owner-method-form");
  const status = element("owner-methods-status");
  const list = element("owner-methods-list");
  const actions = {
    google: button("link-google"),
    apple: button("link-apple"),
    password: button("link-password"),
  };
  /** @type {Record<SignInMethod, boolean>} */
  const enabled = {
    google: true,
    apple: config.appleEnabled,
    password: config.passwordEnabled,
  };
  let controller = /** @type {AbortController|null} */ (null);
  let confirmation = /** @type {AbortController|null} */ (null);
  let trigger = /** @type {HTMLElement|null} */ (null);
  let methods = /** @type {SignInMethod[]} */ ([]);

  function clear() {
    controller?.abort();
    controller = null;
    confirmation?.abort();
    confirmation = null;
    methods = [];
    form.replaceChildren();
    list.replaceChildren();
    status.textContent = "";
    for (const action of Object.values(actions)) action.hidden = true;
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
    const linked = await client.ownerSignInMethods(signal);
    if (signal.aborted) return;
    methods = linked.filter((method) => enabled[method]);
    list.replaceChildren(
      ...linked.map((method) => {
        const item = document.createElement("li");
        item.textContent = METHOD_LABELS[method];
        return item;
      }),
    );
    for (const method of /** @type {SignInMethod[]} */ (Object.keys(actions))) {
      actions[method].hidden = !enabled[method] || linked.includes(method);
      // The owner confirms each new method with one that is already linked.
      actions[method].disabled = methods.length === 0;
    }
    status.textContent =
      methods.length > 0
        ? ""
        : "To add a method, first sign in with a linked method that this console accepts.";
  }
  /** @param {"google-link"|"password-link-start"} action */
  function accountPanel(action) {
    const panel = document.createElement("mpr-account-panel");
    panel.setAttribute("action", action);
    panel.setAttribute("auth-target", CONSOLE_AUTH_TARGET);
    panel.setAttribute("auth-config", options);
    form.replaceChildren(panel);
    /** @type {HTMLElement|null} */ (
      panel.querySelector("input, button")
    )?.focus();
  }
  /** @param {"link"|"link-confirmation"} purpose @param {SignInMethod} provider @param {AbortSignal} signal */
  async function openApple(purpose, provider, signal) {
    if (!(await prepareAppleRedirect())) {
      if (!signal.aborted)
        status.textContent =
          "Resolve the pending tenant edits before continuing with Apple.";
      return false;
    }
    if (signal.aborted) return false;
    const target = await client.authorizeApple(
      purpose,
      appleReturnURL(location.hash),
      signal,
      purpose === "link-confirmation" ? { provider } : {},
    );
    if (signal.aborted) return false;
    if (purpose === "link-confirmation")
      sessionStorage.setItem(
        APPLE_LINK_APPROVAL_KEY,
        `${ownerID()}:${provider}`,
      );
    status.textContent = "Opening Apple sign-in…";
    location.assign(target);
    return true;
  }
  /** @param {SignInMethod} provider @param {AbortSignal} signal */
  async function addApprovedMethod(provider, signal) {
    if (signal.aborted) return false;
    status.textContent = "";
    if (provider === "apple") return openApple("link", provider, signal);
    accountPanel(provider === "google" ? "google-link" : "password-link-start");
    return true;
  }
  /** @param {SignInMethod} provider @param {SignInMethod} method @param {HTMLElement} controls @param {AbortSignal} dialogSignal */
  function selectVerification(provider, method, controls, dialogSignal) {
    confirmation?.abort();
    const attempt = new AbortController();
    confirmation = attempt;
    const { signal } = attempt;
    dialogSignal.addEventListener("abort", () => attempt.abort(), {
      once: true,
      signal,
    });
    controls.replaceChildren();
    status.textContent = `Confirm with ${METHOD_LABELS[method]} to add ${METHOD_LABELS[provider]}.`;
    let verifying = false;
    /** @param {() => Promise<unknown>} action */
    async function verify(action) {
      if (verifying || signal.aborted) return;
      verifying = true;
      try {
        await action();
      } catch (error) {
        if (!signal.aborted) report(error);
      } finally {
        verifying = false;
      }
    }

    if (method === "apple") {
      const approve = document.createElement("button");
      approve.type = "button";
      approve.dataset.confirmOwnerLink = method;
      approve.textContent = "Continue with Apple";
      approve.onclick = () =>
        void verify(() => openApple("link-confirmation", provider, signal));
      controls.append(approve);
      return;
    }
    if (method === "password") {
      const passwordForm = document.createElement("form");
      passwordForm.className = "owner-password-form";
      passwordForm.innerHTML = `
        <label>Email linked to this account
          <input name="email" type="email" autocomplete="username" required>
        </label>
        <label>Password
          <input name="password" type="password" autocomplete="current-password" required>
        </label>
        <button type="submit">Confirm password</button>`;
      const email = /** @type {HTMLInputElement} */ (
        passwordForm.elements.namedItem("email")
      );
      const password = /** @type {HTMLInputElement} */ (
        passwordForm.elements.namedItem("password")
      );
      passwordForm.onsubmit = (event) => {
        event.preventDefault();
        const value = password.value;
        password.value = "";
        void verify(async () => {
          await client.authorizeOwnerLink(
            provider,
            { method, email: email.value, password: value },
            signal,
          );
          await addApprovedMethod(provider, signal);
        });
      };
      controls.append(passwordForm);
      email.focus();
      return;
    }

    const host = document.createElement("div");
    controls.append(host);
    async function renderGoogleButton() {
      const { google, requestNonce } =
        /** @type {Window & typeof globalThis & {google?:GoogleIdentity,requestNonce:(signal:AbortSignal)=>Promise<string>}} */ (
          window
        );
      try {
        if (!google) throw new Error("Google sign-in could not load.");
        const nonce = await requestNonce(signal);
        if (signal.aborted) return;
        google.accounts.id.initialize({
          client_id: config.clientId,
          nonce,
          auto_select: false,
          callback: ({ credential }) => {
            void verify(async () => {
              host.replaceChildren();
              try {
                await client.authorizeOwnerLink(
                  provider,
                  {
                    method: "google",
                    google_id_token: credential,
                    nonce_token: nonce,
                  },
                  signal,
                );
                if (signal.aborted) return;
                document.dispatchEvent(new Event(OWNER_GOOGLE_VERIFIED));
                if (await addApprovedMethod(provider, signal)) return;
              } catch (error) {
                if (!signal.aborted) report(error);
              }
              if (!signal.aborted) await renderGoogleButton();
            });
          },
        });
        google.accounts.id.renderButton(host, {
          type: "standard",
          size: "large",
        });
      } catch {
        if (!signal.aborted)
          status.textContent =
            "Google verification could not start. Select the method to add again or use another linked method.";
      }
    }
    void renderGoogleButton();
  }
  /** @param {SignInMethod} provider */
  function requestLink(provider) {
    if (!controller) return;
    confirmation?.abort();
    form.replaceChildren();
    const { signal } = controller;
    const controls = document.createElement("div");
    if (methods.length > 1) {
      const choices = document.createElement("div");
      choices.className = "owner-method-actions";
      for (const method of methods) {
        const choice = document.createElement("button");
        choice.type = "button";
        choice.textContent = METHOD_LABELS[method];
        choice.dataset.approveLink = method;
        choice.onclick = () =>
          selectVerification(provider, method, controls, signal);
        choices.append(choice);
      }
      form.append(choices);
    }
    form.append(controls);
    selectVerification(provider, methods[0], controls, signal);
  }

  actions.google.onclick = () => requestLink("google");
  actions.apple.onclick = () => requestLink("apple");
  actions.password.onclick = () => requestLink("password");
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
  /** @param {string} [message] @param {SignInMethod} [approved] */
  function open(message = "", approved) {
    clear();
    controller = new AbortController();
    const { signal } = controller;
    trigger = document.querySelector('#console-user [data-mpr-user="trigger"]');
    dialog.showModal();
    status.textContent = "Loading linked sign-in methods…";
    void render(signal)
      .then(async () => {
        if (signal.aborted) return;
        if (message) status.textContent = message;
        if (approved && !actions[approved].hidden)
          await addApprovedMethod(approved, signal);
      })
      .catch((error) => {
        if (!signal.aborted) report(error);
      });
  }
  document.addEventListener(OWNER_READY, (event) => {
    const pending = sessionStorage.getItem(APPLE_LINK_APPROVAL_KEY);
    sessionStorage.removeItem(APPLE_LINK_APPROVAL_KEY);
    const returned =
      /** @type {CustomEvent<import('./owner-auth.js').AppleReturn|null>} */ (
        event
      ).detail;
    if (
      returned?.purpose !== "link-confirmation" ||
      pending !== `${ownerID()}:${returned.provider}`
    )
      return;
    if (returned.status === "success") open("", returned.provider);
    else
      open(
        returned.status === "cancelled"
          ? "Apple confirmation was cancelled."
          : "Apple confirmation failed. Try again.",
      );
  });
  return {
    open,
    close() {
      trigger = null;
      clear();
      dialog.close();
    },
  };
}
