// @ts-check
/** @typedef {import("./client.js").InvitationPolicy} Policy */
/** @typedef {import("./client.js").InvitationPolicyAction} Action */
/** @typedef {Pick<import("./client.js").Client, "applicationInvitationPolicy"|"changeApplicationInvitationPolicy">} PolicyClient */
/** @typedef {{policy:Policy|null,busy:boolean,message:string}} PolicyState */
/** @typedef {{render:(state:PolicyState)=>void,reveal:(secret:string)=>void,onUnauthorized:()=>void,newKey:()=>string}} Dependencies */

/** The credential goes directly to a temporary field, never to rendered policy state. */
export class ApplicationInvitations {
  /** @param {Dependencies} dependencies */
  constructor(dependencies) {
    this.dependencies = dependencies;
    this.client = /** @type {PolicyClient|null} */ (null);
    this.parent = /** @type {AbortSignal|null} */ (null);
    this.controller = new AbortController();
    this.id = "";
    this.visible = false;
    this.busy = false;
    this.reading = false;
    this.turn = 0;
    this.etag = "";
    this.policy = /** @type {Policy|null} */ (null);
    this.handleAbort = () => this.clear();
  }
  /** @param {string} [message] */
  publish(message = "") {
    this.dependencies.render({
      policy: this.policy,
      busy: this.busy || (this.reading && !this.policy),
      message,
    });
  }
  reset() {
    this.controller.abort();
    this.controller = new AbortController();
    this.busy = false;
    this.reading = false;
    this.turn++;
    this.etag = "";
    this.policy = null;
    this.dependencies.reveal("");
    this.publish();
  }
  clear() {
    this.parent?.removeEventListener("abort", this.handleAbort);
    this.parent = null;
    this.client = null;
    this.id = "";
    this.reset();
  }
  /** @param {string} id @param {AbortSignal} signal @param {PolicyClient} client */
  async select(id, signal, client) {
    if (id === this.id && signal === this.parent) return;
    this.clear();
    if (signal.aborted) return;
    this.id = id;
    this.client = client;
    this.parent = signal;
    signal.addEventListener("abort", this.handleAbort, { once: true });
    await this.refresh();
  }
  /** @param {boolean} visible */
  async setVisible(visible) {
    if (this.visible === visible) return;
    this.visible = visible;
    if (visible) await this.refresh();
    else this.reset();
  }
  /** @param {unknown} error */
  unauthorized(error) {
    if (
      error &&
      typeof error === "object" &&
      "status" in error &&
      error.status === 401
    ) {
      this.clear();
      this.dependencies.onUnauthorized();
      return true;
    }
    return false;
  }
  /**
   * Reads without disabling loaded controls. An owner change supersedes the read.
   * @param {string} [message]
   */
  async refresh(message = "") {
    if (!this.client || !this.visible || this.busy || this.reading) return;
    const { signal } = this.controller;
    const turn = ++this.turn;
    this.reading = true;
    if (!this.policy) this.publish("Loading application invitations…");
    try {
      const policy = await this.client.applicationInvitationPolicy(
        this.id,
        signal,
      );
      if (signal.aborted || turn !== this.turn) return;
      this.reading = false;
      const changed = this.etag !== policy.etag;
      const render = changed || !this.policy || message !== "";
      if (changed) this.dependencies.reveal("");
      this.policy = policy;
      this.etag = policy.etag;
      // An unchanged background read keeps the last warning on screen.
      if (render) this.publish(message);
    } catch (error) {
      if (signal.aborted || turn !== this.turn || this.unauthorized(error))
        return;
      this.reading = false;
      this.policy = null;
      // A failed read says nothing about the credential, which TAuth shows once.
      this.publish(
        "Could not read application invitations. TAuth will check again.",
      );
    }
  }
  /** @param {Action} action */
  async change(action) {
    if (!this.client || !this.policy || !this.visible || this.busy) return;
    const { signal } = this.controller;
    this.turn++;
    this.reading = false;
    this.busy = true;
    if (action === "rotate" || action === "revoke")
      this.dependencies.reveal("");
    this.publish("Updating application invitations…");
    try {
      const { credential, ...policy } =
        await this.client.changeApplicationInvitationPolicy(
          this.id,
          this.policy.etag,
          action,
          this.dependencies.newKey(),
          signal,
        );
      if (signal.aborted) return;
      this.policy = policy;
      this.etag = policy.etag;
      this.busy = false;
      this.publish(
        action === "rotate" && !credential
          ? "TAuth already issued this credential. Rotate it to obtain a replacement."
          : "Changes apply immediately.",
      );
      if (credential) this.dependencies.reveal(credential);
    } catch (error) {
      if (signal.aborted || this.unauthorized(error)) return;
      this.busy = false;
      // A response can be lost after commit. Never rotate or revoke on retry.
      await this.refresh(
        error &&
          typeof error === "object" &&
          "status" in error &&
          error.status === 412
          ? "The policy changed. Review the current settings before trying again."
          : "TAuth could not confirm the change. Check the current settings before trying again.",
      );
    }
  }
}
