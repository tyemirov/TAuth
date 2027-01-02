// @ts-check
/** @typedef {import('./client.js').Invitation} Invitation */
/** @typedef {import('./client.js').InvitationList & {loaded:boolean,email:string,loading:boolean,sending:boolean,message:string,error:string}} InvitationState */
/** @typedef {{read:(id:string,signal:AbortSignal)=>Promise<import('./client.js').InvitationList>,create:(id:string,email:string,key:string,signal:AbortSignal)=>Promise<Invitation>,render:(state:InvitationState)=>void,onUnauthorized:()=>void,newKey:()=>string,now:()=>number}} Dependencies */
const emptyState = () => ({
  enabled: false,
  loaded: false,
  items: [],
  requirements: [],
  email: "",
  loading: false,
  sending: false,
  message: "",
  error: "",
});

/** Owns invitation requests for one selected tenant and owner session. */
export class Invitations {
  /** @param {Dependencies} dependencies */
  constructor(dependencies) {
    this.dependencies = dependencies;
    this.state = /** @type {InvitationState} */ (emptyState());
    this.id = "";
    this.visible = false;
    this.generation = 0;
    this.controller = new AbortController();
    this.parentSignal = /** @type {AbortSignal|null} */ (null);
    this.keys = /** @type {Map<string,string>} */ (new Map());
    this.handleAbort = () => this.clear();
  }
  publish() {
    this.dependencies.render(this.state);
  }
  clear() {
    this.parentSignal?.removeEventListener("abort", this.handleAbort);
    this.parentSignal = null;
    this.controller.abort();
    this.controller = new AbortController();
    this.generation++;
    this.id = "";
    this.keys.clear();
    this.state = emptyState();
    this.publish();
  }
  /** @param {string} id @param {AbortSignal} signal */
  async select(id, signal) {
    if (id === this.id && signal === this.parentSignal) return;
    this.clear();
    if (signal.aborted) return;
    this.id = id;
    this.parentSignal = signal;
    signal.addEventListener("abort", this.handleAbort, { once: true });
    if (this.visible) await this.refresh();
  }
  /** @param {boolean} visible */
  async setVisible(visible) {
    this.visible = visible;
    if (visible) await this.refresh();
  }
  /** @param {string} email */
  setEmail(email) {
    this.state = { ...this.state, email };
  }
  /** @param {unknown} error */
  failure(error) {
    if (
      error &&
      typeof error === "object" &&
      "status" in error &&
      error.status === 401
    ) {
      this.clear();
      this.dependencies.onUnauthorized();
      return;
    }
    const code =
      error && typeof error === "object" && "code" in error ? error.code : "";
    this.state = {
      ...this.state,
      error:
        code === "management.invitation_conflict"
          ? "An account or pending invitation already exists for this email address."
          : code === "management.invitations_not_enabled"
            ? "Invitations are not set up. Complete the remaining setup steps."
            : error instanceof Error
              ? error.message
              : "The invitation request failed.",
    };
  }
  async refresh() {
    if (!this.id || !this.visible || this.state.loading || this.state.sending)
      return;
    const generation = this.generation;
    this.state = { ...this.state, loading: true };
    this.publish();
    try {
      const result = await this.dependencies.read(
        this.id,
        this.controller.signal,
      );
      if (generation !== this.generation) return;
      const now = this.dependencies.now();
      for (const recipient of this.keys.keys()) {
        const newest = result.items.find(
          (item) => item.email.toLowerCase() === recipient,
        );
        if (newest && (newest.expired || Date.parse(newest.expires_at) <= now))
          this.keys.delete(recipient);
      }
      this.state = {
        ...this.state,
        ...result,
        loaded: true,
        error: "",
      };
    } catch (error) {
      if (generation !== this.generation) return;
      this.failure(error);
    } finally {
      if (generation === this.generation) {
        this.state = { ...this.state, loading: false };
        this.publish();
      }
    }
  }
  async send() {
    const email = this.state.email.trim();
    if (
      !this.id ||
      !this.state.enabled ||
      this.state.sending ||
      this.state.loading ||
      !email
    )
      return;
    const generation = this.generation;
    const recipient = email.toLowerCase();
    if (!this.keys.has(recipient))
      this.keys.set(recipient, this.dependencies.newKey());
    const key = this.keys.get(recipient);
    this.state = { ...this.state, sending: true, message: "", error: "" };
    this.publish();
    try {
      const item = await this.dependencies.create(
        this.id,
        email,
        key,
        this.controller.signal,
      );
      if (generation !== this.generation) return;
      this.keys.delete(recipient);
      this.state = {
        ...this.state,
        email: "",
        items: [
          item,
          ...this.state.items.filter((value) => value.id !== item.id),
        ],
        message: "Invitation created.",
      };
    } catch (error) {
      if (generation !== this.generation) return;
      this.failure(error);
    } finally {
      if (generation === this.generation) {
        this.state = { ...this.state, sending: false };
        this.publish();
      }
    }
  }
}
