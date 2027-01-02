// @ts-check
/** @typedef {{id:string,app_id:string,name:string,environment:string,version:number,state:"draft"|"active"|"suspended",active_revision:number|null}} Tenant */
/** @typedef {{minimum_length:number,require_character_mix:boolean}} PasswordPolicy */
/** @typedef {"google"|"apple"|"password"} SignInMethod */
/** @typedef {Partial<Record<SignInMethod, boolean>>} SignInPolicy */
/** @typedef {{google_web_client_id:string,frontend_origins:string[],api_base_url:string,local_development:boolean,session_ttl:string,refresh_ttl:string,password_policy:PasswordPolicy,allowed_users:string[]|null} & Record<`${SignInMethod}_sign_in`,boolean>} ConfigurationInput */
/** @typedef {ConfigurationInput & {revision:number,providers:string[],session_cookie_name:string,refresh_cookie_name:string,sign_in_policy:SignInPolicy,provisioned:boolean}} Configuration */
export const SIGN_IN_METHODS = /** @type {const} */ ([
  "google",
  "apple",
  "password",
]);
export const PATHS = Object.freeze({
  owner: "/api/management/owner-account",
  accounts: "/api/management/accounts",
  tenants: "/api/management/tenants",
  apps: "/api/management/apps",
  bootstrap: "/.well-known/tauth-console",
});
export const OWNER_AUTH_PATHS = Object.freeze({
  appleStart: "/auth/apple/start",
  appleAuthorizations: "/auth/account/apple/authorizations",
  linkAuthorizations: "/auth/account/link-authorizations",
  appleLinks: "/auth/account/apple/links",
  passwordConfirmations: "/auth/account/password/confirmations",
  account: "/auth/account",
});
export class RequestError extends Error {
  /** @param {number} status @param {string} code @param {string} message */
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
/** @param {unknown} value @returns {Record<string,unknown>} */
function object(value) {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Invalid service response");
  return /** @type {Record<string,unknown>} */ (value);
}
/** @param {unknown} value @returns {string} */
function text(value) {
  if (typeof value !== "string") throw new Error("Invalid service text");
  return value;
}
/** @param {unknown} value @returns {number} */
function integer(value) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1)
    throw new Error("Invalid service revision");
  return value;
}
/** @param {unknown} value @returns {string[]} */
function texts(value) {
  if (!Array.isArray(value)) throw new Error("Invalid service list");
  return value.map(text);
}
/** @typedef {{tenantId:"tauth-console",clientId:string,appleEnabled:boolean,passwordEnabled:boolean,passwordSignupEnabled:boolean}} ConsoleBootstrap */
/** @param {unknown} value @param {string} origin @returns {ConsoleBootstrap} */
export function consoleBootstrap(value, origin) {
  const config = object(value);
  if (config.tenant_id !== "tauth-console" || config.console_origin !== origin)
    throw new Error("Console origin does not match bootstrap");
  if (
    typeof config.apple_enabled !== "boolean" ||
    typeof config.password_enabled !== "boolean" ||
    typeof config.password_signup_enabled !== "boolean" ||
    (config.password_signup_enabled && !config.password_enabled)
  )
    throw new Error("Invalid console sign-in capabilities");
  return {
    tenantId: "tauth-console",
    clientId: text(config.google_web_client_id),
    appleEnabled: config.apple_enabled,
    passwordEnabled: config.password_enabled,
    passwordSignupEnabled: config.password_signup_enabled,
  };
}
/** @param {unknown} value */
export function ownerAccount(value) {
  const account = object(value);
  if (typeof account.administrator !== "boolean")
    throw new Error("Invalid administrator setting");
  if (account.state !== "active") throw new Error("Owner account is inactive");
  return {
    id: text(account.id),
    displayName: text(account.display_name),
    email: text(account.contact_email),
    administrator: account.administrator,
  };
}
/** @param {unknown} value @returns {Tenant} */
export function tenant(value) {
  const v = object(value);
  const state = text(v.state);
  if (!["draft", "active", "suspended"].includes(state))
    throw new Error("Invalid tenant state");
  return {
    id: text(v.id),
    app_id: text(v.app_id),
    name: text(v.name),
    environment: text(v.environment),
    version: integer(v.version),
    state: /** @type {Tenant["state"]} */ (state),
    active_revision:
      v.active_revision === null ? null : integer(v.active_revision),
  };
}
/** @param {unknown} value @returns {Configuration} */
export function configuration(value) {
  const v = object(value);
  if (typeof v.local_development !== "boolean")
    throw new Error("Invalid local development setting");
  const providers = texts(v.providers);
  const rawPolicy = object(v.sign_in_policy);
  const policy = /** @type {SignInPolicy} */ ({});
  for (const [name, setting] of Object.entries(rawPolicy)) {
    const method = /** @type {SignInMethod} */ (name);
    if (!SIGN_IN_METHODS.includes(method) || typeof setting !== "boolean")
      throw new Error("Invalid sign-in policy");
    policy[method] = setting;
  }
  return {
    google_web_client_id: text(v.google_web_client_id),
    frontend_origins: texts(v.frontend_origins),
    api_base_url: text(v.api_base_url),
    local_development: v.local_development,
    session_ttl: text(v.session_ttl),
    refresh_ttl: text(v.refresh_ttl),
    password_policy: passwordPolicy(v.password_policy),
    allowed_users: v.allowed_users === null ? null : texts(v.allowed_users),
    revision: integer(v.revision),
    providers,
    sign_in_policy: policy,
    google_sign_in: providers.includes("google"),
    apple_sign_in: providers.includes("apple"),
    password_sign_in: providers.includes("password"),
    session_cookie_name: text(v.session_cookie_name),
    refresh_cookie_name: text(v.refresh_cookie_name),
    provisioned: v.provisioning !== undefined,
  };
}
/** @param {unknown} value @returns {PasswordPolicy} */
function passwordPolicy(value) {
  const policy = object(value);
  if (
    typeof policy.minimum_length !== "number" ||
    !Number.isInteger(policy.minimum_length) ||
    policy.minimum_length < 0 ||
    policy.minimum_length > 1024 ||
    typeof policy.require_character_mix !== "boolean"
  )
    throw new Error("Invalid password policy");
  return {
    minimum_length: policy.minimum_length,
    require_character_mix: policy.require_character_mix,
  };
}
/** @param {Configuration} value @returns {ConfigurationInput} */
export function editable(value) {
  return {
    google_web_client_id: value.google_web_client_id,
    frontend_origins: value.frontend_origins,
    api_base_url: value.api_base_url,
    local_development: value.local_development,
    session_ttl: value.session_ttl,
    refresh_ttl: value.refresh_ttl,
    password_policy: { ...value.password_policy },
    allowed_users: value.allowed_users,
    google_sign_in: value.google_sign_in,
    apple_sign_in: value.apple_sign_in,
    password_sign_in: value.password_sign_in,
  };
}
/** @param {unknown} value */
export function providerSettings(value) {
  const view = object(value);
  const googleWeb = object(view.google_web);
  const apple = object(view.apple);
  const password = object(view.password);
  const delivery = object(view.email_delivery);
  if (
    typeof googleWeb.client_secret_configured !== "boolean" ||
    typeof apple.enabled !== "boolean" ||
    typeof apple.key_configured !== "boolean" ||
    typeof password.recovery_enabled !== "boolean" ||
    typeof password.account_management_enabled !== "boolean" ||
    typeof delivery.key_configured !== "boolean" ||
    !Array.isArray(view.google_native_clients)
  )
    throw new Error("Invalid provider settings");
  return {
    revision: integer(view.revision),
    nativeGoogleConfigured: view.google_native_clients.length > 0,
    googleRedirectConfigured: googleWeb.client_secret_configured,
    apple: {
      configured: apple.enabled,
      clientID: text(apple.client_id),
      nativeClientIDs: texts(apple.native_client_ids),
      androidRedirectURIs: texts(apple.android_redirect_uris),
      teamID: text(apple.team_id),
      keyID: text(apple.key_id),
      redirectURI: text(apple.redirect_uri),
      keyConfigured: apple.key_configured,
    },
    delivery: {
      recoveryEnabled: password.recovery_enabled,
      accountManagementEnabled: password.account_management_enabled,
      resetURL: text(delivery.password_reset_url),
      invitationURL:
        delivery.password_invitation_url === undefined
          ? ""
          : text(delivery.password_invitation_url),
      keyConfigured: delivery.key_configured,
      keySetupURL:
        delivery.key_setup_url === undefined
          ? ""
          : text(delivery.key_setup_url),
    },
  };
}
/** @param {string} id */
export function tenantPath(id) {
  return `${PATHS.tenants}/${encodeURIComponent(id)}`;
}
export class Client {
  /** @param {string} origin */
  constructor(origin) {
    const u = new URL(origin);
    const loopbackHTTP =
      u.protocol === "http:" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    if (u.origin !== origin || (u.protocol !== "https:" && !loopbackHTTP))
      throw new Error(
        "The console requires HTTPS or a loopback HTTP API origin",
      );
    this.origin = origin;
  }
  /** @param {string} method @param {string} path @param {AbortSignal} signal @param {unknown} [body] @param {string} [etag] @param {string} [key] */
  async send(method, path, signal, body, etag, key) {
    /** @type {Record<string,string>} */ const headers = {};
    if (method !== "GET") {
      headers["X-TAuth-CSRF"] = "1";
      headers["Content-Type"] = "application/json";
    }
    if (etag) headers["If-Match"] = etag;
    if (key) headers["Idempotency-Key"] = key;
    return fetch(this.origin + path, {
      method,
      headers,
      credentials: "include",
      cache: "no-store",
      signal,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }
  /** @param {string} method @param {string} path @param {AbortSignal} signal @param {unknown} [body] @param {string} [etag] @param {string} [key] */
  async request(method, path, signal, body, etag, key) {
    const response = await this.send(method, path, signal, body, etag, key);
    const value = object(await response.json());
    if (!response.ok)
      throw new RequestError(
        response.status,
        text(value.code),
        text(value.message),
      );
    return { value, etag: response.headers.get("ETag") || "" };
  }
  /** @template T @param {string} path @param {(v:unknown)=>T} parse @param {AbortSignal} signal @returns {Promise<T[]>} */
  async collection(path, parse, signal) {
    let cursor = "";
    const seen = new Set();
    /** @type {T[]} */ const items = [];
    do {
      const { value } = await this.request(
        "GET",
        `${path}?limit=100&cursor=${encodeURIComponent(cursor)}`,
        signal,
      );
      if (!Array.isArray(value.items)) throw new Error("Invalid collection");
      items.push(...value.items.map(parse));
      cursor = text(value.next_cursor);
      if (cursor && seen.has(cursor))
        throw new Error("Invalid collection cursor");
      seen.add(cursor);
    } while (cursor);
    return items;
  }
  /** @param {string} id @param {AbortSignal} signal */
  async invitations(id, signal) {
    const { value } = await this.request("GET", invitationsPath(id), signal);
    return invitationList(value);
  }
  /** @param {string} id @param {AbortSignal} signal */
  async applicationInvitationPolicy(id, signal) {
    const { value, etag } = await this.request(
      "GET",
      applicationInvitationsPath(id),
      signal,
    );
    return invitationPolicy(value, etag);
  }
  /** @param {string} id @param {string} etag @param {InvitationPolicyAction} action @param {string} key @param {AbortSignal} signal */
  async changeApplicationInvitationPolicy(id, etag, action, key, signal) {
    const response = await this.request(
      "POST",
      applicationInvitationsPath(id),
      signal,
      { action },
      etag,
      key,
    );
    return invitationPolicy(response.value, response.etag, action);
  }
  /** @param {string} id @param {string} email @param {string} key @param {AbortSignal} signal */
  async invite(id, email, key, signal) {
    const { value } = await this.request(
      "POST",
      invitationsPath(id),
      signal,
      { email },
      undefined,
      key,
    );
    return invitation(value);
  }
  /** @param {AbortSignal} signal */
  async bootstrap(signal) {
    const { value } = await this.request("GET", PATHS.bootstrap, signal);
    return consoleBootstrap(value, location.origin);
  }
  /** @param {AbortSignal} signal @returns {Promise<SignInMethod[]>} */
  async ownerSignInMethods(signal) {
    const value = await this.authRequest(
      "GET",
      OWNER_AUTH_PATHS.account,
      signal,
      "Your sign-in methods could not load.",
    );
    const methods = texts(value.sign_in_methods);
    if (
      !methods.every((method) =>
        SIGN_IN_METHODS.some((item) => item === method),
      )
    )
      throw new Error("Invalid owner sign-in methods");
    return /** @type {SignInMethod[]} */ (methods);
  }
  /** @param {SignInMethod} provider @param {{method:"google", google_id_token:string, nonce_token:string}|{method:"password", email:string, password:string}} proof @param {AbortSignal} signal */
  async authorizeOwnerLink(provider, proof, signal) {
    await this.authRequest(
      "POST",
      OWNER_AUTH_PATHS.linkAuthorizations,
      signal,
      "Confirmation failed. Use a sign-in method already linked to this owner account.",
      { provider, ...proof },
    );
  }
  /** @param {"link"|"confirmation"|"link-confirmation"} purpose @param {string} returnTo @param {AbortSignal} signal @param {{reauthentication_id?:string, provider?:SignInMethod}} [options] */
  async authorizeApple(purpose, returnTo, signal, options = {}) {
    const value = await this.authRequest(
      "POST",
      OWNER_AUTH_PATHS.appleAuthorizations,
      signal,
      "Apple sign-in could not start.",
      {
        purpose,
        return_to: returnTo,
        ...options,
      },
    );
    const url = new URL(text(value.authorization_url));
    if (
      url.origin !== "https://appleid.apple.com" ||
      url.pathname !== "/auth/authorize" ||
      url.username ||
      url.password ||
      url.hash
    )
      throw new Error("Invalid Apple sign-in destination");
    return url.href;
  }
  /** @param {string} id @param {AbortSignal} signal */
  async linkApple(id, signal) {
    await this.authRequest(
      "POST",
      OWNER_AUTH_PATHS.appleLinks,
      signal,
      "Apple sign-in could not be linked. If it belongs to another owner account, use a different Apple account.",
      { link_id: id },
    );
  }
  /** @param {string} id @param {string} email @param {string} password @param {AbortSignal} signal */
  async confirmPassword(id, email, password, signal) {
    await this.authRequest(
      "POST",
      OWNER_AUTH_PATHS.passwordConfirmations,
      signal,
      "Confirmation failed. Check the email and password linked to your owner account.",
      { reauthentication_id: id, email, password },
    );
  }
  /** @param {string} method @param {string} path @param {AbortSignal} signal @param {string} message @param {unknown} [body] */
  async authRequest(method, path, signal, message, body) {
    const response = await this.send(method, path, signal, body);
    if (!response.ok)
      throw new RequestError(
        response.status,
        "console.owner_authentication_failed",
        response.status === 429
          ? "Too many attempts. Wait and try again."
          : message,
      );
    return response.status === 204 ? null : object(await response.json());
  }
  /** @param {AbortSignal} signal */
  async enroll(signal) {
    const { value } = await this.request("PUT", PATHS.owner, signal);
    return ownerAccount(value);
  }
  /** @param {AbortSignal} signal */
  async readOwnerAccount(signal) {
    const { value } = await this.request("GET", PATHS.owner, signal);
    return ownerAccount(value);
  }
  /** @param {string} id @param {AbortSignal} signal */
  async selected(id, signal) {
    const [resource, config] = await Promise.all([
      this.request("GET", tenantPath(id), signal),
      this.request("GET", tenantPath(id) + "/configuration", signal),
    ]);
    if (!resource.etag || !config.etag)
      throw new Error("Revision precondition is unavailable");
    return {
      tenant: tenant(resource.value),
      config: configuration(config.value),
      tenantETag: resource.etag,
      configETag: config.etag,
    };
  }
}
/** @param {number} revision @returns {string} */
export function configurationETag(revision) {
  return `"configuration-${revision}"`;
}
/** @returns {Promise<Client>} */
export async function loadClient() {
  const response = await fetch(new URL("./runtime.json", import.meta.url), {
    cache: "no-store",
  });
  if (!response.ok) throw new Error("Runtime configuration is unavailable");
  const v = object(await response.json());
  return new Client(text(v.api_origin));
}

/** @typedef {{tenant_id:string,revision:number,api_base_url:string,frontend_origins:string[],google_web_client_id:string,script_url:string,session_cookie_name:string,session_ttl:string,browser_html:string,backend_configuration:Record<string,string>,auth_routes:string[],setup_check_available:boolean}} IntegrationView */
/** @param {unknown} value @returns {IntegrationView} */
export function integrationView(value) {
  const v = object(value);
  const backend = object(v.backend_configuration);
  if (typeof v.setup_check_available !== "boolean")
    throw new Error("Setup check availability is missing");
  return {
    tenant_id: text(v.tenant_id),
    revision: integer(v.revision),
    api_base_url: text(v.api_base_url),
    frontend_origins: texts(v.frontend_origins),
    google_web_client_id: text(v.google_web_client_id),
    script_url: text(v.script_url),
    session_cookie_name: text(v.session_cookie_name),
    session_ttl: text(v.session_ttl),
    browser_html: text(v.browser_html),
    backend_configuration: Object.fromEntries(
      Object.entries(backend).map(([key, value]) => [key, text(value)]),
    ),
    auth_routes: texts(v.auth_routes),
    setup_check_available: v.setup_check_available,
  };
}
/** @param {unknown} value */
export function reauthentication(value) {
  const v = object(value);
  const expires = text(v.expires_at);
  if (
    !Number.isFinite(Date.parse(expires)) ||
    v.operation !== "session-key-export"
  )
    throw new Error("Invalid authentication transaction");
  return {
    id: text(v.id),
    nonce: text(v.nonce),
    expires_at: expires,
    revision: integer(v.revision),
  };
}
/** @param {unknown} value */
export function exportedKey(value) {
  const v = object(value);
  text(v.id);
  integer(v.revision);
  const key = text(v.session_key_base64);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(key))
    throw new Error("Invalid exported key");
  return key;
}
/** @typedef {{id:string,revision:number,state:string,created_at:string,evidence:{path:string,status:number,code:string}[]}} SetupCheck */
/** @param {unknown} value @returns {SetupCheck} */
export function setupCheck(value) {
  const v = object(value);
  const state = text(v.state),
    created = text(v.created_at);
  if (
    !["succeeded", "failed"].includes(state) ||
    !Number.isFinite(Date.parse(created)) ||
    !Array.isArray(v.evidence)
  )
    throw new Error("Invalid setup result");
  return {
    id: text(v.id),
    revision: integer(v.revision),
    state,
    created_at: created,
    evidence: v.evidence.map((item) => {
      const e = object(item);
      if (
        typeof e.status !== "number" ||
        !Number.isSafeInteger(e.status) ||
        e.status < 0 ||
        e.status > 599
      )
        throw new Error("Invalid probe status");
      return { path: text(e.path), status: e.status, code: text(e.code) };
    }),
  };
}

/** @typedef {{id:string,name:string,version:number}} App */
/** @param {unknown} value @returns {App} */
export function app(value) {
  const v = object(value);
  return { id: text(v.id), name: text(v.name), version: integer(v.version) };
}

/** @typedef {"enable"|"disable"|"rotate"|"revoke"} InvitationPolicyAction */
/** @typedef {{enabled:boolean,credential_configured:boolean,version:number,etag:string}} InvitationPolicy */
/** @param {string} id */
function applicationInvitationsPath(id) {
  return tenantPath(id) + "/application-invitations";
}

/** @param {Record<string,unknown>} value @param {string} etag @param {InvitationPolicyAction} [action]
 * @returns {InvitationPolicy & {credential?:string}} */
function invitationPolicy(value, etag, action) {
  if (
    !etag ||
    typeof value.enabled !== "boolean" ||
    typeof value.credential_configured !== "boolean"
  )
    throw new Error("Invalid application invitation policy");
  const policy = {
    enabled: value.enabled,
    credential_configured: value.credential_configured,
    version: integer(value.version),
    etag,
  };
  if (value.credential === undefined) return policy;
  if (
    action !== "rotate" ||
    !policy.credential_configured ||
    typeof value.credential !== "string" ||
    !/^tauthi_[0-9a-f]{64}$/.test(value.credential)
  )
    throw new Error("Invalid application invitation credential");
  return { ...policy, credential: value.credential };
}

/** @typedef {{id:string,email:string,created_at:string,expires_at:string,accepted_at?:string,expired?:boolean,delivery_status:"registered"|"sending"|"queued"|"sent"|"failed"|"uncertain",notification_id?:string,delivery_attempt_id?:string}} Invitation */
export const INVITATION_STATUSES = Object.freeze({
  registered: "Registered · email pending",
  sending: "Sending",
  queued: "Queued",
  sent: "Sent",
  failed: "Delivery failed",
  uncertain: "Delivery uncertain",
  accepted: "Accepted",
  expired: "Expired",
});
/** @param {unknown} value @returns {string} */
function timestamp(value) {
  const result = text(value);
  if (!Number.isFinite(Date.parse(result)))
    throw new Error("Invalid invitation timestamp");
  return result;
}
/** @param {unknown} value @returns {Invitation} */
export function invitation(value) {
  const item = object(value);
  const status = text(item.delivery_status);
  if (
    ![
      "registered",
      "sending",
      "queued",
      "sent",
      "failed",
      "uncertain",
    ].includes(status)
  )
    throw new Error("Invalid invitation delivery status");
  const result = /** @type {Invitation} */ ({
    id: text(item.id),
    email: text(item.email),
    created_at: timestamp(item.created_at),
    expires_at: timestamp(item.expires_at),
    delivery_status: status,
  });
  if (item.accepted_at !== undefined)
    result.accepted_at = timestamp(item.accepted_at);
  if (item.notification_id !== undefined)
    result.notification_id = text(item.notification_id);
  if (item.delivery_attempt_id !== undefined)
    result.delivery_attempt_id = text(item.delivery_attempt_id);
  if (item.expired !== undefined) {
    if (typeof item.expired !== "boolean")
      throw new Error("Invalid invitation expiration");
    result.expired = item.expired;
  }
  return result;
}
/** Invitation setup steps in the order the console shows them. */
export const INVITATION_REQUIREMENTS = /** @type {const} */ ([
  "password_disabled",
  "email_delivery_required",
  "invitation_url_required",
  "configuration_inactive",
]);
/** @typedef {typeof INVITATION_REQUIREMENTS[number]} InvitationRequirement */
/** @typedef {{enabled:boolean,items:Invitation[],requirements:InvitationRequirement[]}} InvitationList */
/** @param {unknown} value @returns {InvitationList} */
export function invitationList(value) {
  const result = object(value);
  if (
    typeof result.enabled !== "boolean" ||
    !Array.isArray(result.items) ||
    !Array.isArray(result.requirements)
  )
    throw new Error("Invalid invitation list");
  const requirements = result.requirements.map((requirement) => {
    if (!INVITATION_REQUIREMENTS.includes(requirement))
      throw new Error("Invalid invitation setup requirement");
    return /** @type {InvitationRequirement} */ (requirement);
  });
  if (!result.enabled && !requirements.length)
    throw new Error("Invalid invitation setup requirement");
  return {
    enabled: result.enabled,
    items: result.items.map(invitation),
    requirements,
  };
}
/** @param {Invitation} item @param {number} now @returns {keyof typeof INVITATION_STATUSES} */
export function invitationStatus(item, now) {
  if (item.accepted_at) return "accepted";
  if (item.expired || Date.parse(item.expires_at) <= now) return "expired";
  return item.delivery_status;
}
/** @param {string} id */
export function invitationsPath(id) {
  return tenantPath(id) + "/invitations";
}
