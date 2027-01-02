// @ts-check
// Decides what a console control needs before it can be used. The console
// disables the control or holds the save and shows this text, so an owner does
// not meet a rejected request. TAuth still validates every write. This module
// has no DOM or network access, so tests can load it directly.

/** A field to complete, and what it needs. @typedef {{field:string,message:string}} Need */
/** @typedef {import('./client.js').ConfigurationInput} ConfigurationInput */
/** @typedef {import('./client.js').SignInMethod} SignInMethod */
/** Saved provider settings that Configuration edits depend on. @typedef {{appleConfigured:boolean,appleNeedsOrigin:boolean,nativeGoogleConfigured:boolean,googleRedirectConfigured:boolean,invitationURL:string,resetURL:string}} ProviderFacts */

const LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]"];
const ORIGIN_LIMIT = 20;
const NAME_BYTES = 120;
const ENVIRONMENT_BYTES = 40;
const GOOGLE_CLIENT = /^[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/;
const EMAIL =
  /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;
const UNIT_SECONDS = { h: 3600, m: 60, s: 1, ms: 1e-3, us: 1e-6, ns: 1e-9 };

export const API_ORIGIN_NEEDED =
  "Enter the Customer API origin under Application first. Apple returns users through it.";
export const FRONTEND_ORIGIN_NEEDED =
  "Enter a frontend origin under Application first. Invitation and password reset pages must use a tenant frontend origin.";
const LAST_METHOD =
  "Keep one sign-in method on. To stop all sign-ins, use Pause authentication.";

/** @param {string} value */
const bytes = (value) => new TextEncoder().encode(value).length;

/** Reads a duration such as 15m or 1h30m. @param {string} value @returns {number} Seconds, or NaN. */
export function durationSeconds(value) {
  const parts = value.match(/\d+(?:\.\d+)?(?:ms|us|ns|[hms])/g);
  if (!parts || parts.join("") !== value) return NaN;
  return parts.reduce(
    (total, part) =>
      total + parseFloat(part) * UNIT_SECONDS[part.replace(/[\d.]/g, "")],
    0,
  );
}

/**
 * Drops the trailing slash and letter case that a pasted address can carry.
 * Any other text stays as the owner typed it.
 * @param {string} value
 */
export function cleanOrigin(value) {
  const entered = value.trim();
  try {
    const url = new URL(entered);
    return /^https?:$/.test(url.protocol) &&
      !url.username &&
      !url.password &&
      url.pathname === "/" &&
      !url.search &&
      !url.hash
      ? url.origin
      : entered;
  } catch {
    return entered;
  }
}

/** @param {string} value @param {boolean} local @returns {string} What the origin needs, or an empty string. */
export function originNeed(value, local) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return "Enter a complete origin, such as https://app.example.com.";
  }
  if (!/^https?:$/.test(url.protocol))
    return "Enter an HTTPS origin, such as https://app.example.com.";
  if (LOCAL_HOSTS.includes(url.hostname) && !local)
    return "Turn on local development to use a localhost origin.";
  if (url.origin !== value)
    return "Enter the origin only, such as https://app.example.com, without a path.";
  return LOCAL_HOSTS.includes(url.hostname) ||
    (url.protocol === "https:" &&
      url.hostname.includes(".") &&
      !url.hostname.endsWith(".") &&
      !/^[0-9.]+$/.test(url.hostname))
    ? ""
    : "Use an HTTPS origin with a public host name, such as https://app.example.com.";
}

/** @param {string} value */
const localOrigin = (value) => {
  try {
    return LOCAL_HOSTS.includes(new URL(value).hostname);
  } catch {
    return false;
  }
};

/**
 * What the allowed users list needs, or an empty string. An owner cannot clear
 * the list by accident, because an empty list stops every sign-in.
 * @param {string[]|null} emails @param {string[]|null} stored
 */
export function allowedUsersNeed(emails, stored) {
  if (!emails) return "";
  if (!emails.length)
    return stored && !stored.length
      ? ""
      : "Enter at least one email. To stop all sign-ins, use Pause authentication.";
  const invalid = emails.find(
    (email) => !EMAIL.test(email) && !stored?.includes(email),
  );
  return invalid
    ? `Enter one complete email address per line, such as name@example.com. Correct ${invalid}.`
    : "";
}

/** Who can sign in under this list. @param {string[]|null} emails */
export function allowedUsersSummary(emails) {
  if (!emails) return "All emails can sign in.";
  if (!emails.length) return "No one can sign in.";
  return emails.length === 1
    ? "Only 1 listed email can sign in."
    : `Only ${emails.length} listed emails can sign in.`;
}

/** Why local development cannot turn off yet. @param {ConfigurationInput} values */
export function localDevelopmentNeed(values) {
  return values.local_development &&
    [...values.frontend_origins, values.api_base_url].some(localOrigin)
    ? "Replace the localhost origins before you turn this off."
    : "";
}

/**
 * Returns the first field that keeps the Configuration form from saving.
 * @param {ConfigurationInput} values @param {ConfigurationInput} stored @param {ProviderFacts} facts
 * @param {boolean} github Whether GitHub sign-in is on.
 * @returns {Need|null}
 */
export function configurationNeed(values, stored, facts, github) {
  const local = values.local_development;
  // TAuth already accepted the stored origins, so check only the new ones.
  const accepted = local === stored.local_development;
  /** @param {string} origin @param {string[]} saved */
  const check = (origin, saved) =>
    accepted && saved.includes(origin) ? "" : originNeed(origin, local);
  for (const origin of values.frontend_origins) {
    const message = check(origin, stored.frontend_origins);
    if (message) return { field: "frontend-origins", message };
  }
  if (values.frontend_origins.length > ORIGIN_LIMIT)
    return {
      field: "frontend-origins",
      message: `Enter at most ${ORIGIN_LIMIT} origins.`,
    };
  if (values.api_base_url) {
    const message = check(values.api_base_url, [stored.api_base_url]);
    if (message) return { field: "api-base", message };
    if (!values.api_base_url.startsWith("https://"))
      return {
        field: "api-base",
        message: "Use an HTTPS origin. TAuth requires HTTPS for the customer API.",
      };
  } else if (stored.api_base_url && facts.appleNeedsOrigin)
    return {
      field: "api-base",
      message:
        "Apple sign-in returns through this origin, so it cannot be empty.",
    };
  // TAuth drops the stored redirect when the Google client changes.
  if (
    values.api_base_url !== stored.api_base_url &&
    values.google_web_client_id === stored.google_web_client_id &&
    facts.googleRedirectConfigured &&
    !values.api_base_url
  )
    return {
      field: "api-base",
      message: "Google sign-in returns through this origin, so it cannot be empty.",
    };
  for (const [url, page, label] of [
    [facts.invitationURL, "invitation", "setup page URL"],
    [facts.resetURL, "password reset", "password reset URL"],
  ]) {
    if (!url) continue;
    const origin = new URL(url).origin;
    if (
      stored.frontend_origins.includes(origin) &&
      !values.frontend_origins.includes(origin)
    )
      return {
        field: "frontend-origins",
        message: `Keep ${origin}. The ${page} page is on it. To remove it, change the ${label} under Invitations first.`,
      };
  }
  if (
    values.google_sign_in &&
    !values.google_web_client_id &&
    !facts.nativeGoogleConfigured &&
    !values.apple_sign_in &&
    !values.password_sign_in &&
    !github
  )
    return {
      field: "google-client",
      message:
        "Google is the only sign-in method that is on. Turn on another method before you remove its client ID.",
    };
  const minimum = values.password_policy.minimum_length;
  if (!Number.isInteger(minimum) || minimum < 0 || minimum > 1024)
    return {
      field: "password-minimum-length",
      message: "Enter a whole number up to 1024, or leave the minimum blank.",
    };
  const allowed = allowedUsersNeed(values.allowed_users, stored.allowed_users);
  if (allowed) return { field: "allowed-users", message: allowed };
  const session = durationSeconds(values.session_ttl);
  if (!(session >= 60 && session <= 3600))
    return { field: "session-ttl", message: "Enter 1 to 60 minutes." };
  const refresh = durationSeconds(values.refresh_ttl);
  if (!(refresh <= 2160 * 3600))
    return { field: "refresh-ttl", message: "Enter up to 2160 hours." };
  if (refresh < session)
    return {
      field: "refresh-ttl",
      message: "Enter a time that is not shorter than the session lifetime.",
    };
  return null;
}

/**
 * Explains each sign-in switch that cannot change now. An empty text means that
 * the owner can use the switch.
 * @param {ConfigurationInput} values @param {{google:boolean,apple:boolean,github:boolean}} available
 * @param {string} appleSetup What Apple needs before it can be turned on.
 * @returns {Record<SignInMethod,string>}
 */
export function switchNeeds(values, available, appleSetup) {
  const on =
    Number(values.google_sign_in) +
    Number(values.apple_sign_in) +
    Number(values.password_sign_in) +
    Number(available.github);
  /** @param {boolean} enabled */
  const last = (enabled) => (enabled && on === 1 ? LAST_METHOD : "");
  return {
    google:
      available.google || values.google_sign_in
        ? last(values.google_sign_in)
        : "Enter the Google web client ID first.",
    apple:
      available.apple || values.apple_sign_in
        ? last(values.apple_sign_in)
        : appleSetup,
    password: last(values.password_sign_in),
  };
}

/** @param {string} name @returns {string} */
export function nameNeed(name) {
  if (!name) return "Enter a name.";
  return bytes(name) > NAME_BYTES ? "Enter a shorter name." : "";
}

/**
 * Returns the first field that a new tenant still needs.
 * @param {{name:string,environment:string,origin:string,googleClientID:string}} values @returns {Need|null}
 */
export function tenantNeed(values) {
  const name = nameNeed(values.name);
  if (name) return { field: "new-name", message: name };
  if (bytes(values.environment) > ENVIRONMENT_BYTES)
    return {
      field: "new-environment",
      message: "Enter a shorter environment.",
    };
  if (!values.origin)
    return { field: "new-origin", message: "Enter the application origin." };
  const origin = originNeed(values.origin, true);
  if (origin) return { field: "new-origin", message: origin };
  return values.googleClientID.length <= 256 &&
    GOOGLE_CLIENT.test(values.googleClientID)
    ? null
    : {
        field: "new-google-client",
        message:
          "Enter the Google OAuth client ID. It ends with .apps.googleusercontent.com.",
      };
}

/**
 * Explains why an invitation cannot be sent to this address now.
 * @param {string} email @param {boolean} valid Whether the browser accepts the address.
 * @param {import('./client.js').Invitation[]} items @param {number} now @returns {string}
 */
export function recipientNeed(email, valid, items, now) {
  const address = email.trim().toLowerCase();
  if (!address) return "Enter the recipient's email address.";
  if (!valid)
    return "Enter a complete email address, such as name@example.com.";
  // TAuth replaces a manual attempt that failed before it reached the mail
  // service. Only the application backend can replace its own attempt.
  return items.some(
    (item) =>
      item.email.toLowerCase() === address &&
      !item.accepted_at &&
      !item.expired &&
      Date.parse(item.expires_at) > now &&
      !(
        item.delivery_status === "failed" &&
        !item.notification_id &&
        !item.delivery_attempt_id
      ),
  )
    ? "This person already has an invitation."
    : "";
}
