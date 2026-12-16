// @ts-check
// Builds provider PATCH bodies from console form values. This module has no
// DOM or network access, so tests can load it directly.

/** Largest accepted Apple key file, in bytes. A .p8 key is about 250 bytes. */
export const KEY_FILE_LIMIT = 8192;
const PRIVATE_KEY =
  /^-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PRIVATE KEY-----$/;
// Android return addresses use a private scheme based on a reversed domain name,
// then a path or a host. TAuth checks the address again when it saves it.
const ANDROID_SCHEME = String.raw`[a-z][a-z0-9+-]*(?:\.[a-z0-9+-]+)+`;
const ANDROID_PATH = String.raw`\/(?:[\w.~!$&'()*+,;=:@/[\]-]|%[0-9A-Fa-f]{2})*`;
const ANDROID_HOST = String.raw`[\w.~!$&'()*+,;=-]+(?::\d*)?`;
const ANDROID_ADDRESS = new RegExp(
  `^${ANDROID_SCHEME}:(?:(?!//)${ANDROID_PATH}|//(?:${ANDROID_HOST})?${ANDROID_PATH}|//${ANDROID_HOST})$`,
);
const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];

/** @typedef {{field:string,message:string,missing:boolean}} FieldProblem */
/** @typedef {{body:Record<string,Record<string,unknown>>|null,problem:FieldProblem|null}} PatchResult */
/** @typedef {{invitationURL:string,keyConfigured:boolean,keySetupURL:string}} StoredDelivery */
/** @typedef {{invitationURL:string,apiKey:string}} DeliveryValues */
/** @typedef {{configured:boolean,clientID:string,nativeClientIDs:string[],androidRedirectURIs:string[],teamID:string,keyID:string,redirectURI:string,keyConfigured:boolean}} StoredApple */
/** @typedef {{clientID:string,nativeClientIDs:string,androidRedirectURIs:string,teamID:string,keyID:string,privateKey:string}} AppleValues */

/** @param {string} field @param {string} message @returns {PatchResult} */
const missing = (field, message) => ({
  body: null,
  problem: { field, message, missing: true },
});
/** @param {string} field @param {string} message @returns {PatchResult} */
const invalid = (field, message) => ({
  body: null,
  problem: { field, message, missing: false },
});

/**
 * Accepts the URLs TAuth accepts. Tenants without local development need an
 * HTTPS URL on a public host name.
 * @param {string} value @param {boolean} local @returns {URL|null}
 */
function absoluteURL(value, local) {
  try {
    const url = new URL(value);
    if (url.hash || url.username || url.password || !url.host) return null;
    if (local) return ["https:", "http:"].includes(url.protocol) ? url : null;
    const literal =
      url.hostname === "localhost" ||
      url.hostname.startsWith("[") ||
      /^[0-9.]+$/.test(url.hostname);
    return url.protocol === "https:" && !literal ? url : null;
  } catch {
    return null;
  }
}

/**
 * Builds the email-delivery change for invitation setup.
 * @param {StoredDelivery} stored @param {DeliveryValues} values @param {string[]} origins @param {boolean} local
 * @returns {PatchResult}
 */
export function deliveryPatch(stored, values, origins, local) {
  const invitationURL = values.invitationURL.trim();
  const apiKey = values.apiKey.trim();
  if (!invitationURL)
    return missing(
      "delivery-invitation-url",
      "Enter the invitation setup URL to save delivery settings.",
    );
  const page = absoluteURL(invitationURL, local);
  if (
    !page ||
    !origins.includes(page.origin) ||
    (page.protocol === "http:" && !LOOPBACK.includes(page.hostname))
  )
    return invalid(
      "delivery-invitation-url",
      origins.length
        ? `Use an HTTPS page on one of this tenant's frontend origins: ${origins.join(", ")}.`
        : "Add a frontend origin in Configuration, then use an HTTPS page on it.",
    );
  if (!apiKey && !stored.keyConfigured)
    return missing(
      "delivery-api-key",
      "Enter the Pingwin API key to save delivery settings.",
    );
  /** @type {Record<string,unknown>} */
  const change = {};
  if (invitationURL !== stored.invitationURL)
    change.password_invitation_url = invitationURL;
  if (apiKey) change.api_key = apiKey;
  return {
    body: Object.keys(change).length ? { email_delivery: change } : null,
    problem: null,
  };
}

/** @param {string} value */
function lines(value) {
  return value
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}

/**
 * Builds the Apple provider change. The first save enables Apple and sends every
 * credential, because TAuth rejects Apple fields on a disabled provider. TAuth
 * derives the Return URL from the customer API origin, so a tenant without that
 * origin cannot save Apple credentials.
 * @param {StoredApple} stored @param {AppleValues} values
 * @returns {PatchResult}
 */
export function applePatch(stored, values) {
  if (!stored.redirectURI)
    return missing(
      "api-base",
      "Set the customer API origin under Application. Apple returns users through it.",
    );
  /** @type {Record<string,string>} */
  const next = {};
  for (const [field, key, label] of /** @type {const} */ ([
    ["apple-client-id", "clientID", "Services ID"],
    ["apple-team-id", "teamID", "Team ID"],
  ])) {
    next[key] = values[key].trim();
    if (!next[key])
      return missing(field, `Enter the ${label} to save Apple credentials.`);
    if (/\s/.test(next[key]))
      return invalid(field, `Enter the ${label} without spaces.`);
  }
  if (!values.privateKey && !stored.keyConfigured)
    return missing(
      "apple-private-key",
      "Choose the .p8 private key file to save Apple credentials.",
    );
  next.keyID = values.keyID.trim();
  if (!next.keyID)
    return missing(
      "apple-key-id",
      "Enter the Key ID that Apple shows for this private key.",
    );
  if (/\s/.test(next.keyID))
    return invalid("apple-key-id", "Enter the Key ID without spaces.");
  const nativeClientIDs = lines(values.nativeClientIDs);
  if (nativeClientIDs.some((id) => /\s/.test(id)))
    return invalid("apple-native-clients", "Enter one App ID per line.");
  if (new Set(nativeClientIDs).size !== nativeClientIDs.length)
    return invalid("apple-native-clients", "List each App ID once.");
  const androidRedirectURIs = lines(values.androidRedirectURIs);
  // TAuth already accepted the stored addresses, so check only the new ones.
  const newAddresses = androidRedirectURIs.filter(
    (address) => !stored.androidRedirectURIs.includes(address),
  );
  if (newAddresses.some((address) => !ANDROID_ADDRESS.test(address)))
    return invalid(
      "apple-android-redirects",
      "Enter one address per line, such as com.example.app:/apple. The scheme needs a period and cannot contain uppercase letters or underscores.",
    );
  if (new Set(androidRedirectURIs).size !== androidRedirectURIs.length)
    return invalid(
      "apple-android-redirects",
      "List each Android return address once.",
    );
  if (!stored.configured)
    return {
      body: {
        apple: {
          enabled: true,
          client_id: next.clientID,
          native_client_ids: nativeClientIDs,
          android_redirect_uris: androidRedirectURIs,
          team_id: next.teamID,
          key_id: next.keyID,
          private_key: values.privateKey,
        },
      },
      problem: null,
    };
  /** @type {Record<string,unknown>} */
  const change = {};
  if (next.clientID !== stored.clientID) change.client_id = next.clientID;
  if (next.teamID !== stored.teamID) change.team_id = next.teamID;
  if (next.keyID !== stored.keyID) change.key_id = next.keyID;
  if (nativeClientIDs.join("\n") !== stored.nativeClientIDs.join("\n"))
    change.native_client_ids = nativeClientIDs;
  if (androidRedirectURIs.join("\n") !== stored.androidRedirectURIs.join("\n"))
    change.android_redirect_uris = androidRedirectURIs;
  if (values.privateKey) change.private_key = values.privateKey;
  return {
    body: Object.keys(change).length ? { apple: change } : null,
    problem: null,
  };
}

/**
 * Reads a chosen key file before its text leaves the page. TAuth validates the
 * key itself; this check catches a wrong file early.
 * @param {string} contents @param {number} size @returns {{key:string,problem:string}}
 */
export function readKeyFile(contents, size) {
  const key = contents.replace(/^\uFEFF/, "").trim();
  return size > KEY_FILE_LIMIT || !PRIVATE_KEY.test(key)
    ? {
        key: "",
        problem:
          "Choose the .p8 private key file that Apple provided for this Key ID.",
      }
    : { key, problem: "" };
}

/** Reads the Key ID from Apple's AuthKey_<KEYID>.p8 file name. @param {string} name */
export function keyIDFromFileName(name) {
  return /^AuthKey_([A-Z0-9]{10})\.p8$/.exec(name)?.[1] || "";
}
