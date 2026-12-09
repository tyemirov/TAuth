// @ts-check
// Builds provider PATCH bodies from console form values. This module has no
// DOM or network access, so tests can load it directly.

/** Largest accepted Apple key file, in bytes. A .p8 key is about 250 bytes. */
export const KEY_FILE_LIMIT = 8192;
const PRIVATE_KEY =
  /^-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PRIVATE KEY-----$/;
const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];

/** @typedef {{field:string,message:string,missing:boolean}} FieldProblem */
/** @typedef {{body:Record<string,Record<string,unknown>>|null,problem:FieldProblem|null}} PatchResult */
/** @typedef {{invitationURL:string,serverAddress:string,keyConfigured:boolean,connectionTimeout:number,operationTimeout:number}} StoredDelivery */
/** @typedef {{invitationURL:string,serverAddress:string,apiKey:string,connectionTimeout:string,operationTimeout:string}} DeliveryValues */
/** @typedef {{configured:boolean,clientID:string,nativeClientIDs:string[],teamID:string,keyID:string,redirectURI:string,keyConfigured:boolean}} StoredApple */
/** @typedef {{clientID:string,nativeClientIDs:string,teamID:string,keyID:string,redirectURI:string,privateKey:string}} AppleValues */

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

/** @param {string} value */
function seconds(value) {
  return /^[0-9]+$/.test(value) &&
    Number(value) > 0 &&
    Number.isSafeInteger(Number(value))
    ? Number(value)
    : NaN;
}

/**
 * Builds the email-delivery change for invitation setup.
 * @param {StoredDelivery} stored @param {DeliveryValues} values @param {string[]} origins @param {boolean} local
 * @returns {PatchResult}
 */
export function deliveryPatch(stored, values, origins, local) {
  const invitationURL = values.invitationURL.trim();
  const serverAddress = values.serverAddress.trim();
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
  if (!serverAddress)
    return missing(
      "delivery-server-address",
      "Enter the Pingwin server address to save delivery settings.",
    );
  if (/\s/.test(serverAddress))
    return invalid(
      "delivery-server-address",
      "Enter the Pingwin server address as host:port, without spaces.",
    );
  const addressChanged = serverAddress !== stored.serverAddress.trim();
  if (!apiKey && (!stored.keyConfigured || addressChanged))
    return missing(
      "delivery-api-key",
      addressChanged && stored.keyConfigured
        ? "Enter the Pingwin API key for the new server address."
        : "Enter the Pingwin API key to save delivery settings.",
    );
  const timeouts = [
    ["delivery-connection-timeout", values.connectionTimeout.trim()],
    ["delivery-operation-timeout", values.operationTimeout.trim()],
  ];
  for (const [field, value] of timeouts) {
    if (!value)
      return missing(field, "Enter both timeouts to save delivery settings.");
    if (Number.isNaN(seconds(value)))
      return invalid(
        field,
        "Enter a whole number of seconds greater than zero.",
      );
  }
  const connection = seconds(timeouts[0][1]);
  const operation = seconds(timeouts[1][1]);
  /** @type {Record<string,unknown>} */
  const change = {};
  if (invitationURL !== stored.invitationURL)
    change.password_invitation_url = invitationURL;
  if (addressChanged) change.server_address = serverAddress;
  if (apiKey) change.api_key = apiKey;
  if (connection !== stored.connectionTimeout)
    change.connection_timeout_seconds = connection;
  if (operation !== stored.operationTimeout)
    change.operation_timeout_seconds = operation;
  return {
    body: Object.keys(change).length ? { email_delivery: change } : null,
    problem: null,
  };
}

/** @param {string} value */
function appIDs(value) {
  return value
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}

/**
 * Builds the Apple provider change. The first save enables Apple and sends every
 * credential, because TAuth rejects Apple fields on a disabled provider.
 * @param {StoredApple} stored @param {AppleValues} values @param {boolean} local
 * @returns {PatchResult}
 */
export function applePatch(stored, values, local) {
  const fields = /** @type {const} */ ([
    ["apple-client-id", "clientID", "Services ID"],
    ["apple-team-id", "teamID", "Team ID"],
    ["apple-key-id", "keyID", "Key ID"],
    ["apple-redirect-uri", "redirectURI", "Return URL"],
  ]);
  /** @type {Record<string,string>} */
  const next = {};
  for (const [field, key, label] of fields) {
    next[key] = values[key].trim();
    if (!next[key])
      return missing(field, `Enter the ${label} to save Apple credentials.`);
    if (key !== "redirectURI" && /\s/.test(next[key]))
      return invalid(field, `Enter the ${label} without spaces.`);
  }
  if (!absoluteURL(next.redirectURI, local))
    return invalid(
      "apple-redirect-uri",
      "Enter the HTTPS Return URL on a public host that is registered for the Services ID.",
    );
  const nativeClientIDs = appIDs(values.nativeClientIDs);
  if (nativeClientIDs.some((id) => /\s/.test(id)))
    return invalid("apple-native-clients", "Enter one App ID per line.");
  if (new Set(nativeClientIDs).size !== nativeClientIDs.length)
    return invalid("apple-native-clients", "List each App ID once.");
  if (!values.privateKey && !stored.keyConfigured)
    return missing(
      "apple-private-key",
      "Choose the .p8 private key file to save Apple credentials.",
    );
  if (!stored.configured)
    return {
      body: {
        apple: {
          enabled: true,
          client_id: next.clientID,
          native_client_ids: nativeClientIDs,
          team_id: next.teamID,
          key_id: next.keyID,
          redirect_uri: next.redirectURI,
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
  if (next.redirectURI !== stored.redirectURI)
    change.redirect_uri = next.redirectURI;
  if (nativeClientIDs.join("\n") !== stored.nativeClientIDs.join("\n"))
    change.native_client_ids = nativeClientIDs;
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
