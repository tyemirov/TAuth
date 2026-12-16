// @ts-check
import { loadClient } from "/app/client.js";
import { loadAccountControls, ownerAuthOptions } from "/app/owner-auth.js";
import { initializePalette } from "/app/palette.js";

const header = /** @type {HTMLElement} */ (
  document.getElementById("site-header")
);
const footer = /** @type {HTMLElement} */ (
  document.getElementById("site-footer")
);
const notice = /** @type {HTMLElement} */ (
  document.getElementById("site-notice")
);

/** @param {unknown} error */
function showError(error) {
  notice.textContent =
    error instanceof Error ? error.message : "TAuth could not load.";
  notice.hidden = false;
}

/** Shows the console owner's sign-in methods before the header renders. */
async function configureSignIn() {
  const client = await loadClient();
  const bootstrap = await client.bootstrap(new AbortController().signal);
  header.dataset.emailEnrollment = bootstrap.passwordSignupEnabled
    ? "open"
    : "closed";
  header.setAttribute(
    "auth-config",
    JSON.stringify(ownerAuthOptions(client.origin, bootstrap)),
  );
}

initializePalette(footer, showError);
try {
  await configureSignIn();
} catch (error) {
  header.querySelector("mpr-user")?.remove();
  showError(error);
}
try {
  await loadAccountControls();
} catch (error) {
  showError(error);
}
