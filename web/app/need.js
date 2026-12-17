// @ts-check
/** @param {HTMLElement} field */
const descriptions = (field) =>
  (field.getAttribute("aria-describedby") || "").split(" ").filter(Boolean);

/** Adds an element to the texts that describe a field. @param {HTMLElement} field @param {string} id */
export function describe(field, id) {
  const ids = descriptions(field);
  if (!ids.includes(id))
    field.setAttribute("aria-describedby", [...ids, id].join(" "));
}

/** Removes an element from the texts that describe a field. @param {HTMLElement} field @param {string} id */
export function undescribe(field, id) {
  const ids = descriptions(field).filter((other) => other !== id);
  if (ids.length) field.setAttribute("aria-describedby", ids.join(" "));
  else field.removeAttribute("aria-describedby");
}

/**
 * Shows one guidance element next to the field that it describes. An empty
 * message hides it.
 * @param {HTMLElement} node @param {HTMLElement|null} field @param {string} message
 */
export function showNeed(node, field, message) {
  const target = message ? field : null;
  document
    .querySelectorAll(`[aria-describedby~="${node.id}"]`)
    .forEach((other) => {
      if (other !== target)
        undescribe(/** @type {HTMLElement} */ (other), node.id);
    });
  if (node.textContent !== message) node.textContent = message;
  node.hidden = !message;
  if (!target) return;
  if (target.nextElementSibling !== node) target.after(node);
  describe(target, node.id);
}
