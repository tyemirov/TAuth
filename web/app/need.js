// @ts-check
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
      if (other === target) return;
      const others = (other.getAttribute("aria-describedby") || "")
        .split(" ")
        .filter((id) => id !== node.id);
      if (others.length)
        other.setAttribute("aria-describedby", others.join(" "));
      else other.removeAttribute("aria-describedby");
    });
  if (node.textContent !== message) node.textContent = message;
  node.hidden = !message;
  if (!target) return;
  if (target.nextElementSibling !== node) target.after(node);
  const described = (target.getAttribute("aria-describedby") || "")
    .split(" ")
    .filter(Boolean);
  if (!described.includes(node.id))
    target.setAttribute("aria-describedby", [...described, node.id].join(" "));
}
