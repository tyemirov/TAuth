// @ts-check
const googleScript = `
  window.google = {
    accounts: {
      id: {
        initialize(config) {
          this.config = config;
        },
        renderButton(host, options) {
          const button = document.createElement("button");
          button.type = "button";
          button.id = "fixture-google-login";
          button.textContent = "G";
          button.setAttribute("aria-label", "Continue with Google");
          button.style.cssText = "width:100%;padding:0;min-width:0;height:30px";
          button.onclick = () => {
            options.click_listener?.();
            const claims = {
              aud: this.config.client_id,
              iss: "https://accounts.google.com",
              sub: window.fixtureSubject || "owner",
              email: window.fixtureEmail || (window.fixtureSubject ? "other@example.com" : "vtyemirov@gmail.com"),
              email_verified: true,
              iat: Math.floor(Date.now() / 1000),
              name: "Browser owner",
              nonce: this.config.nonce,
            };
            const payload = btoa(JSON.stringify(claims))
              .replaceAll("=", "")
              .replaceAll("+", "-")
              .replaceAll("/", "_");
            this.config.callback({
              state: options.state,
              credential: "eyJhbGciOiJSUzI1NiJ9." + payload + ".fixture-signature",
            });
          };
          host.replaceChildren(button);
        },
        prompt() {},
        cancel() {},
        disableAutoSelect() {},
      },
    },
  };
`;
module.exports = { googleScript };
