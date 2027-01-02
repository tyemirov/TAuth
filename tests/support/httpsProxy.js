// @ts-check
"use strict";

const { execFileSync } = require("node:child_process");
const fs = require("node:fs/promises");
const http = require("node:http");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");

/**
 * Starts the HTTPS proxy that TAuth needs in front of its plain listener.
 * Browsers must accept its self-signed certificate.
 * @param {number} servicePort
 * @returns {Promise<{origin:string,close:()=>Promise<void>}>}
 */
async function startHTTPSProxy(servicePort) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "tauth-https-proxy-"));
  const keyPath = path.join(directory, "key.pem");
  const certificatePath = path.join(directory, "certificate.pem");
  let server;
  try {
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
      "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", keyPath, "-out", certificatePath,
    ], { stdio: "pipe" });
    const credentials = { key: await fs.readFile(keyPath), cert: await fs.readFile(certificatePath) };
    server = https.createServer(credentials, (request, response) => {
      const upstream = http.request({
        host: "127.0.0.1", port: servicePort, method: request.method, path: request.url,
        headers: { ...request.headers, "x-forwarded-proto": "https" },
      }, (answer) => {
        response.writeHead(answer.statusCode || 502, answer.headers);
        answer.pipe(response);
      });
      upstream.on("error", () => response.destroy());
      request.pipe(upstream);
    });
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
  const listening = server;
  await new Promise((resolve) => listening.listen(0, "127.0.0.1", () => resolve(undefined)));
  const address = listening.address();
  if (!address || typeof address !== "object") throw new Error("The HTTPS proxy has no port");
  return {
    origin: `https://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve, reject) => {
      listening.close((error) => error ? reject(error) : resolve());
      listening.closeAllConnections();
    }),
  };
}

module.exports = { startHTTPSProxy };
