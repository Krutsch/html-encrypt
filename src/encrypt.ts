#!/usr/bin/env node

import { readFile, writeFile } from "node:fs/promises";
import { getRandomValues, subtle } from "node:crypto";
import { join } from "node:path";
import { minify } from "html-minifier-terser";
import * as esbuild from "esbuild";
import {
  parse,
  parseFragment,
  serialize,
  type DefaultTreeAdapterTypes,
} from "parse5";
import {
  signMessage,
  hashPassword,
  HexEncoder,
  IV_BITS,
  ENCRYPTION_ALGO,
} from "./crypt.js";
import { prompt } from "./prompt.js";

const removeHead = process.argv.includes("--remove-head");
const noMinify = process.argv.includes("--no-minify") || false;
const ownTemplate = process.argv.includes("--own-template") || false;
const setPasswordOnCLI = process.argv.findIndex((arg) => arg === "-p");

async function encodeWithHashedPassword(
  msg: string,
  hashedPassword: string,
): Promise<string> {
  const encrypted = await encrypt(msg, hashedPassword);
  const hmac = await signMessage(hashedPassword, encrypted);
  return hmac + encrypted;
}

function generateRandomSalt(): string {
  const bytes = getRandomValues(new Uint8Array(16)); // 128 bits = 16 bytes
  return HexEncoder.stringify(bytes);
}

async function encrypt(msg: string, hashedPassword: string): Promise<string> {
  const iv = getRandomValues(new Uint8Array(IV_BITS / 8));

  const key = await subtle.importKey(
    "raw",
    HexEncoder.parse(hashedPassword),
    ENCRYPTION_ALGO,
    false,
    ["encrypt"],
  );

  const encrypted = await subtle.encrypt(
    { name: ENCRYPTION_ALGO, iv },
    key,
    new TextEncoder().encode(msg),
  );

  return (
    HexEncoder.stringify(iv) + HexEncoder.stringify(new Uint8Array(encrypted))
  );
}

try {
  const filePath = process.argv.find(
    (arg) => arg.endsWith(".html") || arg.endsWith(".htm"),
  );

  if (!filePath) {
    console.error("Please specify a valid .html or .htm file.");
    process.exit(1);
  }

  console.warn("This operation will overwrite your specified .html file!");

  const salt = generateRandomSalt();

  const password =
    setPasswordOnCLI === -1
      ? await prompt("Enter your long, unusual password: ", true)
      : process.argv.at(setPasswordOnCLI + 1)!;
  const bodyPath = ownTemplate
    ? await prompt("Enter your optional path for your login template: ")
    : "";

  const body = ownTemplate
    ? await readFile(bodyPath, "utf-8")
    : getDefaultBodyTemplate();

  let htmlContent = await readFile(filePath, "utf-8");
  const encryptedMessage = await encodeWithHashedPassword(
    htmlContent,
    await hashPassword(password, salt),
  );

  let cryptJS = await readFile(
    join(import.meta.dirname, "./crypt.js"),
    "utf-8",
  );

  const document = parse(htmlContent);
  const html = document.childNodes.find(
    (node): node is DefaultTreeAdapterTypes.Element => node.nodeName === "html",
  );
  const head = html?.childNodes.find(
    (node): node is DefaultTreeAdapterTypes.Element => node.nodeName === "head",
  );
  const pageBody = html?.childNodes.find(
    (node): node is DefaultTreeAdapterTypes.Element => node.nodeName === "body",
  );
  if (!html || !head || !pageBody) {
    throw new Error("Could not parse the HTML document.");
  }

  if (removeHead) {
    head.attrs = [];
    head.childNodes = parseFragment(
      '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Geschützte Seite</title>',
    ).childNodes;
    for (const child of head.childNodes) child.parentNode = head;
  }

  pageBody.childNodes = parseFragment(
    `
      <script type="module">
        const esm = ({ raw }, ...vals) =>
          URL.createObjectURL(
            new Blob([String.raw({ raw }, ...vals)], {
              type: "application/javascript",
            }),
          );
        const { handleDecryptionOfPage } = await import("esmPLACEHOLDER");

        const encryptedMsg = "${encryptedMessage}";
        const salt = "${salt}";
        const form = document.querySelector("form");
        const input = form.querySelector("input");
        const card = document.querySelector(".html-encrypt-card");
        const error = document.createElement("p");
        error.className = "html-encrypt-error";
        error.lang = "de";
        error.setAttribute("role", "alert");
        error.id = "html-encrypt-error";
        form.append(error);
        const originalDescription = input.getAttribute("aria-describedby");

        input.addEventListener("input", () => {
          error.textContent = "";
          input.removeAttribute("aria-invalid");
          if (originalDescription === null) input.removeAttribute("aria-describedby");
          else input.setAttribute("aria-describedby", originalDescription);
        });
        form.addEventListener("submit", async (e) => {
          e.preventDefault();
          const submitter = form.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
          if (submitter?.disabled) return;
          if (submitter) submitter.disabled = true;
          try {
            const isSuccessful = await handleDecryptionOfPage(input.value, encryptedMsg, salt);
            if (!isSuccessful) {
              error.textContent = "Das Passwort ist falsch. Bitte versuche es erneut.";
              input.setAttribute("aria-invalid", "true");
              input.setAttribute("aria-describedby", [originalDescription, error.id].filter(Boolean).join(" "));
              card?.classList.remove("shake");
              card?.offsetWidth;
              card?.classList.add("shake");
            }
          } catch {
            error.textContent = "Die Seite konnte nicht entsperrt werden. Bitte versuche es erneut.";
          } finally {
            if (submitter) submitter.disabled = false;
          }
        });
        document.querySelectorAll("[data-html-encrypt-enable]").forEach((control) => {
          control.disabled = false;
          control.removeAttribute("data-html-encrypt-enable");
        });
      </script>
      ${body}
      <noscript lang="de">Zum Entsperren dieser Seite muss JavaScript aktiviert sein.</noscript>
      <link
        rel="preload"
        href="https://cdn.jsdelivr.net/npm/hydro-js"
        as="script"
        crossorigin
      />
    `,
  ).childNodes;
  for (const child of pageBody.childNodes) child.parentNode = pageBody;
  const disableControls = (node: DefaultTreeAdapterTypes.ParentNode) => {
    for (const child of node.childNodes) {
      if (!("tagName" in child)) continue;
      if (
        ["input", "button", "select", "textarea"].includes(child.tagName) &&
        !child.attrs.some((attribute) => attribute.name === "disabled")
      ) {
        child.attrs.push({ name: "disabled", value: "" });
        child.attrs.push({ name: "data-html-encrypt-enable", value: "" });
      }
      disableControls(child);
    }
  };
  disableControls(pageBody);
  document.childNodes = document.childNodes.filter(
    (node) => node.nodeName === "#documentType" || node === html,
  );
  html.childNodes = [head, pageBody];
  htmlContent = serialize(document);

  if (!noMinify) {
    htmlContent = await minify(htmlContent, {
      collapseWhitespace: true,
      removeComments: true,
      minifyJS: true,
      minifyCSS: true,
    });
    htmlContent = htmlContent.replace(/[\r\n]\s+/g, "");
    cryptJS = (await esbuild.transform(cryptJS, { minify: true })).code;
  }

  htmlContent = htmlContent.replace('"esmPLACEHOLDER"', `esm\`${cryptJS}\``);
  await writeFile(filePath, htmlContent);
} catch (error) {
  console.error("An error occurred:", error);
  process.exitCode = 1;
}

function getDefaultBodyTemplate(): string {
  return `<style>
  *,
  ::before,
  ::after {
    box-sizing: border-box;
    border-width: 0;
    border-style: solid;
    border-color: #e5e7eb;
  }
  html {
    line-height: 1.5;
  }
  body {
    margin: 0;
    display: block;
    min-block-size: 100%;
    inline-size: 100%;
    background-color: rgb(17 24 39) !important;
    color: rgb(241 245 249);
    font-family: "Trebuchet MS", "Segoe UI", sans-serif;
    font-size: 1rem;
    line-height: 1.5;
  }
  h1 {
    margin: 0;
    font-size: inherit;
    font-weight: inherit;
  }
  button,
  input {
    margin: 0;
    padding: 0;
    color: inherit;
    font: inherit;
    font-feature-settings: inherit;
    font-variation-settings: inherit;
    letter-spacing: inherit;
    line-height: inherit;
  }
  button {
    text-transform: none;
  }
  @keyframes shake {
    0% {
      transform: translateX(0);
    }
    6.5% {
      transform: translateX(-6px) rotateY(-9deg);
    }
    18.5% {
      transform: translateX(5px) rotateY(7deg);
    }
    31.5% {
      transform: translateX(-3px) rotateY(-5deg);
    }
    43.5% {
      transform: translateX(2px) rotateY(3deg);
    }
    50% {
      transform: translateX(0);
    }
  }
  @media (prefers-reduced-motion: no-preference) {
    .shake {
      animation: shake 2s;
    }
  }
  .html-encrypt-login {
    display: flex;
    inline-size: 100%;
    min-block-size: 100vh;
    min-block-size: 100dvh;
    justify-content: center;
    align-items: safe center;
    padding: 1.25rem;
  }
  .html-encrypt-card {
    box-sizing: border-box;
    inline-size: 100%;
    max-inline-size: 37rem;
    border-radius: 0.25rem;
    background: #1e293b;
    padding: 2.5rem 1.25rem;
    box-shadow: 0 20px 25px -5px rgb(0 0 0 / 0.1),
      0 8px 10px -6px rgb(0 0 0 / 0.1);
  }
  .html-encrypt-title {
    margin: 0 0 0.5rem;
    font-size: 1.875rem;
    line-height: 2.25rem;
    font-weight: 700;
    text-align: center;
  }
  .html-encrypt-label {
    display: grid;
  }
  .html-encrypt-label-text {
    margin-block-start: 1rem;
    margin-block-end: 0.375rem;
    color: #cbd5e1;
  }
  .html-encrypt-input {
    box-sizing: border-box;
    inline-size: 100%;
    appearance: none;
    border: 1px solid #94a3b8;
    border-radius: 0.25rem;
    background: #0f172a;
    padding: 0.625rem 0.75rem;
    color: inherit;
  }
  .html-encrypt-input:focus-visible {
    border-color: #0d9488;
    outline: 2px solid #22d3ee;
    outline-offset: 2px;
  }
  .html-encrypt-button {
    inline-size: 100%;
    margin-block-start: 1rem;
    border: 0;
    border-radius: 0.25rem;
    background: #f1f5f9;
    padding: 0.75rem 0;
    color: #1e293b;
    font-weight: 700;
    cursor: pointer;
  }
  .html-encrypt-button:disabled {
    cursor: wait;
    opacity: 0.7;
  }
  .html-encrypt-button:focus-visible {
    outline: 2px solid #22d3ee;
    outline-offset: 2px;
  }
  .html-encrypt-error:not(:empty) {
    margin-block: 1rem 0;
    color: #fecaca;
  }
  @media screen and (-webkit-min-device-pixel-ratio: 0) {
    input[type="password"],
    input[type="text"] {
      font-size: max(1rem, 1em);
    }
  }
</style>
<main class="html-encrypt-login" lang="de">
  <div class="html-encrypt-card">
    <h1 class="html-encrypt-title">Geschützte Seite</h1>
    <form method="post">
      <label class="html-encrypt-label" for="html-encrypt-password"
        ><span class="html-encrypt-label-text">Passwort</span>
        <input
          id="html-encrypt-password"
          type="password"
          name="password"
          autocomplete="current-password"
          required
          autofocus
          class="html-encrypt-input"
        />
      </label>
      <button
        type="submit"
        class="html-encrypt-button"
      >
        Login
      </button>
    </form>
  </div>
</main>`;
}
