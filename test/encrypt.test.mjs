import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { webcrypto } from "node:crypto";
import { prompt } from "../dist/prompt.js";

const CLI = resolve("dist/encrypt.js");
const PASSWORD = "a-long-test-password";

function runCli(args, input) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    input,
  });
}

async function withTempDirectory(callback) {
  const directory = await mkdtemp(join(tmpdir(), "html-encrypt-test-"));

  try {
    return await callback(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function getEncryptedData(html) {
  const encryptedMessage = html.match(
    /const\s+encryptedMsg\s*=\s*"([0-9a-f]+)"/,
  )?.[1];
  const salt = html.match(/const\s+salt\s*=\s*"([0-9a-f]+)"/)?.[1];

  assert.ok(encryptedMessage, "generated page contains encrypted message");
  assert.ok(salt, "generated page contains salt");

  return { encryptedMessage, salt };
}

test("encrypts .htm files and generated page decrypts with correct password", async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, "private.htm");
    const plaintext =
      '<!doctype html><html><head><style>body{background:#123}</style></head><body data-theme="night"><p>private content</p></body></html>';
    await writeFile(filePath, plaintext);

    const result = runCli([filePath, "-p", PASSWORD, "--no-minify"]);

    assert.equal(result.status, 0, result.stderr);
    const encryptedPage = await readFile(filePath, "utf8");
    assert.doesNotMatch(encryptedPage, /private content/);
    assert.match(encryptedPage, /body\{background:#123\}/);
    assert.match(encryptedPage, /data-theme="night"/);
    assert.doesNotMatch(encryptedPage, /cdn\.twind\.style/);
    assert.match(
      encryptedPage,
      /@media screen and \(-webkit-min-device-pixel-ratio: 0\)/,
    );
    assert.match(encryptedPage, /font-size: max\(1rem, 1em\)/);

    const { encryptedMessage, salt } = getEncryptedData(encryptedPage);
    if (!globalThis.crypto) {
      globalThis.crypto = webcrypto;
    }

    const { handleDecryptionOfPage } = await import("../dist/crypt.js");
    const originalDocument = globalThis.document;
    let decryptedPage = "";
    globalThis.document = {
      close() {},
      write(value) {
        decryptedPage = value;
      },
    };

    try {
      assert.equal(
        await handleDecryptionOfPage(PASSWORD, encryptedMessage, salt),
        true,
      );
      assert.equal(decryptedPage, plaintext);
    } finally {
      if (originalDocument === undefined) {
        delete globalThis.document;
      } else {
        globalThis.document = originalDocument;
      }
    }
  });
});

test("encrypts HTML with uppercase, omitted, or misleading body tags", async () => {
  const documents = [
    '<!doctype html><html><head><title>Test</title></head><BODY data-theme="night"><p>private content</p></BODY></html>',
    "<!doctype html><title>Test</title><p>private content</p>",
    '<!doctype html><html><head><script>const text = "<body>decoy</body>";</script></head><body><p>private content</p></body></html>',
  ];

  for (const plaintext of documents) {
    await withTempDirectory(async (directory) => {
      const filePath = join(directory, "private.html");
      await writeFile(filePath, plaintext);
      const result = runCli([filePath, "-p", PASSWORD, "--no-minify"]);
      assert.equal(result.status, 0, result.stderr);
      const encryptedPage = await readFile(filePath, "utf8");
      assert.doesNotMatch(encryptedPage, /private content/);
      getEncryptedData(encryptedPage);
    });
  }
});

test("keeps controls disabled until the decryption handler is ready", async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, "private.html");
    const templatePath = join(directory, "login.html");
    const plaintext =
      "<!doctype html><html><body>private content</body></html>";
    await writeFile(
      templatePath,
      '<form><input type="password"><button>Login</button><button disabled>Other</button></form>',
    );

    for (const customTemplate of [false, true]) {
      for (const noMinify of [false, true]) {
        await writeFile(filePath, plaintext);
        const args = [filePath, "-p", PASSWORD];
        if (noMinify) args.push("--no-minify");
        if (customTemplate) args.push("--own-template");
        const result = runCli(
          args,
          customTemplate ? `${templatePath}\n` : undefined,
        );
        assert.equal(result.status, 0, result.stderr);
        const encryptedPage = await readFile(filePath, "utf8");
        assert.match(
          encryptedPage,
          /<input[^>]*type="password"[^>]*disabled[^>]*data-html-encrypt-enable/,
        );
        assert.match(
          encryptedPage,
          /<button[^>]*disabled[^>]*data-html-encrypt-enable/,
        );
        assert.match(encryptedPage, /<noscript/);
        if (noMinify) assert.match(encryptedPage, /role", "alert"/);
        if (customTemplate)
          assert.match(
            encryptedPage,
            /<button disabled(?:="")?>Other<\/button>/,
          );
      }
    }
  });
});

test("preserves the head by default and removes it when requested", async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, "private.html");
    const plaintext =
      "<!doctype html><html><HEAD><title>Public title</title></HEAD><body>private content</body></html>";
    for (const removeHead of [false, true]) {
      await writeFile(filePath, plaintext);
      const args = [filePath, "-p", PASSWORD, "--no-minify"];
      if (removeHead) args.push("--remove-head");
      const result = runCli(args);
      assert.equal(result.status, 0, result.stderr);
      const encryptedPage = await readFile(filePath, "utf8");
      assert.equal(encryptedPage.includes("Public title"), !removeHead);
      if (removeHead) {
        assert.match(encryptedPage, /<meta charset="utf-8">/);
        assert.match(encryptedPage, /<title>Geschützte Seite<\/title>/);
      }
      assert.doesNotMatch(encryptedPage, /private content/);
    }
  });
});

test("returns a nonzero exit code when the input cannot be read", () => {
  const result = runCli([
    "/nonexistent-html-encrypt-input.html",
    "-p",
    PASSWORD,
  ]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /An error occurred/);
});

test("masks interactive password prompt input", async () => {
  class FakeInput extends EventEmitter {
    isTTY = true;
    rawModes = [];

    setRawMode(mode) {
      this.rawModes.push(mode);
    }

    resume() {}

    pause() {}
  }

  const input = new FakeInput();
  const output = {
    chunks: [],
    write(chunk) {
      this.chunks.push(String(chunk));
      return true;
    },
  };

  const answerPromise = prompt("Password: ", true, input, output);
  input.emit("data", "s3cr");
  input.emit("data", "\u007f3t\n");

  assert.equal(await answerPromise, "s3c3t");
  assert.deepEqual(input.rawModes, [true, false]);
  assert.equal(output.chunks.join(""), "Password: \n");
});

test("rejects an incorrect password without rendering plaintext", async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, "private.html");
    await writeFile(
      filePath,
      "<!doctype html><html><body><p>private content</p></body></html>",
    );

    const result = runCli([filePath, "-p", PASSWORD, "--no-minify"]);
    assert.equal(result.status, 0, result.stderr);

    const { encryptedMessage, salt } = getEncryptedData(
      await readFile(filePath, "utf8"),
    );
    if (!globalThis.crypto) {
      globalThis.crypto = webcrypto;
    }

    const { handleDecryptionOfPage } = await import("../dist/crypt.js");
    const originalDocument = globalThis.document;
    let rendered = false;
    globalThis.document = {
      close() {},
      write() {
        rendered = true;
      },
    };

    try {
      assert.equal(
        await handleDecryptionOfPage("wrong-password", encryptedMessage, salt),
        false,
      );
      assert.equal(rendered, false);
    } finally {
      if (originalDocument === undefined) {
        delete globalThis.document;
      } else {
        globalThis.document = originalDocument;
      }
    }
  });
});

test("rejects tampered ciphertext without rendering plaintext", async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, "private.html");
    await writeFile(
      filePath,
      "<!doctype html><html><body><p>private content</p></body></html>",
    );

    const result = runCli([filePath, "-p", PASSWORD, "--no-minify"]);
    assert.equal(result.status, 0, result.stderr);

    const { encryptedMessage, salt } = getEncryptedData(
      await readFile(filePath, "utf8"),
    );
    const tamperedMessage = `${encryptedMessage.slice(0, -1)}${
      encryptedMessage.endsWith("0") ? "1" : "0"
    }`;
    if (!globalThis.crypto) {
      globalThis.crypto = webcrypto;
    }

    const { handleDecryptionOfPage } = await import("../dist/crypt.js");
    const originalDocument = globalThis.document;
    let rendered = false;
    globalThis.document = {
      close() {},
      write() {
        rendered = true;
      },
    };

    try {
      assert.equal(
        await handleDecryptionOfPage(PASSWORD, tamperedMessage, salt),
        false,
      );
      assert.equal(rendered, false);
    } finally {
      if (originalDocument === undefined) {
        delete globalThis.document;
      } else {
        globalThis.document = originalDocument;
      }
    }
  });
});

test("rejects unsupported input extensions", async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, "private.txt");
    await writeFile(filePath, "private content");

    const result = runCli([filePath, "-p", PASSWORD]);

    assert.equal(result.status, 1);
    assert.match(result.stderr, /\.html or \.htm/);
  });
});
