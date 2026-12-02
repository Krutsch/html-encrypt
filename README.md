# html-encrypt

A zero-config tool to encrypt HTML files.
This is a heavy modified clone of [staticrypt](https://github.com/robinmoisson/staticrypt).

<p align="center">
  <img src="./login.png" alt="Password prompt for a protected page">
      <br>
  <a class="text-center" href="https://html-encrypt-demo.netlify.app">Live Example</a>
<p>

## Installation

```bash
npm i html-encrypt
```

## Execute

```bash
npx html-encrypt <path/index.html>
```

Note: running the command will modify the file.
Both `.html` and `.htm` files are supported.

## Options

- You will be asked to enter the Password

  <p align="center">
    <img src="./brute-force.png" alt="Chart comparing estimated password cracking times by length and character set">
    <br>
    <a class="text-center" href="https://www.hivesystems.com/blog/examining-the-lastpass-breach-through-our-password-table">Please consider using a safe password</a>
  <p>

- Additionally, you can bring in your own template. Create a .html file and reference it when asked in the CLI.

  ```html
  <form method="post">
    <label for="password">Password</label>
    <input
      type="password"
      name="password"
      id="password"
      autocomplete="current-password"
      required
    />
    <button type="submit">Login</button>
  </form>
  ```

- You can also set the password with -p <long-password>

  ```bash
  npx html-encrypt --remove-head <path/index.html> -p <long-password>
  ```

- You can also add --remove-head in order to remove the content of the head for the output file. This might be needed for some SPAs.

  By default, the original head remains visible and its scripts can run before unlocking. Use this option when the head contains content that should not be public. The original HTML and body attributes also remain visible in either mode, so do not put secrets in them.

  ```bash
  npx html-encrypt --remove-head <path/index.html>
  ```

- You can also add --no-minify in order to not use html-minifier-terser and esbuild.

  ```bash
  npx html-encrypt --no-minify <path/index.html>
  ```

- You can also skip the optional template path with --own-template. Or combine it with a secure -p in a Pipeline.
  ```bash
  npx html-encrypt --own-template <path/index.html>
  ```
