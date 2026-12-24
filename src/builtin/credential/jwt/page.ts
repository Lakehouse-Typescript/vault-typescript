import type { Response } from "../../../logical/types.ts";

/** A text inside of a script. "<" could end the script, so it is written as an escape. */
const literal = (value: string): string => JSON.stringify(value).replace(/[<>&\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
const escapeHtml = (value: string): string => value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

function page(status: number, title: string, text: string, script = ""): Response {
  const body = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#1f2329;background:#fff}@media(prefers-color-scheme:dark){body{color:#e6e8eb;background:#17191c}}</style>
</head>
<body>
<h1>${escapeHtml(title)}</h1>
<p>${escapeHtml(text)}</p>
${script}</body>
</html>
`;
  return { raw: { status, contentType: "text/html", body } };
}

export function errorPage(title: string, text: string): Response {
  return page(400, title, text);
}

/** Tells the window that opened this one that the provider has answered. The code itself stays on the server. */
export function donePage(mountPath: string, state: string): Response {
  const message = `window.opener.postMessage({ source: "oidc-callback", path: ${literal(mountPath)}, code: "no_code", state: ${literal(state)} }, window.origin);`;
  return page(200, "Signed in", "You can close this window now.", `<script>\nif (window.opener) ${message}\n</script>\n`);
}
