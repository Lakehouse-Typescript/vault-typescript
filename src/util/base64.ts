/** Position of the first byte that is not valid, the way Go's decoder counts, or -1. */
function problemAt(text: string, padded: boolean): number {
  let i = 0;
  let digits = 0;
  while (i < text.length) {
    const char = text[i]!;
    if (char === "\n" || char === "\r") {
      i++;
      continue;
    }
    if (/[A-Za-z0-9+/]/.test(char)) {
      digits++;
      i++;
      continue;
    }
    if (char !== "=" || !padded) return i;
    const place = digits % 4;
    if (place < 2) return i;
    const pads = text.slice(i).replace(/[\r\n]/g, "");
    if (place === 3) return pads === "=" ? -1 : i + 1;
    if (pads === "==") return -1;
    return pads.startsWith("==") ? i + 2 : pads === "=" ? text.length : i;
  }
  return digits % 4 === 0 || (!padded && digits % 4 > 1) ? -1 : text.length - (digits % 4);
}

/** Decodes base64 with or without the padding at the end, and refuses anything else. */
export function decodeBase64(text: string, padded = true): Buffer {
  const clean = padded && text.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(text);
  const at = clean ? -1 : problemAt(text, padded);
  if (at >= 0) throw new Error(`illegal base64 data at input byte ${at}`);
  return Buffer.from(text, "base64");
}
