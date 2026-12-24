import { randomBytes } from "node:crypto";

/** Product in GF(2^8) with the AES polynomial. No tables and no branches on secret data. */
function multiply(a: number, b: number): number {
  let product = 0;
  let x = a;
  for (let bit = 0; bit < 8; bit++) {
    product ^= x & -((b >> bit) & 1);
    x = ((x << 1) ^ (0x11b & -((x >> 7) & 1))) & 0x1ff;
  }
  return product & 0xff;
}

/** a^254, which is the inverse of every element but zero. */
function inverse(a: number): number {
  let result = a;
  for (let i = 0; i < 6; i++) result = multiply(multiply(result, result), a);
  return multiply(result, result);
}

/** Splits a secret so that any `threshold` of the `parts` bring it back. The last byte of a share is its x value. */
export function splitSecret(secret: Uint8Array, parts: number, threshold: number): Buffer[] {
  if (parts < threshold) throw new Error("parts cannot be less than threshold");
  if (parts > 255) throw new Error("parts cannot exceed 255");
  if (threshold < 2) throw new Error("threshold must be at least 2");
  if (secret.length === 0) throw new Error("cannot split an empty secret");
  const xs = shuffledCoordinates().slice(0, parts);
  const shares = xs.map((x) => {
    const share = Buffer.alloc(secret.length + 1);
    share[secret.length] = x;
    return share;
  });
  for (let i = 0; i < secret.length; i++) {
    const coefficients = randomBytes(threshold - 1);
    for (const share of shares) {
      const x = share[secret.length]!;
      let value = 0;
      for (let c = coefficients.length - 1; c >= 0; c--) value = multiply(value, x) ^ coefficients[c]!;
      share[i] = multiply(value, x) ^ secret[i]!;
    }
    coefficients.fill(0);
  }
  return shares;
}

/** Brings a secret back. Wrong or too few shares give a wrong result, so the caller has to check it. */
export function combineShares(shares: readonly Uint8Array[]): Buffer {
  if (shares.length < 2) throw new Error("less than two parts cannot be used to reconstruct the secret");
  const size = shares[0]!.length;
  if (size < 2) throw new Error("parts must be at least two bytes");
  if (shares.some((s) => s.length !== size)) throw new Error("all parts must be the same length");
  const xs = shares.map((s) => s[size - 1]!);
  if (new Set(xs).size !== xs.length) throw new Error("duplicate part detected");
  const weights = xs.map((x, i) => {
    let top = 1;
    let bottom = 1;
    xs.forEach((other, j) => {
      if (i === j) return;
      top = multiply(top, other);
      bottom = multiply(bottom, x ^ other);
    });
    return multiply(top, inverse(bottom));
  });
  const secret = Buffer.alloc(size - 1);
  for (let i = 0; i < secret.length; i++) {
    let value = 0;
    for (let s = 0; s < shares.length; s++) value ^= multiply(shares[s]![i]!, weights[s]!);
    secret[i] = value;
  }
  return secret;
}

function shuffledCoordinates(): number[] {
  const values = Array.from({ length: 255 }, (_, i) => i + 1);
  for (let i = values.length - 1; i > 0; i--) {
    let pick: number;
    do pick = randomBytes(1)[0]!;
    while (pick >= 256 - (256 % (i + 1)));
    pick %= i + 1;
    [values[i], values[pick]] = [values[pick]!, values[i]!];
  }
  return values;
}
