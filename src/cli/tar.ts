import { createReadStream } from "node:fs";
import { readdir, stat } from "node:fs/promises";
import { join } from "node:path";

const BLOCK = 512;

function header(name: string, size: number, time: number, directory: boolean): Buffer {
  const block = Buffer.alloc(BLOCK);
  const path = Buffer.from(directory ? `${name}/` : name);
  // Longer paths are cut in two at a slash.
  const cut = path.length <= 100 ? 0 : path.indexOf(47, path.length - 101);
  if (cut < 0 || cut > 155) throw new Error(`the name ${name} is too long for the archive`);
  path.copy(block, 0, cut === 0 ? 0 : cut + 1);
  path.copy(block, 345, 0, cut);
  const octal = (value: number, at: number, length: number): void => void block.write(value.toString(8).padStart(length - 1, "0"), at, "latin1");
  octal(directory ? 0o700 : 0o600, 100, 8);
  octal(0, 108, 8);
  octal(0, 116, 8);
  octal(size, 124, 12);
  octal(time, 136, 12);
  block.fill(32, 148, 156);
  block.write(directory ? "5" : "0", 156);
  block.write("ustar\x0000", 257, "latin1");
  octal(block.reduce((sum, byte) => sum + byte, 0), 148, 7);
  block[154] = 0;
  return block;
}

async function* entries(directory: string, name: string): AsyncGenerator<Uint8Array> {
  const time = Math.floor((await stat(directory)).mtimeMs / 1000);
  yield header(name, 0, time, true);
  for (const entry of (await readdir(directory, { withFileTypes: true })).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) yield* entries(path, `${name}/${entry.name}`);
    else {
      const { size, mtimeMs } = await stat(path);
      yield header(`${name}/${entry.name}`, size, Math.floor(mtimeMs / 1000), false);
      if (size > 0) for await (const chunk of createReadStream(path, { end: size - 1 })) yield chunk as Uint8Array;
      yield Buffer.alloc((BLOCK - (size % BLOCK)) % BLOCK);
    }
  }
}

/** A tar archive with a directory in it that is called `name`. */
export async function* packDirectory(directory: string, name: string): AsyncGenerator<Uint8Array> {
  yield* entries(directory, name);
  yield Buffer.alloc(2 * BLOCK);
}
