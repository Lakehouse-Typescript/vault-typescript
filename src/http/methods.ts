import type { Duplex } from "node:stream";

/**
 * Node's HTTP/1 parser refuses the methods LIST and SCAN. The parser does know LINK and BIND, which nobody
 * uses here and which are just as long. So the bytes of the method are changed on their way to the parser,
 * and `methodOf` changes the name back. To find the start of the next request on a connection, the framing of
 * the current one is followed: its headers, then its length or its chunks.
 */
export function acceptListMethod(socket: Duplex): void {
  const framer = new MethodFramer();
  socket.prependListener("data", (chunk: Buffer) => framer.pass(chunk));
}

/** The method the client really sent. */
export function methodOf(request: { method?: string | undefined }): string {
  const method = request.method ?? "GET";
  return method === "LINK" ? "LIST" : method === "BIND" ? "SCAN" : method;
}

const CR = 13;
const LF = 10;
const LONGEST_HEADERS = 131_072;

type State = "start" | "method" | "headers" | "body" | "chunk-size" | "chunk-data" | "trailers" | "off";

/** Follows HTTP/1 messages in a stream of bytes. */
export class MethodFramer {
  #state: State = "start";
  /** What was read so far of the method, the headers or a line. */
  #text = "";
  #left = 0;

  /** Changes the methods in this chunk in place. */
  pass(chunk: Buffer): void {
    let at = 0;
    while (at < chunk.length && this.#state !== "off") {
      switch (this.#state) {
        case "start":
          if (chunk[at] === CR || chunk[at] === LF) at++;
          else {
            this.#state = "method";
            this.#text = "";
          }
          break;
        case "method": {
          const index = this.#text.length;
          const char = String.fromCharCode(chunk[at]!);
          this.#text += char;
          if (index < 4 && "LIST".startsWith(this.#text)) {
            if (index >= 2) chunk[at] = "LINK".charCodeAt(index);
          } else if (index < 4 && "SCAN".startsWith(this.#text)) chunk[at] = "BIND".charCodeAt(index);
          at++;
          // Nothing with a method this long is of interest. The parser will complain if it has to.
          if (char === " " || this.#text.length > 20) this.#state = "headers";
          break;
        }
        case "headers": {
          const from = this.#text.length;
          this.#text += chunk.toString("latin1", at);
          const end = this.#text.indexOf("\r\n\r\n", Math.max(0, from - 3));
          if (end < 0) {
            if (this.#text.length > LONGEST_HEADERS) this.#state = "off";
            return;
          }
          at += end + 4 - from;
          this.#body(this.#text.slice(0, end + 2));
          this.#text = "";
          break;
        }
        case "body": case "chunk-data": {
          const step = Math.min(this.#left, chunk.length - at);
          this.#left -= step;
          at += step;
          if (this.#left === 0) this.#state = this.#state === "body" ? "start" : "chunk-size";
          break;
        }
        case "chunk-size": case "trailers": {
          const end = chunk.indexOf(LF, at);
          this.#text += chunk.toString("latin1", at, end < 0 ? chunk.length : end + 1);
          if (this.#text.length > LONGEST_HEADERS) this.#state = "off";
          if (end < 0) return;
          at = end + 1;
          const line = this.#text.trim();
          this.#text = "";
          if (this.#state === "trailers") {
            if (line === "") this.#state = "start";
          } else if (line !== "") {
            const size = /^[\da-f]{1,12}(?=$|[;\s])/i.exec(line);
            if (!size) this.#state = "off";
            else {
              this.#left = Number.parseInt(size[0], 16);
              this.#state = this.#left === 0 ? "trailers" : "chunk-data";
            }
          }
          break;
        }
      }
    }
  }

  #body(headers: string): void {
    if (/\r\ntransfer-encoding:[^\r]*chunked/i.test(headers)) this.#state = "chunk-size";
    else {
      this.#left = Number(/\r\ncontent-length:[ \t]*(\d+)/i.exec(headers)?.[1] ?? 0);
      this.#state = this.#left > 0 ? "body" : "start";
    }
    if (/\r\nupgrade:/i.test(headers) && /\r\nconnection:[^\r]*upgrade/i.test(headers)) this.#state = "off";
  }
}
