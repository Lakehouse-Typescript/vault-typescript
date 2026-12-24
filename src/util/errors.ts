/** Errors the server turns into HTTP answers. Anything else that is thrown becomes a 500. */
export class LogicalError extends Error {
  readonly status: number;
  /** Strings for the `errors` array of the answer. */
  readonly errors: string[];
  /** Extra data for the core. With null the answer has the usual envelope instead of a list of errors. */
  readonly data: Record<string, unknown> | null | undefined;
  warnings: string[] | undefined;

  constructor(status: number, errors: string | string[], data?: Record<string, unknown> | null) {
    const list = typeof errors === "string" ? [errors] : errors;
    super(list.join("; "));
    this.name = "LogicalError";
    this.status = status;
    this.errors = list;
    this.data = data;
  }
}

/** The layout clients expect when several problems are reported in one string. */
export function multiError(...messages: string[]): string {
  const head = messages.length === 1 ? "1 error occurred:" : `${messages.length} errors occurred:`;
  return `${head}\n${messages.map((m) => `\t* ${m}\n`).join("")}\n`;
}

/** A 400 with a plain message, the usual way for an engine to refuse a request. */
export function badRequest(message: string): LogicalError {
  return new LogicalError(400, message);
}

export function permissionDenied(...more: string[]): LogicalError {
  return new LogicalError(403, multiError("permission denied", ...more));
}

export function unsupportedPath(): LogicalError {
  return new LogicalError(404, multiError("unsupported path"));
}

export function unsupportedOperation(): LogicalError {
  return new LogicalError(405, multiError("unsupported operation"));
}

/** 404 with an empty error list: the path is valid and holds nothing. */
export function notFound(): LogicalError {
  return new LogicalError(404, []);
}

/** An internal failure whose text is safe to show to the caller. */
export function internalError(message: string): LogicalError {
  return new LogicalError(500, multiError(message));
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
