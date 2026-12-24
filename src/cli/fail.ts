/** Ends a command with a text on standard error. 1 stands for wrong usage, 2 for a refusal of the server. */
export class Fail extends Error {
  readonly code: number;
  constructor(message: string, code: number) {
    super(message);
    this.name = "Fail";
    this.code = code;
  }
}

/** Ends a command after everything has been said. */
export class Exit extends Error {
  readonly code: number;
  constructor(code: number) {
    super(`exit ${code}`);
    this.name = "Exit";
    this.code = code;
  }
}

export function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
