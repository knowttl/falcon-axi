// A write that Falcon itself answered 401 or 403 was refused before it changed anything.
export const refusals = new WeakSet<Error>();
/** Undefined unless the answer has Falcon's JSON shape, since a proxy page proves nothing about the write. clean hides and cuts. */
export function refusedWrite(
  code: string,
  status: number,
  body: unknown,
  help: readonly string[],
  details: Record<string, unknown>,
  clean: (text: string) => string,
): CliError | undefined {
  if (!object(body) || !(Array.isArray(body.errors) || object(body.meta)))
    return undefined;
  const first = Array.isArray(body.errors) ? body.errors[0] : undefined;
  const reason =
    object(first) && typeof first.message === "string"
      ? clean(first.message)
      : undefined;
  const error = new CliError(
    code,
    `Falcon refused the write with HTTP ${status} and nothing changed${reason ? `: ${reason}` : ""}`,
    help,
    details,
  );
  refusals.add(error);
  return error;
}
export class CliError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly help: readonly string[] = [],
    readonly details: Record<string, unknown> = {},
  ) {
    super(message);
  }
  get exitCode(): number {
    return ["VALIDATION_ERROR", "FQL_INVALID", "CONFIG_INVALID"].includes(
      this.code,
    )
      ? 2
      : 1;
  }
}

export function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function normalizeJsonNumber(text: string): string | undefined {
  const match = /^(-?)(0|[1-9]\d*)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) return undefined;
  const digits = (match[2]! + (match[3] ?? "")).replace(/^0+/, "");
  if (!digits) return "0";
  const coefficient = digits.replace(/0+$/, "");
  const exponent =
    BigInt(match[4] ?? "0") -
    BigInt((match[3] ?? "").length) +
    BigInt(digits.length - coefficient.length);
  return `${match[1]}${coefficient}e${exponent}`;
}

export class RawNumber {
  constructor(readonly text: string) {}
}

export function parseRawResponse(text: string): unknown {
  return JSON.parse(
    text,
    (_key: string, value: unknown, context?: { source?: string }) => {
      if (typeof value === "number" && context?.source)
        return new RawNumber(context.source);
      return value;
    },
  ) as unknown;
}

// Preserve numeric lexemes outside Number's exact integer domain, judged from the
// original text because JSON.parse has already rounded the value it hands us.
export function parseResponse(text: string): unknown {
  return JSON.parse(
    text,
    (_key: string, value: unknown, context?: { source?: string }) => {
      if (typeof value !== "number" || !context?.source) return value;
      const { source } = context;
      if (/^-?\d+$/.test(source)) {
        const integer = BigInt(source);
        return (integer < 0n ? -integer : integer) >
          BigInt(Number.MAX_SAFE_INTEGER)
          ? integer
          : value;
      }
      const [mantissa, exponent = "0"] = source.replace(/^-/, "").split(/[eE]/);
      const [whole, fraction = ""] = mantissa!.split(".");
      const coefficient = whole! + fraction;
      const significant = coefficient.replace(/^0+/, "");
      if (!significant) return value;
      const position =
        BigInt(whole!.length - (coefficient.length - significant.length)) +
        BigInt(exponent);
      const digits = significant.replace(/0+$/, "");
      return position > 16n ||
        (position === 16n && digits.padEnd(16, "0") > "9007199254740991")
        ? source
        : value;
    },
  ) as unknown;
}
