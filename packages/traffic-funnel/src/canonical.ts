/**
 * Everything a signature inspects is cut to this length first, so matching cost is bounded by the
 * signature list and not by what a client sends.
 */
export const MAX_INSPECTED_LENGTH = 2048;

// Two passes undo double encoding (%252e%252e → %2e%2e → ..), the usual way to slip past a single decode.
const DECODE_PASSES = 2;

const UTF8 = new TextDecoder("utf-8", { fatal: false });

function hexDigit(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

/** Malformed escapes are left as they are instead of throwing, unlike `decodeURIComponent`. */
export function percentDecode(input: string): string {
  if (!input.includes("%")) return input;
  let out = "";
  let bytes: number[] = [];
  let i = 0;
  while (i < input.length) {
    if (input.charCodeAt(i) === 37 && i + 2 < input.length) {
      const high = hexDigit(input.charCodeAt(i + 1));
      const low = hexDigit(input.charCodeAt(i + 2));
      if (high !== -1 && low !== -1) {
        bytes.push(high * 16 + low);
        i += 3;
        continue;
      }
    }
    if (bytes.length > 0) {
      out += UTF8.decode(Uint8Array.from(bytes));
      bytes = [];
    }
    out += input[i];
    i += 1;
  }
  if (bytes.length > 0) out += UTF8.decode(Uint8Array.from(bytes));
  return out;
}

function decodeRepeatedly(input: string): string {
  let current = input;
  for (let pass = 0; pass < DECODE_PASSES; pass++) {
    const decoded = percentDecode(current);
    if (decoded === current) break;
    current = decoded;
  }
  return current;
}

/** Lowercased and cut, nothing decoded: for signatures about the encoding itself. */
export function rawForm(input: string): string {
  return input.slice(0, MAX_INSPECTED_LENGTH).toLowerCase();
}

/** Dot segments are kept on purpose: resolving them would erase the traversal a signature looks for. */
export function canonicalPath(input: string): string {
  return decodeRepeatedly(input.slice(0, MAX_INSPECTED_LENGTH))
    .toLowerCase()
    .replaceAll("\\", "/")
    .replace(/\/{2,}/g, "/");
}

// For query strings and any other free text (a request body). Spacing around "=", empty SQL comments and
// "+" as a space all collapse to one form, so a needle is written once.
export function canonicalText(input: string): string {
  return decodeRepeatedly(input.slice(0, MAX_INSPECTED_LENGTH).replaceAll("+", " "))
    .toLowerCase()
    .replaceAll("/**/", " ")
    .replace(/\s+/g, " ")
    .replace(/ ?= ?/g, "=");
}
