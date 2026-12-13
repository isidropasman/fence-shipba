export interface ParsedIp {
  version: 4 | 6;
  value: bigint;
}

export interface ParsedCidr {
  version: 4 | 6;
  start: bigint;
  bits: number;
}

const V4_OCTET = /^(0|[1-9]\d{0,2})$/;
const V6_GROUP = /^[0-9a-f]{1,4}$/i;
const V4_MAPPED_PREFIX = 0xffffn;

function parseV4(input: string): bigint | undefined {
  const parts = input.split(".");
  if (parts.length !== 4) return undefined;
  let value = 0n;
  for (const part of parts) {
    if (!V4_OCTET.test(part)) return undefined;
    const octet = Number(part);
    if (octet > 255) return undefined;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function parseV6Groups(groups: string[]): bigint[] | undefined {
  const out: bigint[] = [];
  for (let i = 0; i < groups.length; i++) {
    const group = groups[i] ?? "";
    if (i === groups.length - 1 && group.includes(".")) {
      const v4 = parseV4(group);
      if (v4 === undefined) return undefined;
      out.push(v4 >> 16n, v4 & 0xffffn);
      continue;
    }
    if (!V6_GROUP.test(group)) return undefined;
    out.push(BigInt(Number.parseInt(group, 16)));
  }
  return out;
}

function parseV6(input: string): bigint | undefined {
  const halves = input.split("::");
  if (halves.length > 2) return undefined;
  const head = parseV6Groups(halves[0] === "" || halves[0] === undefined ? [] : halves[0].split(":"));
  if (head === undefined) return undefined;
  let groups: bigint[];
  if (halves.length === 2) {
    const tail = parseV6Groups(halves[1] === "" || halves[1] === undefined ? [] : halves[1].split(":"));
    if (tail === undefined) return undefined;
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return undefined;
    groups = [...head, ...Array<bigint>(missing).fill(0n), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return undefined;
  return groups.reduce((acc, group) => (acc << 16n) | group, 0n);
}

export function parseIp(input: string): ParsedIp | undefined {
  if (input.length === 0 || input.length > 45) return undefined;
  if (!input.includes(":")) {
    const v4 = parseV4(input);
    return v4 === undefined ? undefined : { version: 4, value: v4 };
  }
  const v6 = parseV6(input);
  if (v6 === undefined) return undefined;
  // An IPv4 client reported as ::ffff:a.b.c.d must land in the same bucket as its plain IPv4 form.
  if (v6 >> 32n === V4_MAPPED_PREFIX) return { version: 4, value: v6 & 0xffffffffn };
  return { version: 6, value: v6 };
}

function formatV4(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => ((value >> shift) & 0xffn).toString()).join(".");
}

function formatV6(value: bigint): string {
  const groups: string[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) groups.push(((value >> shift) & 0xffffn).toString(16));
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  for (let i = 0; i <= groups.length; i++) {
    if (i < groups.length && groups[i] === "0") {
      if (runStart === -1) runStart = i;
      continue;
    }
    if (runStart !== -1 && i - runStart > bestLength) {
      bestStart = runStart;
      bestLength = i - runStart;
    }
    runStart = -1;
  }
  if (bestLength < 2) return groups.join(":");
  return `${groups.slice(0, bestStart).join(":")}::${groups.slice(bestStart + bestLength).join(":")}`;
}

function widthOf(version: 4 | 6): number {
  return version === 4 ? 32 : 128;
}

function maskTo(value: bigint, version: 4 | 6, bits: number): bigint {
  const hostBits = BigInt(widthOf(version) - bits);
  return (value >> hostBits) << hostBits;
}

export function networkCidr(ip: ParsedIp, bits: number): string {
  const clamped = Math.min(Math.max(Math.trunc(bits), 0), widthOf(ip.version));
  const network = maskTo(ip.value, ip.version, clamped);
  return `${ip.version === 4 ? formatV4(network) : formatV6(network)}/${clamped}`;
}

export function parseCidr(input: string): ParsedCidr | undefined {
  const slash = input.lastIndexOf("/");
  if (slash === -1) return undefined;
  const ip = parseIp(input.slice(0, slash));
  const bitsText = input.slice(slash + 1);
  if (ip === undefined || !/^\d{1,3}$/.test(bitsText)) return undefined;
  const bits = Number(bitsText);
  if (bits > widthOf(ip.version)) return undefined;
  return { version: ip.version, start: maskTo(ip.value, ip.version, bits), bits };
}

export function cidrContains(cidr: ParsedCidr, ip: ParsedIp): boolean {
  return cidr.version === ip.version && maskTo(ip.value, ip.version, cidr.bits) === cidr.start;
}
