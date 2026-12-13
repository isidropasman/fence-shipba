import { canonicalPath, canonicalText, rawForm } from "./canonical";
import { type FunnelRequest, splitTarget } from "./request";

export type SignatureTarget = "path" | "query" | "user-agent";

export type SignatureCategory =
  | "path-traversal"
  | "sensitive-file"
  | "sql-injection"
  | "xss"
  | "null-byte"
  | "encoding-evasion"
  | "scanner";

/**
 * Needles are lowercase and matched as plain substrings of the canonical form (see `canonical.ts`), so
 * every signature costs O(input) and none can backtrack.
 */
export type SignatureMatch =
  | { kind: "contains"; needles: readonly string[] }
  /** Like "contains", but the match must not be glued to a letter on either side ("reunion selection"). */
  | { kind: "phrase"; phrases: readonly string[] }
  /** Path only: a whole segment between slashes. */
  | { kind: "segment"; equals: readonly string[]; startsWith: readonly string[] }
  /** Path only. */
  | { kind: "suffix"; suffixes: readonly string[] };

export interface StaticSignature {
  id: string;
  category: SignatureCategory;
  description: string;
  targets: readonly SignatureTarget[];
  /** Match the undecoded input: for signatures about the encoding itself. */
  raw?: boolean;
  match: SignatureMatch;
}

export const STATIC_SIGNATURES: readonly StaticSignature[] = [
  {
    id: "traversal.dot-dot",
    category: "path-traversal",
    description: "Parent-directory sequence in the path or a parameter",
    targets: ["path", "query"],
    match: { kind: "contains", needles: ["../", "..;/"] },
  },
  {
    id: "traversal.dot-dot-segment",
    category: "path-traversal",
    description: "Path that ends in a parent-directory segment",
    targets: ["path"],
    match: { kind: "segment", equals: [".."], startsWith: [] },
  },
  {
    id: "traversal.system-file",
    category: "path-traversal",
    description: "Well-known system file named in the path or a parameter",
    targets: ["path", "query"],
    match: {
      kind: "contains",
      needles: ["etc/passwd", "etc/shadow", "proc/self/environ", "windows/win.ini", "boot.ini"],
    },
  },
  {
    id: "evasion.overlong-utf8",
    category: "encoding-evasion",
    description: "Overlong UTF-8 encoding of a dot or a slash",
    targets: ["path", "query"],
    raw: true,
    match: { kind: "contains", needles: ["%c0%ae", "%c0%af", "%c1%9c", "%e0%80%ae"] },
  },
  {
    id: "null-byte",
    category: "null-byte",
    description: "Null byte, plain or encoded once or twice",
    targets: ["path", "query"],
    match: { kind: "contains", needles: ["\u0000"] },
  },
  {
    id: "probe.dotfile",
    category: "sensitive-file",
    description: "Secrets and version-control files that are never served on purpose",
    targets: ["path"],
    match: {
      kind: "segment",
      equals: [".git", ".svn", ".hg", ".aws", ".ssh", ".htaccess", ".htpasswd", ".ds_store", "id_rsa"],
      startsWith: [".env"],
    },
  },
  {
    id: "probe.foreign-stack",
    category: "sensitive-file",
    description: "Admin and config files of common PHP, IIS and Apache installs",
    targets: ["path"],
    match: {
      kind: "segment",
      equals: [
        "wp-login.php",
        "wp-admin",
        "wp-config.php",
        "xmlrpc.php",
        "phpmyadmin",
        "phpinfo.php",
        "cgi-bin",
        "web.config",
        "server-status",
      ],
      startsWith: [],
    },
  },
  {
    id: "probe.backup-file",
    category: "sensitive-file",
    description: "Backup, dump and editor swap files",
    targets: ["path"],
    match: { kind: "suffix", suffixes: [".bak", ".old", ".orig", ".swp", ".sql", ".sql.gz", "~"] },
  },
  {
    id: "sqli.tautology",
    category: "sql-injection",
    description: "Quote followed by an always-true condition",
    targets: ["path", "query"],
    match: {
      kind: "contains",
      needles: ["' or '", '" or "', "' or 1=1", '" or 1=1', "' or true", "') or (", "')) or ", " or 1=1--"],
    },
  },
  {
    id: "sqli.union-select",
    category: "sql-injection",
    description: "UNION SELECT",
    targets: ["path", "query"],
    match: { kind: "phrase", phrases: ["union select", "union all select"] },
  },
  {
    id: "sqli.comment-terminator",
    category: "sql-injection",
    description: "Quote closed and the rest of the statement commented out",
    targets: ["path", "query"],
    match: { kind: "contains", needles: ["'--", "' --", "')--", "'))--", "'/*", "';--"] },
  },
  {
    id: "sqli.stacked-query",
    category: "sql-injection",
    description: "Second statement after a quote",
    targets: ["path", "query"],
    match: {
      kind: "contains",
      needles: ["'; drop ", "'; select ", "'; insert ", "'; update ", "'; delete ", "; drop table "],
    },
  },
  {
    id: "sqli.time-based",
    category: "sql-injection",
    description: "Database delay functions",
    targets: ["path", "query"],
    match: { kind: "phrase", phrases: ["sleep(", "pg_sleep(", "benchmark(", "waitfor delay"] },
  },
  {
    id: "sqli.schema-table",
    category: "sql-injection",
    description: "Database catalog tables",
    targets: ["path", "query"],
    match: { kind: "contains", needles: ["information_schema", "sqlite_master", "sqlite_schema"] },
  },
  {
    id: "xss.script-markup",
    category: "xss",
    description: "Markup that runs script",
    targets: ["path", "query"],
    match: {
      kind: "contains",
      needles: ["<script", "</script", "<iframe", "<svg", "<object", "<embed", "javascript:"],
    },
  },
  {
    id: "xss.event-handler",
    category: "xss",
    description: "Inline event handler or cookie access inside a parameter",
    targets: ["path", "query"],
    match: {
      kind: "contains",
      needles: ["onerror=", "onload=", "onmouseover=", "onfocus=", "document.cookie"],
    },
  },
  {
    id: "scanner.user-agent",
    category: "scanner",
    description: "User agent of a known vulnerability scanner or brute-force tool",
    targets: ["user-agent"],
    match: {
      kind: "contains",
      needles: [
        "sqlmap",
        "nikto",
        "nmap scripting engine",
        "masscan",
        "zgrab",
        "nuclei",
        "wpscan",
        "dirbuster",
        "gobuster",
        "feroxbuster",
        "fuzz faster u fool",
        "acunetix",
        "nessus",
        "openvas",
        "arachni",
        "w3af",
        "whatweb",
        "havij",
        "hydra",
      ],
    },
  },
];

export interface SignatureHit {
  id: string;
  category: SignatureCategory;
  target: SignatureTarget;
}

function isLetter(text: string, index: number): boolean {
  const code = text.charCodeAt(index);
  return code >= 97 && code <= 122;
}

function containsPhrase(text: string, phrase: string): boolean {
  let at = text.indexOf(phrase);
  while (at !== -1) {
    const end = at + phrase.length;
    const gluedBefore = at > 0 && isLetter(text, at - 1) && isLetter(phrase, 0);
    const gluedAfter = end < text.length && isLetter(text, end) && isLetter(phrase, phrase.length - 1);
    if (!gluedBefore && !gluedAfter) return true;
    at = text.indexOf(phrase, at + 1);
  }
  return false;
}

function matches(match: SignatureMatch, target: SignatureTarget, text: string): boolean {
  if (match.kind === "contains") return match.needles.some((needle) => text.includes(needle));
  if (match.kind === "phrase") return match.phrases.some((phrase) => containsPhrase(text, phrase));
  if (target !== "path") return false;
  if (match.kind === "suffix") return match.suffixes.some((suffix) => text.endsWith(suffix));
  return text
    .split("/")
    .some(
      (segment) =>
        match.equals.includes(segment) || match.startsWith.some((prefix) => segment.startsWith(prefix)),
    );
}

/** First signature that matches, in list order. */
export function matchSignatures(
  request: Pick<FunnelRequest, "path" | "query" | "userAgent">,
  signatures: readonly StaticSignature[] = STATIC_SIGNATURES,
): SignatureHit | undefined {
  const { path, query } = splitTarget(request);
  const userAgent = rawForm(request.userAgent ?? "");
  const canonical: Record<SignatureTarget, string> = {
    path: canonicalPath(path),
    query: canonicalText(query),
    "user-agent": userAgent,
  };
  const raw: Record<SignatureTarget, string> = {
    path: rawForm(path),
    query: rawForm(query),
    "user-agent": userAgent,
  };
  for (const signature of signatures) {
    const forms = signature.raw === true ? raw : canonical;
    for (const target of signature.targets) {
      if (matches(signature.match, target, forms[target])) {
        return { id: signature.id, category: signature.category, target };
      }
    }
  }
  return undefined;
}
