import type { ContainsRule } from "./edge-rules";

/**
 * The "before" arm: a small, static, application-agnostic rule set.
 *
 * This is a LOCAL APPROXIMATION written for this benchmark. It is not a commercial WAF, not the OWASP Core
 * Rule Set, and not the managed rulesets of Vercel or Cloudflare; those have far more rules, anomaly
 * scoring, body parsers and bot signals, and would score differently. What it does represent is the kind
 * of protection that knows nothing about the application behind it: fixed patterns for well-known attack
 * strings and well-known scanner probes. Read the "before" column as "this rule set", nothing wider.
 *
 * Bodies are inspected as text (first 2048 characters after decoding), with no JSON or form parsing.
 */
export const GENERIC_RULES: readonly ContainsRule[] = [
  {
    id: "generic.path-traversal",
    description: "Parent-directory sequences and well-known system files",
    targets: ["path", "query", "body"],
    needles: ["../", "etc/passwd", "etc/shadow", "windows/win.ini"],
  },
  {
    id: "generic.null-byte",
    description: "Null byte in the URL",
    targets: ["path", "query"],
    needles: ["\u0000"],
  },
  {
    id: "generic.sensitive-file",
    description: "Secrets, version control and admin files of common stacks",
    targets: ["path"],
    needles: [
      "/.env",
      "/.git/",
      "/.aws/",
      "/.ssh/",
      "/.htaccess",
      "/.htpasswd",
      "/wp-login.php",
      "/wp-admin",
      "/wp-config.php",
      "/xmlrpc.php",
      "/phpmyadmin",
      "/cgi-bin/",
    ],
  },
  {
    id: "generic.sql-injection",
    description: "Classic SQL injection markers",
    targets: ["query", "body"],
    needles: [
      "' or 1=1",
      "' or '1'='1",
      '" or "1"="1',
      "' or true",
      "union select",
      "union all select",
      "'--",
      "' --",
      "; drop table",
      "sleep(",
      "benchmark(",
      "waitfor delay",
      "information_schema",
    ],
  },
  {
    id: "generic.xss",
    description: "Script markup and inline event handlers",
    targets: ["query", "body"],
    needles: ["<script", "</script", "<iframe", "javascript:", "onerror=", "onload="],
  },
  {
    id: "generic.scanner-user-agent",
    description: "User agents of well-known scanners",
    targets: ["user-agent"],
    needles: ["sqlmap", "nikto", "nmap", "masscan", "nuclei", "wpscan", "dirbuster", "gobuster", "acunetix"],
  },
];
