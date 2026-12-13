import type { Endpoint, Manifest, ManifestDiff } from "./contract";

function groupByRoute(endpoints: Endpoint[]): Map<string, Map<string, Endpoint>> {
  const routes = new Map<string, Map<string, Endpoint>>();
  for (const endpoint of endpoints) {
    const methods = routes.get(endpoint.route) ?? new Map<string, Endpoint>();
    if (!methods.has(endpoint.method)) methods.set(endpoint.method, endpoint);
    routes.set(endpoint.route, methods);
  }
  return routes;
}

function listChange(label: string, previous: string[] = [], current: string[] = []): string | undefined {
  const added = current.filter((item) => !previous.includes(item)).map((item) => `+${item}`);
  const removed = previous.filter((item) => !current.includes(item)).map((item) => `-${item}`);
  return added.length + removed.length > 0 ? `${label}: ${[...added, ...removed].join(", ")}` : undefined;
}

function fieldChanges(previous: Endpoint, current: Endpoint): string[] {
  const changes: (string | undefined)[] = [];
  if (previous.auth !== current.auth) changes.push(`auth: ${previous.auth} -> ${current.auth}`);
  if (previous.bodyKinds.join(",") !== current.bodyKinds.join(",")) {
    changes.push(`bodyKinds: ${previous.bodyKinds.join(", ")} -> ${current.bodyKinds.join(", ")}`);
  }
  changes.push(listChange("bodyKeys", previous.bodyKeys, current.bodyKeys));
  changes.push(listChange("queryParams", previous.queryParams, current.queryParams));
  return changes.filter((change): change is string => change !== undefined);
}

/**
 * `added`/`removed` hold endpoints whose route is new or gone. A method that appears or disappears on a
 * route present in both manifests is a `changed` entry, as are auth, body kind and key changes.
 */
export function diffManifests(previous: Manifest, current: Manifest): ManifestDiff {
  const before = groupByRoute(previous.endpoints);
  const after = groupByRoute(current.endpoints);
  const diff: ManifestDiff = { added: [], removed: [], changed: [] };

  for (const [route, methods] of after) {
    const known = before.get(route);
    if (!known) {
      diff.added.push(...methods.values());
      continue;
    }
    const knownMethods = [...known.keys()].join(", ");
    for (const [method, endpoint] of methods) {
      const earlier = known.get(method);
      if (!earlier) {
        diff.changed.push({ endpoint, changes: [`method added: ${method} (route previously accepted ${knownMethods})`] });
        continue;
      }
      const changes = fieldChanges(earlier, endpoint);
      if (changes.length > 0) diff.changed.push({ endpoint, changes });
    }
    for (const [method, endpoint] of known) {
      if (!methods.has(method)) diff.changed.push({ endpoint, changes: [`method removed: ${method}`] });
    }
  }
  for (const [route, methods] of before) {
    if (!after.has(route)) diff.removed.push(...methods.values());
  }
  return diff;
}
