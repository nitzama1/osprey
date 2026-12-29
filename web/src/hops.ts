// Attack-path steps arrive from the backend as one preformatted line per hop.
// The emitting format is engine.describeStep:
//
//   <from> --<kind>--> <to>[ [action, action]][ (note)]
//
// e.g. arn:aws:iam::1:role/a --grants--> * [iam:PassRole] (principal may hand
// this role to an AWS service)
//
// That is fine in a terminal and unreadable in a browser, where the eye has to
// re-parse punctuation on every row. Splitting the line into its parts lets the
// UI show the same information as a numbered hop with a labelled edge, and the
// raw line stays available when the parse does not fit the shape.

export interface Hop {
  from: string;
  kind: string;
  to: string;
  actions: string[];
  note: string;
}

// The edge itself is fixed-shape and safe to match; the tail is peeled off
// suffix-first instead, because a single regex covering both optional trailing
// groups mis-binds `to` and swallows the whole tail.
const EDGE = /^\s*(.+?)\s+--\s*([^\s>]+?)\s*-->\s*(.*)$/;

/** Returns null when the line is not in the documented shape. */
export function parseStep(raw: string): Hop | null {
  const m = EDGE.exec(raw);
  if (!m) return null;

  const from = m[1]?.trim() ?? '';
  const kind = m[2]?.trim() ?? '';
  let rest = (m[3] ?? '').trim();
  if (!from || !kind || !rest) return null;

  // Peel the optional trailing "(note)" first: it is emitted last, so anything
  // after the closing bracket belongs to it.
  let note = '';
  if (rest.endsWith(')')) {
    const open = rest.lastIndexOf('(');
    if (open > 0) {
      note = rest.slice(open + 1, -1).trim();
      rest = rest.slice(0, open).trim();
    }
  }

  // Then the optional "[action, action]".
  let actions: string[] = [];
  if (rest.endsWith(']')) {
    const open = rest.lastIndexOf('[');
    if (open > 0) {
      actions = rest
        .slice(open + 1, -1)
        .split(/[,\s]+/)
        .map((a) => a.trim())
        .filter(Boolean);
      rest = rest.slice(0, open).trim();
    }
  }

  const to = rest.trim();
  if (!to) return null;

  return { from, kind, to, actions, note };
}

/**
 * The short, human end of an ARN: the resource name, or the whole value.
 *
 * Values that are not ARNs are returned untouched. The wildcard grant target
 * "*" in particular must survive verbatim — shortening it would turn "may pass
 * any role" into something that looks scoped.
 */
export function arnTail(value: string): string {
  if (!value) return '—';
  if (!value.startsWith('arn:')) return value;
  const slash = value.lastIndexOf('/');
  if (slash !== -1 && slash < value.length - 1) return value.slice(slash + 1);
  const colon = value.lastIndexOf(':');
  if (colon !== -1 && colon < value.length - 1) return value.slice(colon + 1);
  return value;
}
