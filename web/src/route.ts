// Hash routing. The console is served from an embedded filesystem by a server
// that only answers `/api/*` and the SPA root, so history-API paths would 404 on
// reload. Hashes always survive, cost no dependency, and keep every view
// deep-linkable and bookmarkable.

export type Route =
  /** scanId null means "whichever scan is newest"; resolved once scans load. */
  | { view: 'dashboard'; scanId: number | null }
  | { view: 'combination'; scanId: number; index: number }
  | { view: 'paths'; scanId: number }
  | { view: 'findings'; scanId: number }
  | { view: 'newscan' }
  | { view: 'rules' }
  | { view: 'settings' };

export function parseHash(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean);

  if (parts[0] === 'rules') return { view: 'rules' };
  if (parts[0] === 'settings') return { view: 'settings' };
  if (parts[0] === 'scan') return { view: 'newscan' };

  if (parts[0] === 's') {
    const id = Number(parts[1]);
    if (Number.isInteger(id) && id > 0) {
      if (parts[2] === 'paths') return { view: 'paths', scanId: id };
      if (parts[2] === 'findings') return { view: 'findings', scanId: id };
      if (parts[2] === 'combinations') {
        const index = Number(parts[3]);
        if (Number.isInteger(index) && index >= 0) {
          return { view: 'combination', scanId: id, index };
        }
      }
      return { view: 'dashboard', scanId: id };
    }
  }

  // Anything unrecognised lands on the newest scan rather than a dead end.
  return { view: 'dashboard', scanId: null };
}

/** Canonical href for a route. Every link in the app is built from this. */
export function href(route: Route): string {
  switch (route.view) {
    case 'rules':
      return '#/rules';
    case 'settings':
      return '#/settings';
    case 'newscan':
      return '#/scan';
    case 'paths':
      return `#/s/${route.scanId}/paths`;
    case 'findings':
      return `#/s/${route.scanId}/findings`;
    case 'combination':
      return `#/s/${route.scanId}/combinations/${route.index}`;
    case 'dashboard':
      return route.scanId === null ? '#/' : `#/s/${route.scanId}`;
  }
}

/**
 * Replace the hash without pushing history. Used to pin the resolved newest
 * scan id onto `#/`, which should not cost the user a Back press.
 */
export function replaceHash(target: string): void {
  const url = `${window.location.pathname}${window.location.search}${target}`;
  window.history.replaceState(null, '', url);
  window.dispatchEvent(new HashChangeEvent('hashchange'));
}
