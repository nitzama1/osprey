import { useCallback, useEffect, useRef, type ReactNode } from 'react';
import { api, type Health, type Report, type ScanSummary } from './api';
import { useAsync, useRoute } from './hooks';
import { useScanJob, type ScanJob } from './scanjob';
import { href, replaceHash, type Route } from './route';
import { Empty, ErrorBox, Loading } from './ui';
import { Dashboard } from './views/Dashboard';
import { CombinationDetail } from './views/CombinationDetail';
import { AttackPaths } from './views/AttackPaths';
import { Findings } from './views/Findings';
import { NewScan } from './views/NewScan';
import { Rules } from './views/Rules';
import { Settings } from './views/Settings';
import { Consult } from './views/Consult';
import { ScanPicker } from './views/ScanPicker';

function Brand({ version }: { version: string }) {
  return (
    <span className="brand">
      {/* Inline SVG: the console ships no image files and fetches no remote
          assets, so the mark is drawn in the document. */}
      <svg width="22" height="22" viewBox="0 0 24 24" role="img" aria-label="osprey">
        <path
          d="M12 2.2 3.6 5.6v6.1c0 4.7 3.4 8.6 8.4 10.1 5-1.5 8.4-5.4 8.4-10.1V5.6L12 2.2Z"
          fill="none"
          stroke="#14181f"
          strokeWidth="1.7"
          strokeLinejoin="round"
        />
        <path
          d="M7.9 12.1l2.6 2.7 5.6-5.8"
          fill="none"
          stroke="#14181f"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      osprey
      {version ? <span className="ver">{version}</span> : null}
    </span>
  );
}

function Nav({ route, scanId }: { route: Route; scanId: number | null }) {
  const links: { label: string; to: string; active: boolean }[] = [
    {
      label: 'Dashboard',
      to: href({ view: 'dashboard', scanId }),
      active: route.view === 'dashboard' || route.view === 'combination',
    },
  ];

  // Both of these views are about one scan. With none resolved there is no id
  // to point them at, and `#/s/0/paths` is a route parseHash rejects — it fell
  // through to the dashboard, so the two links sat there looking live and did
  // nothing. Nothing is better than a link that lies.
  if (scanId !== null) {
    links.push(
      {
        label: 'Attack paths',
        to: href({ view: 'paths', scanId }),
        active: route.view === 'paths',
      },
      {
        label: 'Findings',
        to: href({ view: 'findings', scanId }),
        active: route.view === 'findings',
      },
    );
  }

  links.push(
    {
      label: 'Rules',
      to: href({ view: 'rules' }),
      active: route.view === 'rules',
    },
    {
      label: 'New scan',
      to: href({ view: 'newscan' }),
      active: route.view === 'newscan',
    },
    {
      label: 'Settings',
      to: href({ view: 'settings' }),
      active: route.view === 'settings',
    },
  );

  return (
    <nav className="nav" aria-label="Views">
      {links.map((l) => (
        <a key={l.label} href={l.to} aria-current={l.active ? 'page' : undefined}>
          {l.label}
        </a>
      ))}
    </nav>
  );
}

/**
 * The running-scan indicator, in the header where it is visible from every
 * view. Without it a scan started on the New scan page vanishes the moment the
 * user opens another tab — the scan itself keeps running on the server, but the
 * console gives no sign of it, which reads as "switching tabs killed my scan".
 */
function ScanIndicator({
  scan,
  onOpenResults,
}: {
  scan: ScanJob;
  onOpenResults: (id: number) => void;
}) {
  const job = scan.job;
  if (!job) return null;

  if (scan.running) {
    return (
      <a className="topbar-chip running" href={href({ view: 'newscan' })}>
        <span className="dot" aria-hidden="true" />
        Scanning
        <span className="k">{job.detail || job.stage}</span>
      </a>
    );
  }

  if (job.state === 'done' && job.scan_id > 0) {
    return (
      <button
        type="button"
        className="topbar-chip done"
        onClick={() => {
          scan.dismiss();
          onOpenResults(job.scan_id);
        }}
      >
        Scan #{job.scan_id} ready
        <span className="k">{job.detail}</span>
      </button>
    );
  }

  return (
    <button type="button" className="topbar-chip failed" onClick={scan.dismiss}>
      Scan failed
      <span className="k">{job.error || job.detail}</span>
    </button>
  );
}

/**
 * How close the trial has to be to its end before the header says anything.
 * A permanent reminder of what you have not paid for yet is an advertisement
 * inside a tool the user is still evaluating.
 */
const TRIAL_WARN_DAYS = 7;

/**
 * The entitlement indicator, beside the scan chip. Silent while licensed and
 * for the first three weeks of the trial; it speaks only when the answer to
 * "why did my scan stop working" is about to be, or already is, the licence.
 *
 * An unknown state — the server could not read the trial clock — draws nothing,
 * because guessing "expired" would tell the user their trial ended when it may
 * not have.
 */
function EntitleChip({ health }: { health: Health | null }) {
  if (!health) return null;

  if (health.state === 'expired') {
    return (
      <a className="topbar-chip paused" href={href({ view: 'settings' })}>
        Scanning paused
        <span className="k">trial ended</span>
      </a>
    );
  }

  if (health.state !== 'trial' || health.days_left > TRIAL_WARN_DAYS) return null;

  // days_left rounds part days up (internal/entitle daysLeft), so a running
  // trial never reports 0 and the last day reports 1. Testing for 0 here meant
  // the wording written for the most urgent moment could never render.
  return (
    <a className="topbar-chip trial" href={href({ view: 'settings' })}>
      {health.days_left === 1 ? 'Trial ends today' : `Trial: ${health.days_left} days left`}
    </a>
  );
}

/**
 * Owns the report fetch for the selected scan so that moving between the
 * dashboard, the paths view and the findings table costs no extra request and
 * cannot show two views disagreeing about the same scan.
 */
function ScanScope({
  route,
  scan,
  scans,
  onScanChange,
}: {
  route: Route;
  scan: ScanSummary;
  scans: ScanSummary[];
  onScanChange: (id: number) => void;
}) {
  const { state, reload } = useAsync<Report>(`report:${scan.id}`, () =>
    api.report(scan.id),
  );

  const picker = (
    <ScanPicker scans={scans} activeId={scan.id} onChange={onScanChange} />
  );

  if (state.status === 'loading') {
    return (
      <>
        {picker}
        <Loading what={`scan #${scan.id}`} />
      </>
    );
  }
  if (state.status === 'error') {
    return (
      <>
        {picker}
        <ErrorBox
          what={`the report for scan #${scan.id}`}
          message={state.message}
          detail={state.detail}
          onRetry={reload}
        />
      </>
    );
  }

  const report = state.data;
  switch (route.view) {
    case 'combination':
      return (
        <CombinationDetail
          report={report}
          scanId={scan.id}
          index={route.index}
        />
      );
    case 'paths':
      return (
        <>
          {picker}
          <AttackPaths report={report} scanId={scan.id} />
        </>
      );
    case 'findings':
      return (
        <>
          {picker}
          <Findings report={report} scanId={scan.id} />
        </>
      );
    default:
      return (
        <>
          {picker}
          <Dashboard report={report} scan={scan} />
        </>
      );
  }
}

/**
 * Resolves a scan the history list does not carry. `GET /api/scans` returns the
 * newest hundred, so a bookmark or a shared link to an older scan is missing
 * from it while the scan itself is perfectly present — and concluding "not in
 * the local database" from that told the user their data was gone. The server
 * decides instead: a 404 here is the only thing that means absent.
 */
function ScanById({
  route,
  id,
  scans,
  onScanChange,
}: {
  route: Route;
  id: number;
  scans: ScanSummary[];
  onScanChange: (id: number) => void;
}) {
  const { state, reload } = useAsync<ScanSummary>(`scan:${id}`, () => api.scan(id));

  if (state.status === 'loading') return <Loading what={`scan #${id}`} />;
  if (state.status === 'error') {
    return (
      <section>
        <h1>Scan #{id} not found</h1>
        <p className="lede">{state.message}</p>
        <Empty
          headline={`${scans.length} scan${scans.length === 1 ? '' : 's'} are in the recent history.`}
        >
          It may have been recorded on another machine, or the database may have
          been reset.{' '}
          {scans[0] ? (
            <>
              Open the{' '}
              <a href={href({ view: 'dashboard', scanId: scans[0].id })}>
                most recent scan
              </a>{' '}
              instead.
            </>
          ) : null}
          <p>
            <button type="button" onClick={reload}>
              Try again
            </button>
          </p>
        </Empty>
      </section>
    );
  }

  // The picker lists the recent history plus this scan, which is older than all
  // of it — otherwise switching away would be possible and switching back
  // would not.
  return (
    <ScanScope
      route={route}
      scan={state.data}
      scans={[...scans, state.data]}
      onScanChange={onScanChange}
    />
  );
}

export function App() {
  const route = useRoute();
  const health = useAsync('health', api.health);
  const scans = useAsync('scans', api.scans);
  const scan = useScanJob();

  // The version and the entitlement come from the same single health fetch:
  // two header indicators must never disagree about what the server said.
  const healthy = health.state.status === 'ok' ? health.state.data : null;

  // A scan that finishes while the user is reading another view still has to
  // land in the history: without this the console keeps showing yesterday's
  // list and the new scan looks lost.
  const finishedScanID = scan.job?.state === 'done' ? scan.job.scan_id : 0;
  const reloadScans = scans.reload;
  useEffect(() => {
    if (finishedScanID > 0) reloadScans();
  }, [finishedScanID, reloadScans]);

  // Moving between views should park the keyboard at the top of the new content,
  // not leave focus on a link that no longer exists. The very first render is
  // not a navigation, though: stealing focus into <main> there would put the
  // skip link and the whole nav behind the user, reachable only by tabbing
  // backwards. So a cold load starts at the top of the document.
  const navigated = useRef(false);
  useEffect(() => {
    if (!navigated.current) {
      navigated.current = true;
      return;
    }
    window.scrollTo(0, 0);
    document.getElementById('main')?.focus({ preventScroll: true });
  }, [route.view, route.view === 'combination' ? route.index : -1]);

  const list = scans.state.status === 'ok' ? scans.state.data.scans : [];
  const scanless =
    route.view === 'newscan' || route.view === 'rules' || route.view === 'settings';
  const requestedId = scanless ? null : route.scanId ?? null;
  const active =
    list.find((s) => s.id === requestedId) ?? (requestedId === null ? list[0] : undefined);

  // `#/` is a convenience alias for "newest scan"; pin the real id so a reload
  // or a shared link keeps pointing at the same data.
  useEffect(() => {
    if (route.view === 'dashboard' && route.scanId === null && active) {
      replaceHash(href({ view: 'dashboard', scanId: active.id }));
    }
  }, [route.view, route.view === 'dashboard' ? route.scanId : 0, active?.id]);

  const goToScan = useCallback((id: number) => {
    window.location.hash = href({ view: 'dashboard', scanId: id });
  }, []);

  // Landing on the new scan's results is the end of that scan's story: the
  // header chip has done its job and would otherwise sit there pointing at the
  // page the user is already reading.
  const dismissScan = scan.dismiss;
  const onScanFinished = useCallback(
    (id: number) => {
      dismissScan();
      scans.reload();
      window.location.hash = href({ view: 'dashboard', scanId: id });
    },
    [scans, dismissScan],
  );

  let body: ReactNode;
  if (route.view === 'rules') {
    body = <Rules />;
  } else if (route.view === 'settings') {
    body = <Settings />;
  } else if (route.view === 'newscan') {
    body = <NewScan scan={scan} onFinished={onScanFinished} />;
  } else if (scans.state.status === 'loading') {
    body = <Loading what="scan history" />;
  } else if (scans.state.status === 'error') {
    body = (
      <ErrorBox
        what="the scan history"
        message={scans.state.message}
        detail={scans.state.detail}
        onRetry={scans.reload}
      />
    );
  } else if (list.length === 0) {
    body = (
      <section>
        <h1>No scans yet</h1>
        <p className="lede">
          osprey stores every scan locally in <code>~/.osprey/osprey.db</code>.
          Nothing has been recorded on this machine yet.
        </p>
        <Empty headline="Run the first scan to populate this console.">
          Start one from <a href={href({ view: 'newscan' })}>New scan</a> using an
          AWS profile already configured on this machine, or from the command
          line with <code>osprey scan aws</code>. A scan takes roughly half a
          minute.
        </Empty>
      </section>
    );
  } else if (!active && requestedId !== null) {
    body = (
      <ScanById
        route={route}
        id={requestedId}
        scans={list}
        onScanChange={goToScan}
      />
    );
  } else if (!active) {
    body = <Loading what="scan history" />;
  } else {
    body = (
      <ScanScope
        route={route}
        scan={active}
        scans={list}
        onScanChange={goToScan}
      />
    );
  }

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="topbar">
        <Brand version={healthy?.version ?? ''} />
        {/* requestedId covers the scan ScanById resolved from the server: it is
            a real scan whose id the history list simply does not carry, and the
            two scan-scoped links have to work there too. */}
        <Nav route={route} scanId={active?.id ?? requestedId} />
        {/* One rail for both indicators, so adding the entitlement chip does not
            fight the scan chip for the same right-hand corner. */}
        <div className="topbar-chips">
          <EntitleChip health={healthy} />
          <ScanIndicator scan={scan} onOpenResults={onScanFinished} />
        </div>
      </header>
      <main id="main" tabIndex={-1}>
        {body}
      </main>
      <footer className="site">
        <p>
          Everything on this page was computed on this machine from your own
          cloud account. The console makes no network requests except to the
          local osprey server; there is no telemetry.
        </p>
      </footer>
      {/*
        Outside <main> and mounted once, so a conversation survives navigation:
        the answer to "where is that finding" is usually a different view, and
        losing the question on the way there would defeat the panel.
      */}
      <Consult scanId={scanless ? null : active?.id ?? null} scan={scan} />
    </div>
  );
}
