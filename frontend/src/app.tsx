import { useQueryClient } from "@tanstack/react-query";
import { Component, useState, type ReactNode } from "react";
import { Link, Navigate, NavLink, Outlet, Route, Routes, useLocation } from "react-router";
import { api, unwrap } from "./api/client";
import { words } from "./labels";
import { AnalysisRunPage, AnalysisRunsPage } from "./pages/analysis";
import { AuditPage, CompliancePage, ComponentPage, UsersPage } from "./pages/admin";
import { CampaignPage, CampaignsPage, CandidatePage, ResearchPage } from "./pages/discovery";
import { ChainPage, ChainsPage, ProtocolPage, ProtocolsPage } from "./pages/explore";
import { ContractPage, ContractsPage } from "./pages/contracts";
import { AiRunPage, FindingPage, FindingsPage } from "./pages/findings";
import { JobPage, JobsPage } from "./pages/jobs";
import { LoginPage } from "./pages/login";
import { LimitsPage, OverviewPage } from "./pages/overview";
import { ProgramPage, ProgramsPage } from "./pages/programs";
import { ProvidersPage } from "./pages/providers";
import { NewReportPage, ReportPage, ReportsPage } from "./pages/reports";
import { SmallProjectsPage } from "./pages/small";
import { SnapshotPage } from "./pages/snapshot";
import { ValidationRunPage, ValidationRunsPage } from "./pages/validation";
import { endSession, MeContext, useCan, useMe, useSessionQuery } from "./session";
import { useExecution } from "./system";
import { Notice, Page } from "./ui/basics";
import { Problem } from "./ui/query";

const NAVIGATION: { group: string; items: [path: string, label: string, permission?: string][] }[] = [
  {
    group: "Monitor",
    items: [
      ["/", "Overview"],
      ["/jobs", "Jobs"],
    ],
  },
  {
    group: "Explore",
    items: [
      ["/small-projects", "Small projects"],
      ["/chains", "Chains"],
      ["/protocols", "Protocols"],
      ["/contracts", "Contracts"],
      ["/research", "Candidates"],
      ["/campaigns", "Campaigns"],
    ],
  },
  {
    group: "Assess",
    items: [
      ["/analysis-runs", "Analysis runs"],
      ["/findings", "Findings"],
      ["/validation-runs", "Validation"],
    ],
  },
  {
    group: "Disclose",
    items: [
      ["/programs", "Programmes"],
      ["/reports", "Reports"],
    ],
  },
  {
    group: "Administer",
    items: [
      ["/admin/providers", "Providers", "providers.manage"],
      ["/admin/compliance", "Licences", "compliance.read"],
      ["/admin/audit", "Audit log", "audit.read"],
      ["/admin/users", "Users", "users.manage"],
    ],
  },
];

function Navigation({ close }: { close: () => void }) {
  const can = useCan();
  return NAVIGATION.map(({ group, items }) => {
    const shown = items.filter(([, , permission]) => !permission || can(permission));
    if (shown.length === 0) return null;
    return (
      <div key={group} className="nav-group">
        <h2 id={`nav-${group}`}>{group}</h2>
        <ul aria-labelledby={`nav-${group}`}>
          {shown.map(([path, label]) => (
            <li key={path}>
              <NavLink to={path} end={path === "/"} onClick={close}>
                {label}
              </NavLink>
            </li>
          ))}
        </ul>
      </div>
    );
  });
}

/** Always visible: what this host cannot do. */
function ExecutionNote() {
  const execution = useExecution();
  if (!execution.data || execution.data.isolated_execution_available) return null;
  return (
    <p className="side-note">
      <strong>Isolated execution is not available.</strong> Slither and contract tests are blocked.{" "}
      <Link to="/limits">Why</Link>
    </p>
  );
}

function SignOut() {
  const client = useQueryClient();
  const [error, setError] = useState<Error | null>(null);
  return (
    <>
      <button
        type="button"
        className="plain"
        onClick={() => {
          unwrap(api.POST("/api/v1/auth/logout")).then(
            () => endSession(client),
            (reason: unknown) => setError(reason as Error),
          );
        }}
      >
        Sign out
      </button>
      {error && <Problem error={error} />}
    </>
  );
}

function Shell() {
  const me = useMe();
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="side">
        <div className="brand">
          <Link to="/">Sentinel</Link>
          <button
            type="button"
            className="menu"
            aria-expanded={open}
            aria-controls="nav"
            onClick={() => setOpen(!open)}
          >
            Menu
          </button>
        </div>
        <nav id="nav" aria-label="Main" className={open ? "open" : ""}>
          <Navigation close={() => setOpen(false)} />
          <ExecutionNote />
          <div className="who">
            <span>
              {me.user.display_name}
              <small>{words(me.user.role)}</small>
            </span>
            <SignOut />
          </div>
        </nav>
      </header>
      <main id="main" tabIndex={-1}>
        <Boundary key={pathname}>
          <Outlet />
        </Boundary>
      </main>
    </div>
  );
}

/** A fault in one page leaves the navigation usable. */
class Boundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  override state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  override render() {
    if (!this.state.error) return this.props.children;
    return (
      <Page title="This page could not be shown">
        <Problem error={this.state.error} />
      </Page>
    );
  }
}

/** Explains a missing permission. The server refuses the same request on its own. */
function Needs({ permission, children }: { permission: string; children: ReactNode }) {
  const can = useCan();
  if (can(permission)) return children;
  return (
    <Page title="You may not see this">
      <Notice tone="warn" title={`Your role lacks the permission “${permission}”`}>
        An administrator assigns roles.
      </Notice>
    </Page>
  );
}

function SignedIn() {
  const session = useSessionQuery();
  const location = useLocation();
  if (session.data) {
    return (
      <MeContext value={session.data}>
        <Shell />
      </MeContext>
    );
  }
  if (session.data === null)
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return (
    <main className="alone">
      {session.error ? (
        <Problem error={session.error} retry={session.refetch} />
      ) : (
        <p className="loading" role="status">
          Loading Sentinel…
        </p>
      )}
    </main>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<SignedIn />}>
        <Route index element={<OverviewPage />} />
        <Route path="/limits" element={<LimitsPage />} />
        <Route path="/jobs" element={<JobsPage />} />
        <Route path="/jobs/:id" element={<JobPage />} />
        <Route path="/small-projects" element={<SmallProjectsPage />} />
        <Route path="/chains" element={<ChainsPage />} />
        <Route path="/chains/:id" element={<ChainPage />} />
        <Route path="/protocols" element={<ProtocolsPage />} />
        <Route path="/protocols/:id" element={<ProtocolPage />} />
        <Route path="/contracts" element={<ContractsPage />} />
        <Route path="/contracts/:id" element={<ContractPage />} />
        <Route path="/contracts/:id/snapshots/:sid" element={<SnapshotPage />} />
        <Route path="/research" element={<ResearchPage />} />
        <Route path="/research/:id" element={<CandidatePage />} />
        <Route path="/campaigns" element={<CampaignsPage />} />
        <Route path="/campaigns/:id" element={<CampaignPage />} />
        <Route path="/analysis-runs" element={<AnalysisRunsPage />} />
        <Route path="/analysis-runs/:id" element={<AnalysisRunPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/findings/:id" element={<FindingPage />} />
        <Route path="/ai/runs/:id" element={<AiRunPage />} />
        <Route path="/validation-runs" element={<ValidationRunsPage />} />
        <Route path="/validation-runs/:id" element={<ValidationRunPage />} />
        <Route path="/programs" element={<ProgramsPage />} />
        <Route path="/programs/:id" element={<ProgramPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route
          path="/reports/new"
          element={
            <Needs permission="report.edit">
              <NewReportPage />
            </Needs>
          }
        />
        <Route path="/reports/:id" element={<ReportPage />} />
        <Route
          path="/admin/providers"
          element={
            <Needs permission="providers.manage">
              <ProvidersPage />
            </Needs>
          }
        />
        <Route
          path="/admin/compliance"
          element={
            <Needs permission="compliance.read">
              <CompliancePage />
            </Needs>
          }
        />
        <Route
          path="/admin/compliance/:id"
          element={
            <Needs permission="compliance.read">
              <ComponentPage />
            </Needs>
          }
        />
        <Route
          path="/admin/audit"
          element={
            <Needs permission="audit.read">
              <AuditPage />
            </Needs>
          }
        />
        <Route
          path="/admin/users"
          element={
            <Needs permission="users.manage">
              <UsersPage />
            </Needs>
          }
        />
        <Route
          path="*"
          element={
            <Page title="Page not found">
              <p>
                Nothing is at this address. <Link to="/">Go to the overview</Link>.
              </p>
            </Page>
          }
        />
      </Route>
    </Routes>
  );
}
