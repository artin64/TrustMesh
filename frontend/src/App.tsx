import { lazy } from "react";
import { createBrowserRouter, Link, Navigate } from "react-router-dom";
import { Layout } from "./components/Layout";
import { RequireAuth, RequirePermission } from "./lib/auth";
import AcceptInvitation from "./pages/AcceptInvitation";
import Login from "./pages/Login";
import OrganizationSetup from "./pages/OrganizationSetup";
import Register from "./pages/Register";
import ResetPassword from "./pages/ResetPassword";
const Acknowledgments = lazy(() => import("./pages/Acknowledgments"));
const AuditTimeline = lazy(() => import("./pages/AuditTimeline"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const EvidencePage = lazy(() => import("./pages/Evidence"));
const EvidenceCapsules = lazy(() => import("./pages/EvidenceCapsules"));
const IncidentDetails = lazy(() => import("./pages/IncidentDetails"));
const Incidents = lazy(() => import("./pages/Incidents"));
const Integration = lazy(() => import("./pages/Integration"));
const Handovers = lazy(() => import("./pages/Handovers"));
const Operations = lazy(() => import("./pages/Operations"));
const Members = lazy(() => import("./pages/Members"));
const Settings = lazy(() => import("./pages/Settings"));
const Verify = lazy(() => import("./pages/Verify"));

function NotFound() {
  return <div className="py-20 text-center"><p className="text-4xl font-semibold">404</p><p className="mt-2 text-mute">This page does not exist.</p><Link className="mt-4 inline-block text-brand-700 underline" to="/overview">Back to the dashboard</Link></div>;
}

export const router = createBrowserRouter([
  { path: "/login", element: <Login /> },
  { path: "/register", element: <Register /> },
  { path: "/reset-password", element: <ResetPassword /> },
  { path: "/invitations/accept", element: <AcceptInvitation /> },
  { path: "/setup", element: <RequireAuth requireOrg={false}><OrganizationSetup /></RequireAuth> },
  {
    element: <RequireAuth><Layout /></RequireAuth>,
    children: [
      { index: true, element: <Navigate to="/overview" replace /> },
      { path: "overview", element: <Dashboard /> },
      { path: "operations", element: <RequirePermission permission="telemetry:read"><Operations /></RequirePermission> },
      { path: "incidents", element: <RequirePermission permission="incident:read"><Incidents /></RequirePermission> },
      { path: "incidents/:id", element: <RequirePermission permission="incident:read"><IncidentDetails /></RequirePermission> },
      { path: "evidence", element: <RequirePermission permission="evidence:read"><EvidencePage /></RequirePermission> },
      { path: "capsules", element: <RequirePermission permission="evidence:read"><EvidenceCapsules /></RequirePermission> },
      { path: "handovers", element: <RequirePermission permission="handover:read"><Handovers /></RequirePermission> },
      { path: "verify", element: <RequirePermission permission="evidence:verify"><Verify /></RequirePermission> },
      { path: "acknowledgments", element: <RequirePermission permission="ack:read"><Acknowledgments /></RequirePermission> },
      { path: "audit", element: <RequirePermission permission="audit:read"><AuditTimeline /></RequirePermission> },
      { path: "members", element: <RequirePermission permission="member:read"><Members /></RequirePermission> },
      { path: "integration", element: <RequirePermission permission="integration:read"><Integration /></RequirePermission> },
      { path: "settings", element: <Settings /> },
      { path: "*", element: <NotFound /> },
    ],
  },
  { path: "*", element: <Navigate to="/overview" replace /> },
]);
