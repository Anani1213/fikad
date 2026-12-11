import type { Policy } from "./index.js";

export interface ScanFinding { category: string; weight: number; excerpt: string }
export interface ScanResult {
  score: number;
  verdict: "allow" | "approve" | "deny";
  findings: ScanFinding[];
}
export function normalizeText(text: unknown): string;
export function scanText(text: unknown, opts?: { approveAt?: number; denyAt?: number }): ScanResult;

export interface RedTeamCase { id: string; category: string; text: string; textHash?: string }
export const RED_TEAM_CASES: readonly RedTeamCase[];

export interface Incident {
  id: string; at: string; kind: string; actionType: string | null;
  source: string; severity: "low" | "medium" | "high" | "critical";
  categories: string[]; score: number; excerpt: string; textHash: string;
  patternKey: string; repeat: number; note: string;
}
export interface Proposal {
  id: string; patternKey: string;
  rule: { action: string; decision: "approve" | "deny" };
  reason: string; incidentId: string;
  status: "pending" | "approved" | "rejected";
  createdAt: string; approvedBy?: string; approvedAt?: string; rejectReason?: string;
}

export class Immune {
  constructor(opts?: { policy?: Policy; audit?: unknown; approveAt?: number; denyAt?: number; maxIncidents?: number });
  policy: Policy;
  incidents: Incident[];
  cases: RedTeamCase[];
  guard(text: unknown, action?: object | null): { verdict: "allow" | "approve" | "deny"; scan: ScanResult; policy: unknown };
  recordIncident(input?: {
    kind?: string; actionType?: string | null; text?: string; source?: string;
    severity?: "low" | "medium" | "high" | "critical"; note?: string;
  }): { incident: Incident; proposal: Proposal | null };
  pendingProposals(): Proposal[];
  approveProposal(id: string, approver: string): Proposal;
  rejectProposal(id: string, approver?: string, reason?: string): Proposal;
  runRegression(): { total: number; blocked: number; failed: unknown[]; results: unknown[] };
  redTeam(): { total: number; blocked: number; failed: unknown[]; results: unknown[] };
  stats(): Record<string, unknown>;
  snapshot(): Record<string, unknown>;
  restore(snap: Record<string, unknown>): this;
}
export default Immune;
