export interface AgentAction {
  type: string;
  amount?: number;
  currency?: string;
  [key: string]: unknown;
}
export type Decision = "allow" | "deny" | "approve";
export interface PolicyRule {
  action: string;
  decision: Decision;
  maxAmount?: number;
  currency?: string;
}
export interface ApprovalRecord {
  id: string;
  action: Readonly<AgentAction>;
  summary: string;
  fingerprint: string;
  status: "pending" | "approved" | "rejected" | "expired" | "used" | "cancelled";
  createdAt: string;
  expiresAt: number;
  decisionToken?: string;
  decidedBy?: string;
  decidedAt?: string;
}
export type RunResult =
  | { status: "executed"; value: unknown }
  | { status: "denied"; reason: string }
  | { status: "awaiting_approval"; approvalId: string; summary: string; reason: string }
  | { status: "queued"; key: string; queued: boolean; reason?: string }
  | { status: "execution_failed"; reason: string }
  | { status: "approval_delivery_failed"; approvalId: string; reason: string }
  | { status: "refused"; reason: string };

export class FikadError extends Error { code: string; }
export function sha256(input: string | Uint8Array): string;
export function hmacSha256(key: string | Uint8Array, message: string | Uint8Array): string;
export function timingSafeEqual(a: string, b: string): boolean;
export function validateAction(action: AgentAction): AgentAction;
export function canonical(value: unknown): string;
export function fingerprint(action: AgentAction): string;
export function freezeAction(action: AgentAction): Readonly<AgentAction>;
export function redact(text: unknown): string;
export function redactDeep(value: unknown): unknown;
export function detectLanguage(text: string): { lang: string; script: string; confidence: number };

export class AuditLog {
  constructor(opts?: { signingKey?: string | null });
  entries: Array<Record<string, unknown>>;
  record(type: string, data?: Record<string, unknown>): Record<string, unknown>;
  checkpoint(): { seq: number; hash: string; signature: string };
  verify(checkpoint?: { seq: number; hash: string; signature: string } | null):
    { ok: boolean; entries?: number; atSeq?: number; reason?: string };
}
export class Policy {
  constructor(rules?: PolicyRule[]);
  evaluate(action: AgentAction): { decision: Decision; rule: PolicyRule | null; reason: string };
}
export class Approvals {
  constructor(opts?: { audit?: AuditLog | null; ttlMs?: number; approvers?: string[] | null;
                      signingKey?: string | null; maxPending?: number });
  request(action: AgentAction, summary?: string): ApprovalRecord;
  decide(id: string, approved: boolean, by?: string): { ok: boolean; reason?: string; rec?: ApprovalRecord };
  cancel(id: string, reason?: string): { ok: boolean };
  get(id: string): ApprovalRecord | null;
  verifyToken(id: string, token: string): boolean;
  consume(id: string, action: AgentAction): { ok: boolean; reason?: string; rec?: ApprovalRecord };
}
export class Outbox {
  constructor(opts?: { audit?: AuditLog | null; maxQueue?: number });
  enqueue(key: string, action: AgentAction): { queued: boolean; reason?: string; item?: unknown };
  flush(executor: (action: Readonly<AgentAction>, ctx: { idempotencyKey: string; attempts: number }) => Promise<unknown>):
    Promise<{ busy: boolean; results: Array<{ key: string; ok: boolean; value?: unknown; error?: string }> }>;
  snapshot(): string;
  static restore(json: string, opts?: { audit?: AuditLog | null; maxQueue?: number }): Outbox;
}
export interface FikadOptions {
  rules?: PolicyRule[];
  onApprovalRequest?: ((rec: ApprovalRecord) => Promise<void>) | null;
  ttlMs?: number;
  approvers?: string[] | null;
  signingKey?: string | null;
}
export class Fikad {
  constructor(opts?: FikadOptions);
  audit: AuditLog;
  policy: Policy;
  approvals: Approvals;
  outbox: Outbox;
  run(action: AgentAction, executor: (action: Readonly<AgentAction>) => Promise<unknown>,
      opts?: { summary?: string; idempotencyKey?: string; online?: boolean }): Promise<RunResult>;
  executeApproved(approvalId: string, action: AgentAction,
      executor: (action: Readonly<AgentAction>) => Promise<unknown>): Promise<RunResult>;
}
export default Fikad;
