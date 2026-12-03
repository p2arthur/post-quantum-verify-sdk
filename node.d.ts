import type { KeyObject } from 'node:crypto';
import type { InventoryReport } from './index.js';

export interface ProjectReport extends InventoryReport {
  coverage: { unreadableFiles: string[]; symlinksSkipped: number };
}
export interface TlsOptions {
  port?: number;
  serverName?: string;
  caFile?: string;
  opensslPath?: string;
  timeoutMs?: number;
}
export interface TlsProbe {
  status: 'verified' | 'timed-out' | 'certificate-error' | 'client-error' | 'failed';
  protocol: string | null;
  cipher: string | null;
  group: string | null;
  groupStatus: 'classical' | 'hybrid' | 'legacy-hybrid' | 'post-quantum' | 'unknown';
  signature: string | null;
  signatureStatus: 'classical' | 'hybrid' | 'post-quantum' | 'unknown';
}
export interface TlsReport {
  schemaVersion: 1;
  endpoint: { host: string; port: number; peerName: string };
  openssl: string;
  keyAgreement: 'hybrid-preferred' | 'post-quantum-preferred' | 'hybrid-available' | 'classical-observed' | 'inconclusive';
  preferred: TlsProbe;
  hybridOnly: TlsProbe;
  classicalOnly: TlsProbe;
}
export function scanProject(directory?: string, options?: { maxFileBytes?: number }): Promise<ProjectReport>;
export function verifyTls(host: string, options?: TlsOptions): Promise<TlsReport>;

export type ArtifactAlgorithm = 'ed25519' | 'ml-dsa-65';
export function signArtifact(bytes: Uint8Array, options: { algorithm: ArtifactAlgorithm; privateKey: KeyObject }): Uint8Array;
export function verifyArtifact(bytes: Uint8Array, options: { algorithm: ArtifactAlgorithm; publicKey: KeyObject; signature: Uint8Array }): boolean;

export interface ReportEvidence {
  name: string;
  note?: string;
  observedAt?: string;
}
export type ReportProjectInput = ReportEvidence & { revision?: string } & (
  | { directory: string; options?: { maxFileBytes?: number }; inventoryFile?: never; inventory?: never }
  | { inventoryFile: string; directory?: never; inventory?: never }
  | { inventory: InventoryReport | ProjectReport; directory?: never; inventoryFile?: never }
);
export type ReportTlsInput = ReportEvidence & (
  | { host: string; options?: TlsOptions; resultFile?: never; result?: never }
  | { resultFile: string; host?: never; result?: never }
  | { result: TlsReport; host?: never; resultFile?: never }
);
export interface ReportSshInput extends ReportEvidence {
  host: string;
  defaultKex?: string;
  hybridOnlyKex?: string;
  hostKey?: string;
}
export interface ReportManifest {
  title?: string;
  timeZone?: string;
  projects?: ReportProjectInput[];
  tls?: ReportTlsInput[];
  ssh?: ReportSshInput[];
  notes?: string[];
}
export interface ReportError { name: string; status: 'error'; error: string }
export interface ReportProject extends ReportEvidence {
  status: 'complete';
  evidence: 'source scan' | 'saved inventory';
  revision?: string;
  inventory: InventoryReport & Partial<Pick<ProjectReport, 'coverage'>>;
  migrations: import('./index.js').MigrationStep[];
}
export interface ReportTls extends ReportEvidence {
  status: 'complete';
  evidence: 'live TLS probe' | 'saved TLS result';
  result: TlsReport;
}
export interface ReportSsh extends ReportSshInput {
  status: 'complete';
  evidence: 'supplied SSH observation';
  defaultKexStatus: 'hybrid' | 'classical' | 'unknown';
  hybridOnlyKexStatus: 'hybrid' | 'classical' | 'unknown';
}
export interface ReportAction { title: string; target: string; evidence: string; verify: string }
export interface AssessmentReport {
  schemaVersion: 1;
  title: string;
  generatedAt: string;
  timeZone: string;
  projects: (ReportProject | ReportError)[];
  tls: (ReportTls | ReportError)[];
  ssh: (ReportSsh | ReportError)[];
  actions: ReportAction[];
  notes: string[];
  coverage: { errors: number; inconclusiveTls: number; unreadableFiles: number };
}
export function createReport(manifest: ReportManifest, options?: { baseDirectory?: string }): Promise<AssessmentReport>;
export function formatMarkdownReport(report: AssessmentReport, options?: { maxFindings?: number }): string;
