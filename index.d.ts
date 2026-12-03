export type CryptoStatus = 'classical' | 'review' | 'hybrid' | 'legacy-hybrid' | 'post-quantum' | 'symmetric'
export type CryptoUse = 'signature' | 'mac' | 'encryption' | 'key-establishment' | 'public-key' | 'hash-or-mac' | 'wallet' | 'authentication'
export type Migration = 'tls' | 'ssh' | 'jwt' | 'signature' | 'encryption' | 'wallet' | 'key-inventory'
export interface SourceFile { path: string; text: string }
export interface Location { path: string; line: number }
export interface Finding {
  id: string;
  use: CryptoUse;
  status: CryptoStatus;
  priority: 'high' | 'medium' | 'review' | 'info';
  algorithm: string;
  migration: Migration | null;
  location: Location;
}
export interface InventoryReport {
  schemaVersion: 1;
  filesScanned: number;
  filesSkipped: number;
  counts: Record<CryptoStatus, number>;
  findings: Finding[];
}
export interface MigrationStep {
  migration: Migration;
  title: string;
  steps: string[];
  verify: string;
  rollback: string;
  sources: string[];
  evidence: (Location & { id: string })[];
}
export type NginxPlan = { prerequisites: string[] } & (
  | { status: 'manual'; reason: string }
  | { status: 'already-configured'; line: number; groups: string }
  | { status: 'update'; line: number; before: string; after: string; updatedText: string }
)
export function inspectSources(files: Iterable<SourceFile>): InventoryReport;
export function planMigration(report: Pick<InventoryReport, 'findings'>): MigrationStep[];
export function planNginxTlsUpgrade(source: string): NginxPlan;
