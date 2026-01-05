// Offline SQLite Database Module
// This replaces Supabase with local file-based storage

import Database from 'better-sqlite3'
import path from 'path'
import fs from 'fs'
import { v4 as uuidv4 } from 'uuid'

// Types
export interface Organization {
  id: string
  name: string
  source_type: 'internal' | 'external'
  created_at: string
  updated_at: string
}

export interface Report {
  id: string
  org_id: string
  org_name: string
  source_type: 'internal' | 'external'
  scan_start_date: string
  scan_end_date: string
  test_performed_at: string
  version: string
  document_type: string
  assessee: string | null
  assessor: string | null
  reviewer: string | null
  approver: string | null
  created_by: string | null
  original_filename: string | null
  file_size: number | null
  total_ips_tested: number
  total_vulnerabilities: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
  zero_day_count: number
  iteration_number: number
  previous_report_id: string | null
  status: 'processing' | 'completed' | 'failed'
  created_at: string
  updated_at: string
}

export interface ReportHost {
  id: string
  report_id: string
  ip_address: string
  hostname: string | null
  scan_status: 'completed' | 'failed' | 'timeout' | 'unreachable'
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
  total_vulnerabilities: number
  created_at: string
}

export interface Vulnerability {
  id: string
  report_id: string
  host_id: string
  host_ip: string
  cve_id: string | null
  plugin_id: string | null
  vulnerability_name: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational'
  cvss_score: number | null
  cvss_vector: string | null
  description: string | null
  solution: string | null
  fix_recommendation: string | null
  port: number | null
  protocol: string | null
  service: string | null
  is_zero_day: boolean
  is_exploitable: boolean
  plugin_family: string | null
  plugin_output: string | null
  first_found: string
  last_seen: string
  created_at: string
}

// Database path
const DATA_DIR = path.join(process.cwd(), 'data')
const DB_PATH = path.join(DATA_DIR, 'nessus.db')

// Singleton database instance
let db: Database.Database | null = null

// Get or create database instance
export function getDatabase(): Database.Database {
  if (!db) {
    // Ensure data directory exists
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true })
    }

    db = new Database(DB_PATH)
    db.pragma('journal_mode = WAL')
    
    // Initialize schema
    initializeSchema(db)
  }
  return db
}

// Initialize database schema
function initializeSchema(database: Database.Database) {
  database.exec(`
    -- Organizations table
    CREATE TABLE IF NOT EXISTS organizations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      source_type TEXT NOT NULL CHECK (source_type IN ('internal', 'external')),
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    );

    -- Reports table
    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      org_name TEXT NOT NULL,
      source_type TEXT NOT NULL CHECK (source_type IN ('internal', 'external')),
      scan_start_date TEXT NOT NULL,
      scan_end_date TEXT NOT NULL,
      test_performed_at TEXT NOT NULL DEFAULT 'onsite',
      version TEXT DEFAULT '1.0',
      document_type TEXT DEFAULT 'Vulnerability Assessment Report',
      assessee TEXT,
      assessor TEXT,
      reviewer TEXT,
      approver TEXT,
      created_by TEXT,
      original_filename TEXT,
      file_size INTEGER,
      total_ips_tested INTEGER DEFAULT 0,
      total_vulnerabilities INTEGER DEFAULT 0,
      critical_count INTEGER DEFAULT 0,
      high_count INTEGER DEFAULT 0,
      medium_count INTEGER DEFAULT 0,
      low_count INTEGER DEFAULT 0,
      info_count INTEGER DEFAULT 0,
      zero_day_count INTEGER DEFAULT 0,
      iteration_number INTEGER DEFAULT 1,
      previous_report_id TEXT,
      status TEXT DEFAULT 'processing' CHECK (status IN ('processing', 'completed', 'failed')),
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
    );

    -- Report hosts table
    CREATE TABLE IF NOT EXISTS report_hosts (
      id TEXT PRIMARY KEY,
      report_id TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      hostname TEXT,
      scan_status TEXT DEFAULT 'completed' CHECK (scan_status IN ('completed', 'failed', 'timeout', 'unreachable')),
      critical_count INTEGER DEFAULT 0,
      high_count INTEGER DEFAULT 0,
      medium_count INTEGER DEFAULT 0,
      low_count INTEGER DEFAULT 0,
      info_count INTEGER DEFAULT 0,
      total_vulnerabilities INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE,
      UNIQUE(report_id, ip_address)
    );

    -- Vulnerabilities table
    CREATE TABLE IF NOT EXISTS vulnerabilities (
      id TEXT PRIMARY KEY,
      report_id TEXT NOT NULL,
      host_id TEXT NOT NULL,
      host_ip TEXT NOT NULL,
      cve_id TEXT,
      plugin_id TEXT,
      vulnerability_name TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
      cvss_score REAL,
      cvss_vector TEXT,
      description TEXT,
      solution TEXT,
      fix_recommendation TEXT,
      port INTEGER,
      protocol TEXT,
      service TEXT,
      is_zero_day INTEGER DEFAULT 0,
      is_exploitable INTEGER DEFAULT 0,
      plugin_family TEXT,
      plugin_output TEXT,
      first_found TEXT DEFAULT (datetime('now')),
      last_seen TEXT DEFAULT (datetime('now')),
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE,
      FOREIGN KEY (host_id) REFERENCES report_hosts(id) ON DELETE CASCADE
    );

    -- Indexes for performance
    CREATE INDEX IF NOT EXISTS idx_reports_org_id ON reports(org_id);
    CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
    CREATE INDEX IF NOT EXISTS idx_report_hosts_report_id ON report_hosts(report_id);
    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_report_id ON vulnerabilities(report_id);
    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_host_id ON vulnerabilities(host_id);
    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
  `)
}

// ===================
// ORGANIZATIONS
// ===================

export function getOrganizations(sourceType?: 'internal' | 'external'): Organization[] {
  return getAllOrganizations(sourceType)
}

export function getAllOrganizations(sourceType?: 'internal' | 'external'): Organization[] {
  const db = getDatabase()
  if (sourceType) {
    return db.prepare('SELECT * FROM organizations WHERE source_type = ? ORDER BY name').all(sourceType) as Organization[]
  }
  return db.prepare('SELECT * FROM organizations ORDER BY name').all() as Organization[]
}

export function getOrganizationById(id: string): Organization | null {
  const db = getDatabase()
  return db.prepare('SELECT * FROM organizations WHERE id = ?').get(id) as Organization | null
}

export function getOrganizationByNameAndType(name: string, sourceType: string): Organization | null {
  const db = getDatabase()
  return db.prepare('SELECT * FROM organizations WHERE LOWER(name) = LOWER(?) AND source_type = ?').get(name, sourceType) as Organization | null
}

export function createOrganization(name: string, sourceType: 'internal' | 'external'): Organization {
  const db = getDatabase()
  const id = uuidv4()
  const now = new Date().toISOString()
  
  db.prepare(`
    INSERT INTO organizations (id, name, source_type, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(id, name, sourceType, now, now)
  
  return getOrganizationById(id)!
}

// ===================
// REPORTS
// ===================

export function getAllReports(): Report[] {
  const db = getDatabase()
  return db.prepare('SELECT * FROM reports ORDER BY created_at DESC').all() as Report[]
}

export function getReportsByOrgId(orgId: string): Report[] {
  const db = getDatabase()
  return db.prepare('SELECT * FROM reports WHERE org_id = ? ORDER BY created_at DESC').all(orgId) as Report[]
}

export function getReportById(id: string): Report | null {
  const db = getDatabase()
  return db.prepare('SELECT * FROM reports WHERE id = ?').get(id) as Report | null
}

export function getLatestReportByOrgId(orgId: string): Report | null {
  const db = getDatabase()
  return db.prepare(`
    SELECT * FROM reports 
    WHERE org_id = ? AND status = 'completed'
    ORDER BY iteration_number DESC 
    LIMIT 1
  `).get(orgId) as Report | null
}

export function createReport(data: Partial<Report>): Report {
  const db = getDatabase()
  const id = uuidv4()
  const now = new Date().toISOString()
  
  db.prepare(`
    INSERT INTO reports (
      id, org_id, org_name, source_type, scan_start_date, scan_end_date,
      test_performed_at, assessee, assessor, reviewer, approver, created_by,
      original_filename, file_size, iteration_number, previous_report_id, status,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    data.org_id,
    data.org_name,
    data.source_type,
    data.scan_start_date,
    data.scan_end_date,
    data.test_performed_at || 'onsite',
    data.assessee || null,
    data.assessor || null,
    data.reviewer || null,
    data.approver || null,
    data.created_by || null,
    data.original_filename || null,
    data.file_size || null,
    data.iteration_number || 1,
    data.previous_report_id || null,
    data.status || 'processing',
    now,
    now
  )
  
  return getReportById(id)!
}

export function updateReport(id: string, data: Partial<Report>): Report | null {
  const db = getDatabase()
  const now = new Date().toISOString()
  
  const fields: string[] = []
  const values: unknown[] = []
  
  Object.entries(data).forEach(([key, value]) => {
    if (key !== 'id' && key !== 'created_at') {
      fields.push(`${key} = ?`)
      values.push(value)
    }
  })
  
  fields.push('updated_at = ?')
  values.push(now)
  values.push(id)
  
  db.prepare(`UPDATE reports SET ${fields.join(', ')} WHERE id = ?`).run(...values)
  
  return getReportById(id)
}

export function deleteReport(id: string): void {
  const db = getDatabase()
  db.prepare('DELETE FROM reports WHERE id = ?').run(id)
}

// ===================
// REPORT HOSTS
// ===================

export function getHostsByReportId(reportId: string): ReportHost[] {
  const db = getDatabase()
  return db.prepare('SELECT * FROM report_hosts WHERE report_id = ? ORDER BY ip_address').all(reportId) as ReportHost[]
}

export function getHostById(id: string): ReportHost | null {
  const db = getDatabase()
  return db.prepare('SELECT * FROM report_hosts WHERE id = ?').get(id) as ReportHost | null
}

export function createHost(data: Partial<ReportHost>): ReportHost {
  const db = getDatabase()
  const id = uuidv4()
  const now = new Date().toISOString()
  
  db.prepare(`
    INSERT INTO report_hosts (id, report_id, ip_address, hostname, scan_status, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, data.report_id, data.ip_address, data.hostname || null, data.scan_status || 'completed', now)
  
  return getHostById(id)!
}

export function createHostsBatch(hosts: Partial<ReportHost>[]): ReportHost[] {
  const db = getDatabase()
  const now = new Date().toISOString()
  
  const insert = db.prepare(`
    INSERT INTO report_hosts (id, report_id, ip_address, hostname, scan_status, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `)
  
  const insertMany = db.transaction((items: Partial<ReportHost>[]) => {
    const results: string[] = []
    for (const item of items) {
      const id = uuidv4()
      insert.run(id, item.report_id, item.ip_address, item.hostname || null, item.scan_status || 'completed', now)
      results.push(id)
    }
    return results
  })
  
  const ids = insertMany(hosts)
  return ids.map(id => getHostById(id)!)
}

export function updateHostCounts(hostId: string): void {
  const db = getDatabase()
  
  db.prepare(`
    UPDATE report_hosts SET
      total_vulnerabilities = (SELECT COUNT(*) FROM vulnerabilities WHERE host_id = ?),
      critical_count = (SELECT COUNT(*) FROM vulnerabilities WHERE host_id = ? AND severity = 'critical'),
      high_count = (SELECT COUNT(*) FROM vulnerabilities WHERE host_id = ? AND severity = 'high'),
      medium_count = (SELECT COUNT(*) FROM vulnerabilities WHERE host_id = ? AND severity = 'medium'),
      low_count = (SELECT COUNT(*) FROM vulnerabilities WHERE host_id = ? AND severity = 'low'),
      info_count = (SELECT COUNT(*) FROM vulnerabilities WHERE host_id = ? AND severity = 'informational')
    WHERE id = ?
  `).run(hostId, hostId, hostId, hostId, hostId, hostId, hostId)
}

// ===================
// VULNERABILITIES
// ===================

export function getVulnerabilitiesByReportId(reportId: string): Vulnerability[] {
  const db = getDatabase()
  const vulns = db.prepare('SELECT * FROM vulnerabilities WHERE report_id = ? ORDER BY host_ip').all(reportId) as unknown[]
  return vulns.map(v => ({
    ...v as Vulnerability,
    is_zero_day: Boolean((v as Vulnerability).is_zero_day),
    is_exploitable: Boolean((v as Vulnerability).is_exploitable)
  }))
}

export function getVulnerabilitiesByHostId(hostId: string): Vulnerability[] {
  const db = getDatabase()
  const vulns = db.prepare('SELECT * FROM vulnerabilities WHERE host_id = ? ORDER BY cvss_score DESC').all(hostId) as unknown[]
  return vulns.map(v => ({
    ...v as Vulnerability,
    is_zero_day: Boolean((v as Vulnerability).is_zero_day),
    is_exploitable: Boolean((v as Vulnerability).is_exploitable)
  }))
}

export function getVulnerabilitiesByHostIp(reportId: string, hostIp: string): Vulnerability[] {
  const db = getDatabase()
  const vulns = db.prepare('SELECT * FROM vulnerabilities WHERE report_id = ? AND host_ip = ? ORDER BY cvss_score DESC').all(reportId, hostIp) as unknown[]
  return vulns.map(v => ({
    ...v as Vulnerability,
    is_zero_day: Boolean((v as Vulnerability).is_zero_day),
    is_exploitable: Boolean((v as Vulnerability).is_exploitable)
  }))
}

export function createVulnerability(data: Partial<Vulnerability>): Vulnerability {
  const db = getDatabase()
  const id = uuidv4()
  const now = new Date().toISOString()
  
  db.prepare(`
    INSERT INTO vulnerabilities (
      id, report_id, host_id, host_ip, cve_id, plugin_id, vulnerability_name,
      severity, cvss_score, cvss_vector, description, solution, fix_recommendation,
      port, protocol, service, is_zero_day, is_exploitable, plugin_family, plugin_output,
      first_found, last_seen, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    data.report_id,
    data.host_id,
    data.host_ip,
    data.cve_id || null,
    data.plugin_id || null,
    data.vulnerability_name,
    data.severity,
    data.cvss_score || null,
    data.cvss_vector || null,
    data.description || null,
    data.solution || null,
    data.fix_recommendation || null,
    data.port || null,
    data.protocol || null,
    data.service || null,
    data.is_zero_day ? 1 : 0,
    data.is_exploitable ? 1 : 0,
    data.plugin_family || null,
    data.plugin_output || null,
    now,
    now,
    now
  )
  
  return db.prepare('SELECT * FROM vulnerabilities WHERE id = ?').get(id) as Vulnerability
}

export function createVulnerabilitiesBatch(vulnerabilities: Partial<Vulnerability>[]): void {
  const db = getDatabase()
  const now = new Date().toISOString()
  
  const insert = db.prepare(`
    INSERT INTO vulnerabilities (
      id, report_id, host_id, host_ip, cve_id, plugin_id, vulnerability_name,
      severity, cvss_score, cvss_vector, description, solution, fix_recommendation,
      port, protocol, service, is_zero_day, is_exploitable, plugin_family, plugin_output,
      first_found, last_seen, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)
  
  const insertMany = db.transaction((items: Partial<Vulnerability>[]) => {
    for (const data of items) {
      insert.run(
        uuidv4(),
        data.report_id,
        data.host_id,
        data.host_ip,
        data.cve_id || null,
        data.plugin_id || null,
        data.vulnerability_name,
        data.severity,
        data.cvss_score || null,
        data.cvss_vector || null,
        data.description || null,
        data.solution || null,
        data.fix_recommendation || null,
        data.port || null,
        data.protocol || null,
        data.service || null,
        data.is_zero_day ? 1 : 0,
        data.is_exploitable ? 1 : 0,
        data.plugin_family || null,
        data.plugin_output || null,
        now,
        now,
        now
      )
    }
  })
  
  insertMany(vulnerabilities)
}

// ===================
// AGGREGATIONS
// ===================

export function updateReportCounts(reportId: string): void {
  const db = getDatabase()
  
  db.prepare(`
    UPDATE reports SET
      total_ips_tested = (SELECT COUNT(*) FROM report_hosts WHERE report_id = ?),
      total_vulnerabilities = (SELECT COUNT(*) FROM vulnerabilities WHERE report_id = ?),
      critical_count = (SELECT COUNT(*) FROM vulnerabilities WHERE report_id = ? AND severity = 'critical'),
      high_count = (SELECT COUNT(*) FROM vulnerabilities WHERE report_id = ? AND severity = 'high'),
      medium_count = (SELECT COUNT(*) FROM vulnerabilities WHERE report_id = ? AND severity = 'medium'),
      low_count = (SELECT COUNT(*) FROM vulnerabilities WHERE report_id = ? AND severity = 'low'),
      info_count = (SELECT COUNT(*) FROM vulnerabilities WHERE report_id = ? AND severity = 'informational'),
      zero_day_count = (SELECT COUNT(*) FROM vulnerabilities WHERE report_id = ? AND is_zero_day = 1),
      updated_at = datetime('now')
    WHERE id = ?
  `).run(reportId, reportId, reportId, reportId, reportId, reportId, reportId, reportId, reportId)
}

export function getOrganizationsWithReportStats(sourceType?: 'internal' | 'external'): (Organization & { report_count: number })[] {
  const db = getDatabase()
  
  let query = `
    SELECT 
      o.*,
      (SELECT COUNT(*) FROM reports r WHERE r.org_id = o.id AND r.status = 'completed') as report_count
    FROM organizations o
  `
  
  if (sourceType) {
    query += ` WHERE o.source_type = ?`
    query += ` ORDER BY o.name`
    return db.prepare(query).all(sourceType) as (Organization & { report_count: number })[]
  }
  
  query += ` ORDER BY o.name`
  return db.prepare(query).all() as (Organization & { report_count: number })[]
}

// Get hosts with vulnerability details for a report
export function getHostsWithVulnerabilities(reportId: string) {
  const db = getDatabase()
  const hosts = getHostsByReportId(reportId)
  
  return hosts.map(host => {
    const vulns = getVulnerabilitiesByHostId(host.id)
    return {
      ...host,
      vulnerabilities: vulns
    }
  })
}

// Close database connection
export function closeDatabase(): void {
  if (db) {
    db.close()
    db = null
  }
}
