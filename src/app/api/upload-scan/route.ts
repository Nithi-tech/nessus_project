import { NextRequest, NextResponse } from 'next/server'
import * as db from '@/lib/database'
import Papa from 'papaparse'
import { z } from 'zod'
import { parseNessusXML, isNessusXML } from '@/lib/parsers/nessus-parser'
import { 
  parseSARIF, 
  parseBurpXML, 
  parseZAPReport, 
  parseNucleiJSON,
  parseQualysXML,
  parseOpenVASXML,
  type ParsedVulnerability,
  type ParsedHost 
} from '@/lib/parsers/multi-format-parser'
import { 
  enrichVulnerabilities, 
  cvssToSeverity
} from '@/lib/vulnerability-intel'
import { 
  deduplicateVulnerabilities, 
  createDuplicateChecker
} from '@/lib/duplicate-detection'
import { quickZeroDayCheck } from '@/lib/zero-day-detection'

// Validation schemas
const FormDataSchema = z.object({
  sourceType: z.enum(['internal', 'external']),
  organizationId: z.string().optional(),
  organizationName: z.string().min(1),
  assessee: z.string().min(1),
  assessor: z.string().min(1),
  reviewer: z.string().min(1),
  approver: z.string().min(1),
  scanStartDate: z.string(),
  scanEndDate: z.string(),
  testPerformedAt: z.string().min(1),
  enableEnrichment: z.boolean().optional(),
  enableDeduplication: z.boolean().optional(),
})

// Types
type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'

interface HostData {
  ip_address: string
  hostname: string | null
  scan_status: 'completed' | 'failed' | 'timeout' | 'unreachable'
}

interface VulnerabilityData {
  report_id: string
  host_id?: string
  host_ip: string
  cve_id: string | null
  plugin_id: string | null
  vulnerability_name: string
  severity: Severity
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
  epss_score?: number | null
  is_in_kev?: boolean
}

// Supported file extensions
const SUPPORTED_EXTENSIONS = ['.csv', '.nessus', '.xml', '.json', '.sarif'];

/**
 * Detect file type from content and extension
 */
function detectFileType(filename: string, content: string): string {
  const ext = filename.toLowerCase().split('.').pop() || '';
  const contentStart = content.substring(0, 2000).toLowerCase();
  
  // Nessus XML
  if (ext === 'nessus' || isNessusXML(content)) {
    return 'nessus';
  }
  
  // SARIF
  if (ext === 'sarif' || (contentStart.includes('"$schema"') && contentStart.includes('sarif'))) {
    return 'sarif';
  }
  
  // Burp Suite XML
  if (contentStart.includes('<issues') && contentStart.includes('burp')) {
    return 'burp';
  }
  
  // OWASP ZAP
  if (contentStart.includes('owasp zap') || contentStart.includes('<alertitem>') ||
      (contentStart.includes('"site"') && contentStart.includes('"alerts"'))) {
    return 'zap';
  }
  
  // Nuclei JSON
  if (contentStart.includes('"template-id"') || contentStart.includes('"matched-at"') ||
      filename.toLowerCase().includes('nuclei')) {
    return 'nuclei';
  }
  
  // Qualys XML
  if (contentStart.includes('<qualys') || contentStart.includes('<vuln_details')) {
    return 'qualys';
  }
  
  // OpenVAS/GVM XML
  if (contentStart.includes('<report') && contentStart.includes('<result') && 
      (contentStart.includes('openvas') || contentStart.includes('gvm'))) {
    return 'openvas';
  }
  
  // Generic XML with vulnerability data
  if (ext === 'xml' && contentStart.includes('<')) {
    return 'generic-xml';
  }
  
  // Generic JSON
  if (ext === 'json' && (contentStart.startsWith('{') || contentStart.startsWith('['))) {
    return 'generic-json';
  }
  
  // CSV (default for backward compatibility)
  if (ext === 'csv') {
    return 'csv';
  }
  
  return 'unknown';
}

export async function POST(request: NextRequest) {
  try {
    // Parse FormData
    const formData = await request.formData()
    const scanFile = formData.get('csvFile') as File || formData.get('scanFile') as File
    const formDataJson = formData.get('formData') as string

    if (!scanFile || !formDataJson) {
      return NextResponse.json(
        { error: 'Missing required files or data' },
        { status: 400 }
      )
    }

    // Validate form data
    const parsedFormData = FormDataSchema.parse(JSON.parse(formDataJson))
    const enableEnrichment = parsedFormData.enableEnrichment ?? false
    const enableDeduplication = parsedFormData.enableDeduplication ?? true
    
    // Manual validation for organizationId
    if (parsedFormData.organizationId === '') {
      parsedFormData.organizationId = undefined
    } else if (parsedFormData.organizationId) {
      const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
      if (!uuidRegex.test(parsedFormData.organizationId)) {
        return NextResponse.json(
          { error: 'Invalid organization ID format' },
          { status: 400 }
        )
      }
    }
    
    // Validate file extension
    const fileName = scanFile.name.toLowerCase()
    const hasValidExtension = SUPPORTED_EXTENSIONS.some(ext => fileName.endsWith(ext))
    
    if (!hasValidExtension) {
      return NextResponse.json(
        { error: `Unsupported file format. Supported formats: ${SUPPORTED_EXTENSIONS.join(', ')}` },
        { status: 400 }
      )
    }

    if (scanFile.size > 50 * 1024 * 1024) { // 50MB limit for XML files
      return NextResponse.json(
        { error: 'File size must be less than 50MB' },
        { status: 400 }
      )
    }

    // Read file content
    const fileContent = await scanFile.text()
    
    // Detect file type
    const fileType = detectFileType(scanFile.name, fileContent)
    console.log(`Detected file type: ${fileType} for file: ${scanFile.name}`)

    // Parse based on file type
    let hosts: HostData[] = []
    let vulnerabilities: VulnerabilityData[] = []
    let parseMetadata: Record<string, unknown> = {}

    switch (fileType) {
      case 'nessus':
        const nessusResult = parseNessusFile(fileContent)
        hosts = nessusResult.hosts
        vulnerabilities = nessusResult.vulnerabilities
        parseMetadata = { format: 'nessus', ...nessusResult.metadata }
        break
        
      case 'sarif':
        const sarifResult = parseSARIFFile(fileContent)
        hosts = sarifResult.hosts
        vulnerabilities = sarifResult.vulnerabilities
        parseMetadata = { format: 'sarif', ...sarifResult.metadata }
        break
        
      case 'burp':
        const burpResult = parseBurpFile(fileContent)
        hosts = burpResult.hosts
        vulnerabilities = burpResult.vulnerabilities
        parseMetadata = { format: 'burp', ...burpResult.metadata }
        break
        
      case 'zap':
        const zapResult = parseZAPFile(fileContent)
        hosts = zapResult.hosts
        vulnerabilities = zapResult.vulnerabilities
        parseMetadata = { format: 'zap', ...zapResult.metadata }
        break
        
      case 'nuclei':
        const nucleiResult = parseNucleiFile(fileContent)
        hosts = nucleiResult.hosts
        vulnerabilities = nucleiResult.vulnerabilities
        parseMetadata = { format: 'nuclei', ...nucleiResult.metadata }
        break
        
      case 'qualys':
        const qualysResult = parseQualysFile(fileContent)
        hosts = qualysResult.hosts
        vulnerabilities = qualysResult.vulnerabilities
        parseMetadata = { format: 'qualys', ...qualysResult.metadata }
        break
        
      case 'openvas':
        const openvasResult = parseOpenVASFile(fileContent)
        hosts = openvasResult.hosts
        vulnerabilities = openvasResult.vulnerabilities
        parseMetadata = { format: 'openvas', ...openvasResult.metadata }
        break
        
      case 'csv':
      default:
        const csvResult = await parseCSVFile(fileContent)
        hosts = csvResult.hosts
        vulnerabilities = csvResult.vulnerabilities
        parseMetadata = { format: 'csv', ...csvResult.metadata }
        break
    }

    console.log(`Parsed ${hosts.length} hosts and ${vulnerabilities.length} vulnerabilities`)

    // Handle organization
    let orgId: string
    if (parsedFormData.organizationId) {
      const existingOrg = db.getOrganizationById(parsedFormData.organizationId)
      if (!existingOrg) {
        return NextResponse.json({ error: 'Organization not found' }, { status: 404 })
      }
      orgId = existingOrg.id
    } else {
      const existingByName = db.getOrganizationByNameAndType(
        parsedFormData.organizationName,
        parsedFormData.sourceType
      )
      if (existingByName) {
        orgId = existingByName.id
      } else {
        const newOrg = db.createOrganization(
          parsedFormData.organizationName.trim(),
          parsedFormData.sourceType
        )
        orgId = newOrg.id
      }
    }

    // Check for previous reports
    const previousReports = db.getReportsByOrgId(orgId)
    const latestReport = previousReports.sort((a, b) => b.iteration_number - a.iteration_number)[0]
    const nextIteration = latestReport ? latestReport.iteration_number + 1 : 1

    // Create report record
    const reportData = db.createReport({
      org_id: orgId,
      org_name: parsedFormData.organizationName,
      source_type: parsedFormData.sourceType,
      scan_start_date: parsedFormData.scanStartDate,
      scan_end_date: parsedFormData.scanEndDate,
      test_performed_at: parsedFormData.testPerformedAt,
      assessee: parsedFormData.assessee,
      assessor: parsedFormData.assessor,
      reviewer: parsedFormData.reviewer,
      approver: parsedFormData.approver,
      created_by: parsedFormData.assessor,
      original_filename: scanFile.name,
      file_size: scanFile.size,
      iteration_number: nextIteration,
      previous_report_id: latestReport?.id || null,
      status: 'processing'
    })

    const reportId = reportData.id

    // Add report_id to vulnerabilities
    vulnerabilities = vulnerabilities.map(v => ({ ...v, report_id: reportId }))

    // Deduplication
    let deduplicationStats = { total: 0, unique: 0, duplicates: 0, deduplicationRate: 0 }
    
    if (enableDeduplication && vulnerabilities.length > 0) {
      // Get existing vulnerabilities for this organization to check cross-report duplicates
      const existingVulns = latestReport ? db.getVulnerabilitiesByReportId(latestReport.id) : []
      
      if (existingVulns.length > 0) {
        const checker = createDuplicateChecker(existingVulns.map(v => ({
          host_ip: v.host_ip,
          cve_id: v.cve_id,
          plugin_id: v.plugin_id,
          vulnerability_name: v.vulnerability_name,
          port: v.port,
        })))

        // Filter out duplicates from previous report
        const newVulns = vulnerabilities.filter(v => !checker.isDuplicate({
          host_ip: v.host_ip,
          port: v.port,
          vulnerability_name: v.vulnerability_name,
          cve_id: v.cve_id,
          plugin_id: v.plugin_id,
        }))

        const removedCount = vulnerabilities.length - newVulns.length
        console.log(`Removed ${removedCount} cross-report duplicates`)
        vulnerabilities = newVulns
      }

      // Deduplicate within this scan
      const dedupResult = deduplicateVulnerabilities(
        vulnerabilities.map(v => ({
          ...v,
          host_ip: v.host_ip,
          port: v.port,
          vulnerability_name: v.vulnerability_name,
          cve_id: v.cve_id,
          plugin_id: v.plugin_id,
        }))
      )

      vulnerabilities = dedupResult.unique as VulnerabilityData[]
      deduplicationStats = dedupResult.stats
      console.log(`Deduplication: ${deduplicationStats.duplicates} duplicates removed (${deduplicationStats.deduplicationRate.toFixed(1)}%)`)
    }

    // Enrichment with external APIs
    let enrichmentStats = { enriched: 0, kevMatches: 0, epssScores: 0 }
    
    if (enableEnrichment) {
      const cveIds = vulnerabilities
        .map(v => v.cve_id)
        .filter((cve): cve is string => cve !== null)

      if (cveIds.length > 0) {
        try {
          console.log(`Enriching ${cveIds.length} CVEs...`)
          const enrichmentData = await enrichVulnerabilities(cveIds)

          // Apply enrichment to vulnerabilities
          vulnerabilities = vulnerabilities.map(vuln => {
            if (!vuln.cve_id) return vuln

            const enrichment = enrichmentData.get(vuln.cve_id)
            if (!enrichment) return vuln

            enrichmentStats.enriched++

            // Update CVSS if we got better data from NVD
            let updatedCvss = vuln.cvss_score
            let updatedSeverity = vuln.severity

            if (enrichment.nvd_data) {
              const nvdCvss = enrichment.nvd_data.cvss_v3_score || enrichment.nvd_data.cvss_v2_score
              if (nvdCvss && (!vuln.cvss_score || nvdCvss > vuln.cvss_score)) {
                updatedCvss = nvdCvss
                updatedSeverity = cvssToSeverity(nvdCvss)
              }
            }

            // Add EPSS score
            let epssScore = null
            if (enrichment.epss_data) {
              epssScore = enrichment.epss_data.epss_score
              enrichmentStats.epssScores++
            }

            // Check KEV status
            if (enrichment.is_in_kev) {
              enrichmentStats.kevMatches++
            }

            return {
              ...vuln,
              cvss_score: updatedCvss,
              severity: updatedSeverity,
              epss_score: epssScore,
              is_in_kev: enrichment.is_in_kev,
              is_exploitable: vuln.is_exploitable || enrichment.is_in_kev,
            }
          })

          console.log(`Enrichment complete: ${enrichmentStats.enriched} enriched, ${enrichmentStats.kevMatches} KEV matches`)
        } catch (error) {
          console.error('Enrichment failed:', error)
        }
      }
    }

    // Enhanced zero-day detection
    vulnerabilities = vulnerabilities.map(vuln => ({
      ...vuln,
      is_zero_day: vuln.is_zero_day || quickZeroDayCheck(
        vuln.cve_id,
        vuln.vulnerability_name,
        vuln.description || ''
      )
    }))

    // Insert hosts
    const hostsToInsert = hosts.map(host => ({
      ...host,
      report_id: reportId
    }))

    const hostData = db.createHostsBatch(hostsToInsert)

    // Create host_id mapping
    const hostIdMap = new Map<string, string>()
    hostData.forEach((host) => {
      hostIdMap.set(host.ip_address, host.id)
    })

    // Add host_id to vulnerabilities
    const vulnerabilitiesWithHostId = vulnerabilities.map(vuln => ({
      ...vuln,
      host_id: hostIdMap.get(vuln.host_ip)
    })).filter(vuln => vuln.host_id)

    // Insert vulnerabilities
    if (vulnerabilitiesWithHostId.length > 0) {
      db.createVulnerabilitiesBatch(vulnerabilitiesWithHostId)
    }

    // Update counts
    hostData.forEach(host => {
      db.updateHostCounts(host.id)
    })

    db.updateReportCounts(reportId)
    db.updateReport(reportId, { status: 'completed' })

    // Build response
    const message = buildResponseMessage(fileType, hostsToInsert.length, vulnerabilitiesWithHostId.length, deduplicationStats)

    return NextResponse.json({
      success: true,
      reportId,
      message,
      stats: {
        hostsProcessed: hostsToInsert.length,
        vulnerabilitiesProcessed: vulnerabilitiesWithHostId.length,
        format: fileType,
        deduplication: deduplicationStats,
        enrichment: enableEnrichment ? enrichmentStats : null,
        parseMetadata
      }
    })

  } catch (error) {
    console.error('Upload processing error:', error)
    return NextResponse.json(
      { 
        error: 'Failed to process upload', 
        details: error instanceof Error ? error.message : 'Unknown error' 
      },
      { status: 500 }
    )
  }
}

// ============== File Parsers ==============

function parseNessusFile(content: string): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const result = parseNessusXML(content)
  
  const hosts: HostData[] = result.hosts.map(h => ({
    ip_address: h.ip_address,
    hostname: h.hostname,
    scan_status: 'completed' as const
  }))

  const vulnerabilities: VulnerabilityData[] = result.vulnerabilities.map(v => ({
    report_id: '',
    host_ip: v.host_ip,
    cve_id: v.cve_ids[0] || null,
    plugin_id: v.plugin_id,
    vulnerability_name: v.plugin_name,
    severity: v.severity,
    cvss_score: v.cvss3_score || v.cvss_score,
    cvss_vector: v.cvss3_vector || v.cvss_vector,
    description: v.description || v.synopsis,
    solution: v.solution,
    fix_recommendation: v.solution,
    port: v.port,
    protocol: v.protocol,
    service: v.service,
    is_zero_day: quickZeroDayCheck(v.cve_ids[0] || null, v.plugin_name, v.description || ''),
    is_exploitable: v.exploit_available,
    plugin_family: v.plugin_family,
    plugin_output: v.plugin_output,
  }))

  return {
    hosts,
    vulnerabilities,
    metadata: {
      reportName: result.reportName,
      policyName: result.policyName,
      scanStart: result.scanStart,
      scanEnd: result.scanEnd,
    }
  }
}

function parseSARIFFile(content: string): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const result = parseSARIF(content)
  return convertGenericResult(result)
}

function parseBurpFile(content: string): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const result = parseBurpXML(content)
  return convertGenericResult(result)
}

function parseZAPFile(content: string): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const result = parseZAPReport(content)
  return convertGenericResult(result)
}

function parseNucleiFile(content: string): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const result = parseNucleiJSON(content)
  return convertGenericResult(result)
}

function parseQualysFile(content: string): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const result = parseQualysXML(content)
  return convertGenericResult(result)
}

function parseOpenVASFile(content: string): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const result = parseOpenVASXML(content)
  return convertGenericResult(result)
}

function convertGenericResult(result: { format: string, hosts: ParsedHost[], vulnerabilities: ParsedVulnerability[], metadata: Record<string, unknown> }): { hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> } {
  const hosts: HostData[] = result.hosts.map(h => ({
    ip_address: h.ip_address,
    hostname: h.hostname,
    scan_status: 'completed' as const
  }))

  const vulnerabilities: VulnerabilityData[] = result.vulnerabilities.map(v => ({
    report_id: '',
    host_ip: v.host_ip,
    cve_id: v.cve_ids[0] || null,
    plugin_id: v.plugin_id || null,
    vulnerability_name: v.vulnerability_name,
    severity: v.severity,
    cvss_score: v.cvss_score,
    cvss_vector: v.cvss_vector,
    description: v.description,
    solution: v.solution,
    fix_recommendation: v.solution,
    port: v.port,
    protocol: v.protocol,
    service: v.service,
    is_zero_day: quickZeroDayCheck(v.cve_ids[0] || null, v.vulnerability_name, v.description || ''),
    is_exploitable: v.exploit_available,
    plugin_family: v.plugin_family || null,
    plugin_output: v.evidence || null,
  }))

  return { hosts, vulnerabilities, metadata: result.metadata }
}

async function parseCSVFile(content: string): Promise<{ hosts: HostData[], vulnerabilities: VulnerabilityData[], metadata: Record<string, unknown> }> {
  const parseResult = Papa.parse(content, {
    header: true,
    skipEmptyLines: true,
    transformHeader: (header) => header.trim()
  })

  if (parseResult.errors.length > 0) {
    throw new Error('CSV parsing failed: ' + parseResult.errors[0].message)
  }

  const csvData = parseResult.data as Record<string, string>[]
  
  if (csvData.length === 0) {
    throw new Error('CSV file is empty or invalid')
  }

  const csvColumns = Object.keys(csvData[0])
  const normalizedColumns = csvColumns.map(c => c.toLowerCase().trim().replace(/[^a-z0-9]/g, ''))

  const getColumnValue = (row: Record<string, string>, possibleNames: string[]): string | null => {
    for (const name of possibleNames) {
      if (row[name] !== undefined && row[name] !== '') return row[name]
    }
    for (const name of possibleNames) {
      const key = Object.keys(row).find(k => k.toLowerCase().trim() === name.toLowerCase().trim())
      if (key && row[key] !== undefined && row[key] !== '') return row[key]
    }
    for (const name of possibleNames) {
      const key = Object.keys(row).find(k => k.toLowerCase().includes(name.toLowerCase()))
      if (key && row[key] !== undefined && row[key] !== '') return row[key]
    }
    return null
  }

  const hasVulnColumns = normalizedColumns.some(c => 
    ['risk', 'severity', 'riskfactor', 'cvss', 'cve', 'pluginid', 'vulnerability', 'vuln', 'finding'].includes(c)
  )

  const hostMap = new Map<string, HostData>()
  const vulnerabilities: VulnerabilityData[] = []

  for (const row of csvData) {
    try {
      const hostIp = getColumnValue(row, [
        'Host', 'host', 'HOST', 'IP', 'ip', 'IP Address', 'ip address', 
        'Asset', 'asset', 'Target', 'target', 'address', 'Address'
      ])

      if (!hostIp) continue

      if (!hasVulnColumns) {
        if (!hostMap.has(hostIp)) {
          hostMap.set(hostIp, {
            ip_address: hostIp,
            hostname: getColumnValue(row, ['name', 'Name', 'Hostname', 'hostname', 'DNS Name', 'FQDN']),
            scan_status: 'completed'
          })
        }
        continue
      }

      const riskLevel = getColumnValue(row, [
        'Risk', 'risk', 'Severity', 'severity', 'Risk Factor', 'risk_factor'
      ])

      const vulnName = getColumnValue(row, [
        'Name', 'name', 'Vulnerability', 'vulnerability', 'Plugin Name', 
        'Title', 'title', 'Finding', 'Synopsis', 'Description'
      ])

      let normalizedRisk: Severity = 'informational'
      if (riskLevel) {
        normalizedRisk = normalizeRiskLevel(riskLevel) || 'informational'
      } else {
        const cvssStr = getColumnValue(row, ['CVSS', 'cvss', 'CVSS Score', 'cvss_score'])
        if (cvssStr) {
          const cvss = parseCVSSScore(cvssStr)
          if (cvss !== null) {
            normalizedRisk = cvssToSeverityLevel(cvss)
          }
        }
      }

      let finalVulnName = vulnName
      if (!finalVulnName) {
        const pluginId = getColumnValue(row, ['Plugin ID', 'plugin_id', 'PluginID', 'Plugin'])
        const synopsis = getColumnValue(row, ['Synopsis', 'synopsis'])
        const description = getColumnValue(row, ['Description', 'description', 'Details'])
        const cve = getColumnValue(row, ['CVE', 'cve', 'CVE ID'])
        
        if (synopsis) finalVulnName = synopsis.substring(0, 200)
        else if (description) finalVulnName = description.substring(0, 200)
        else if (cve) finalVulnName = `Vulnerability ${cve}`
        else if (pluginId) finalVulnName = `Plugin ${pluginId}`
        else if (riskLevel) finalVulnName = `${riskLevel} severity finding on ${hostIp}`
        else continue
      }

      if (!hostMap.has(hostIp)) {
        hostMap.set(hostIp, {
          ip_address: hostIp,
          hostname: getColumnValue(row, ['Hostname', 'hostname', 'DNS Name', 'FQDN', 'Host Name']),
          scan_status: 'completed'
        })
      }

      const cveField = getColumnValue(row, ['CVE', 'cve', 'CVE ID', 'cve_id']) || ''
      const cveMatch = cveField.match(/CVE-\d{4}-\d+/i)
      const cveId = cveMatch ? cveMatch[0].toUpperCase() : null

      const description = getColumnValue(row, ['Description', 'description', 'Synopsis', 'Details']) || ''
      const cvssStr = getColumnValue(row, ['CVSS', 'cvss', 'CVSS Score', 'cvss_score']) || ''
      const cvssScore = parseCVSSScore(cvssStr)

      vulnerabilities.push({
        report_id: '',
        host_ip: hostIp,
        cve_id: cveId,
        plugin_id: getColumnValue(row, ['Plugin ID', 'plugin_id', 'PluginID', 'Plugin']),
        vulnerability_name: finalVulnName,
        severity: normalizedRisk,
        cvss_score: cvssScore,
        cvss_vector: getColumnValue(row, ['CVSS Vector', 'cvss_vector']),
        description: description || null,
        solution: getColumnValue(row, ['Solution', 'solution', 'Remediation', 'Fix']),
        fix_recommendation: getColumnValue(row, ['Solution', 'solution', 'Recommendation']),
        port: parseInt(getColumnValue(row, ['Port', 'port']) || '0') || null,
        protocol: getColumnValue(row, ['Protocol', 'protocol']),
        service: getColumnValue(row, ['Service', 'service']),
        is_zero_day: quickZeroDayCheck(cveId, finalVulnName, description),
        is_exploitable: checkIfExploitable(finalVulnName, description),
        plugin_family: getColumnValue(row, ['Plugin Family', 'family', 'Family', 'Category']),
        plugin_output: getColumnValue(row, ['Plugin Output', 'output', 'Output', 'Evidence']),
      })
    } catch (rowError) {
      console.warn('Error processing CSV row:', rowError)
      continue
    }
  }

  return {
    hosts: Array.from(hostMap.values()),
    vulnerabilities,
    metadata: {
      columns: csvColumns,
      totalRows: csvData.length,
      hasVulnColumns
    }
  }
}

// ============== Helper Functions ==============

function normalizeRiskLevel(risk: string): Severity | null {
  const normalized = risk.toLowerCase().trim()
  
  if (['critical', 'crit', '4', 'urgent', 'very high', 'veryhigh', 'p1'].includes(normalized)) {
    return 'critical'
  }
  if (['high', 'hi', '3', 'serious', 'severe', 'p2'].includes(normalized)) {
    return 'high'
  }
  if (['medium', 'med', 'moderate', '2', 'warning', 'p3'].includes(normalized)) {
    return 'medium'
  }
  if (['low', 'lo', '1', 'minor', 'p4'].includes(normalized)) {
    return 'low'
  }
  if (['info', 'informational', 'information', 'none', '0', 'note', 'open', 'p5'].includes(normalized)) {
    return 'informational'
  }
  
  return null
}

function cvssToSeverityLevel(cvss: number): Severity {
  if (cvss >= 9.0) return 'critical'
  if (cvss >= 7.0) return 'high'
  if (cvss >= 4.0) return 'medium'
  if (cvss >= 0.1) return 'low'
  return 'informational'
}

function parseCVSSScore(cvss: string): number | null {
  const score = parseFloat(cvss)
  return !isNaN(score) && score >= 0 && score <= 10 ? score : null
}

function checkIfExploitable(vulnName: string, description: string): boolean {
  const exploitableIndicators = [
    'remote code execution', 'rce', 'privilege escalation', 'buffer overflow',
    'sql injection', 'code injection', 'arbitrary code', 'exploit available',
    'metasploit', 'exploit-db', 'weaponized'
  ]
  const searchText = `${vulnName} ${description}`.toLowerCase()
  return exploitableIndicators.some(indicator => searchText.includes(indicator))
}

function buildResponseMessage(
  format: string,
  hostsCount: number,
  vulnsCount: number,
  deduplicationStats: { duplicates: number; deduplicationRate: number }
): string {
  let message = `Successfully processed ${format.toUpperCase()} file. `
  message += `Found ${hostsCount} hosts and ${vulnsCount} vulnerabilities. `
  
  if (deduplicationStats.duplicates > 0) {
    message += `Removed ${deduplicationStats.duplicates} duplicate entries (${deduplicationStats.deduplicationRate.toFixed(1)}%). `
  }
  
  return message
}
