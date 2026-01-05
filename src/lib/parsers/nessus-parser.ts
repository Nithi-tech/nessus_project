/**
 * Nessus XML Parser
 * Parses native .nessus XML files from Tenable Nessus scanner
 */

export interface NessusHost {
  ip_address: string;
  hostname: string | null;
  os: string | null;
  mac_address: string | null;
  scan_start: string | null;
  scan_end: string | null;
}

export interface NessusVulnerability {
  host_ip: string;
  plugin_id: string;
  plugin_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  risk_factor: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss3_score: number | null;
  cvss3_vector: string | null;
  cve_ids: string[];
  cwe_ids: string[];
  description: string | null;
  synopsis: string | null;
  solution: string | null;
  see_also: string[];
  plugin_output: string | null;
  plugin_family: string | null;
  port: number;
  protocol: string;
  service: string | null;
  exploit_available: boolean;
  exploitability_ease: string | null;
  patch_publication_date: string | null;
  vuln_publication_date: string | null;
}

export interface NessusParseResult {
  hosts: NessusHost[];
  vulnerabilities: NessusVulnerability[];
  reportName: string | null;
  policyName: string | null;
  scanStart: string | null;
  scanEnd: string | null;
}

/**
 * Parse Nessus XML file content
 */
export function parseNessusXML(xmlContent: string): NessusParseResult {
  const result: NessusParseResult = {
    hosts: [],
    vulnerabilities: [],
    reportName: null,
    policyName: null,
    scanStart: null,
    scanEnd: null,
  };

  // Parse XML using regex-based extraction (works in Edge runtime)
  // Extract report info
  const reportMatch = xmlContent.match(/<Report[^>]*name="([^"]*)"[^>]*>/);
  result.reportName = reportMatch ? reportMatch[1] : null;

  const policyMatch = xmlContent.match(/<Policy>[\s\S]*?<policyName>([^<]*)<\/policyName>/);
  result.policyName = policyMatch ? policyMatch[1] : null;

  // Extract all ReportHost blocks
  const hostBlocks = xmlContent.match(/<ReportHost[^>]*>[\s\S]*?<\/ReportHost>/g) || [];

  for (const hostBlock of hostBlocks) {
    // Extract host attributes
    const hostNameMatch = hostBlock.match(/<ReportHost[^>]*name="([^"]*)"[^>]*>/);
    const hostIp = hostNameMatch ? hostNameMatch[1] : null;

    if (!hostIp) continue;

    // Extract host properties
    const hostProperties: Record<string, string> = {};
    const tagMatches = hostBlock.matchAll(/<tag name="([^"]*)"[^>]*>([^<]*)<\/tag>/g);
    for (const match of tagMatches) {
      hostProperties[match[1]] = match[2];
    }

    const host: NessusHost = {
      ip_address: hostIp,
      hostname: hostProperties['host-fqdn'] || hostProperties['hostname'] || hostProperties['netbios-name'] || null,
      os: hostProperties['operating-system'] || null,
      mac_address: hostProperties['mac-address'] || null,
      scan_start: hostProperties['HOST_START'] || null,
      scan_end: hostProperties['HOST_END'] || null,
    };

    result.hosts.push(host);

    // Track first and last scan times
    if (host.scan_start && (!result.scanStart || host.scan_start < result.scanStart)) {
      result.scanStart = host.scan_start;
    }
    if (host.scan_end && (!result.scanEnd || host.scan_end > result.scanEnd)) {
      result.scanEnd = host.scan_end;
    }

    // Extract ReportItem blocks (vulnerabilities)
    const itemBlocks = hostBlock.match(/<ReportItem[^>]*>[\s\S]*?<\/ReportItem>/g) || [];

    for (const itemBlock of itemBlocks) {
      // Extract ReportItem attributes
      const portMatch = itemBlock.match(/port="(\d+)"/);
      const protocolMatch = itemBlock.match(/protocol="([^"]*)"/);
      const serviceMatch = itemBlock.match(/svc_name="([^"]*)"/);
      const pluginIdMatch = itemBlock.match(/pluginID="([^"]*)"/);
      const pluginNameMatch = itemBlock.match(/pluginName="([^"]*)"/);
      const severityMatch = itemBlock.match(/severity="(\d+)"/);
      const pluginFamilyMatch = itemBlock.match(/pluginFamily="([^"]*)"/);

      const port = portMatch ? parseInt(portMatch[1]) : 0;
      const protocol = protocolMatch ? protocolMatch[1] : 'tcp';
      const service = serviceMatch ? serviceMatch[1] : null;
      const pluginId = pluginIdMatch ? pluginIdMatch[1] : '';
      const pluginName = pluginNameMatch ? pluginNameMatch[1] : 'Unknown';
      const severityNum = severityMatch ? parseInt(severityMatch[1]) : 0;
      const pluginFamily = pluginFamilyMatch ? pluginFamilyMatch[1] : null;

      // Map Nessus severity (0-4) to our severity levels
      const severity = mapNessusSeverity(severityNum);

      // Extract element values
      const extractValue = (tag: string): string | null => {
        const regex = new RegExp(`<${tag}>([\\s\\S]*?)<\\/${tag}>`);
        const match = itemBlock.match(regex);
        return match ? decodeXMLEntities(match[1].trim()) : null;
      };

      // Extract CVE IDs
      const cveMatches = itemBlock.match(/<cve>([^<]*)<\/cve>/g) || [];
      const cveIds = cveMatches.map(m => {
        const match = m.match(/<cve>([^<]*)<\/cve>/);
        return match ? match[1] : '';
      }).filter(Boolean);

      // Extract CWE IDs
      const cweMatches = itemBlock.match(/<cwe>([^<]*)<\/cwe>/g) || [];
      const cweIds = cweMatches.map(m => {
        const match = m.match(/<cwe>([^<]*)<\/cwe>/);
        return match ? match[1] : '';
      }).filter(Boolean);

      // Extract see_also links
      const seeAlsoMatches = itemBlock.match(/<see_also>([^<]*)<\/see_also>/g) || [];
      const seeAlso = seeAlsoMatches.map(m => {
        const match = m.match(/<see_also>([^<]*)<\/see_also>/);
        return match ? match[1] : '';
      }).filter(Boolean);

      // Parse CVSS scores
      const cvssScoreStr = extractValue('cvss_base_score');
      const cvss3ScoreStr = extractValue('cvss3_base_score');

      const vuln: NessusVulnerability = {
        host_ip: hostIp,
        plugin_id: pluginId,
        plugin_name: pluginName,
        severity,
        risk_factor: extractValue('risk_factor') || 'None',
        cvss_score: cvssScoreStr ? parseFloat(cvssScoreStr) : null,
        cvss_vector: extractValue('cvss_vector'),
        cvss3_score: cvss3ScoreStr ? parseFloat(cvss3ScoreStr) : null,
        cvss3_vector: extractValue('cvss3_vector'),
        cve_ids: cveIds,
        cwe_ids: cweIds,
        description: extractValue('description'),
        synopsis: extractValue('synopsis'),
        solution: extractValue('solution'),
        see_also: seeAlso,
        plugin_output: extractValue('plugin_output'),
        plugin_family: pluginFamily,
        port,
        protocol,
        service,
        exploit_available: extractValue('exploit_available') === 'true',
        exploitability_ease: extractValue('exploitability_ease'),
        patch_publication_date: extractValue('patch_publication_date'),
        vuln_publication_date: extractValue('vuln_publication_date'),
      };

      result.vulnerabilities.push(vuln);
    }
  }

  return result;
}

/**
 * Map Nessus severity number to severity string
 * Nessus uses: 0=Info, 1=Low, 2=Medium, 3=High, 4=Critical
 */
function mapNessusSeverity(severityNum: number): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  switch (severityNum) {
    case 4: return 'critical';
    case 3: return 'high';
    case 2: return 'medium';
    case 1: return 'low';
    default: return 'informational';
  }
}

/**
 * Decode XML entities
 */
function decodeXMLEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(parseInt(dec)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

/**
 * Check if content is a valid Nessus XML file
 */
export function isNessusXML(content: string): boolean {
  return content.includes('<NessusClientData_v2>') || 
         content.includes('<NessusClientData>') ||
         (content.includes('<Report') && content.includes('<ReportHost'));
}
