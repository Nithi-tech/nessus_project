/**
 * Multi-format Vulnerability Parser
 * Supports: JSON, SARIF, Burp Suite XML, OWASP ZAP, Nuclei JSON
 */

export interface ParsedVulnerability {
  host_ip: string;
  hostname?: string | null;
  vulnerability_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  cvss_score: number | null;
  cvss_vector: string | null;
  cve_ids: string[];
  cwe_ids: string[];
  description: string | null;
  solution: string | null;
  port: number | null;
  protocol: string | null;
  service: string | null;
  url?: string | null;
  evidence?: string | null;
  plugin_id?: string | null;
  plugin_family?: string | null;
  reference_urls: string[];
  exploit_available: boolean;
}

export interface ParsedHost {
  ip_address: string;
  hostname: string | null;
  os?: string | null;
}

export interface GenericParseResult {
  format: string;
  hosts: ParsedHost[];
  vulnerabilities: ParsedVulnerability[];
  metadata: Record<string, unknown>;
}

/**
 * Parse SARIF (Static Analysis Results Interchange Format) files
 * Used by: GitHub CodeQL, Semgrep, many SAST tools
 */
export function parseSARIF(content: string): GenericParseResult {
  const result: GenericParseResult = {
    format: 'sarif',
    hosts: [],
    vulnerabilities: [],
    metadata: {},
  };

  try {
    const sarif = JSON.parse(content);
    const runs = sarif.runs || [];

    for (const run of runs) {
      const tool = run.tool?.driver?.name || 'Unknown Tool';
      result.metadata.tool = tool;

      const rules: Record<string, { name: string; description: string; severity: string; cwe: string[] }> = {};
      
      // Build rules map
      for (const rule of run.tool?.driver?.rules || []) {
        const cweIds: string[] = [];
        for (const tag of rule.properties?.tags || []) {
          const cweMatch = tag.match(/CWE-(\d+)/i);
          if (cweMatch) cweIds.push(`CWE-${cweMatch[1]}`);
        }

        rules[rule.id] = {
          name: rule.name || rule.id,
          description: rule.fullDescription?.text || rule.shortDescription?.text || '',
          severity: rule.defaultConfiguration?.level || 'warning',
          cwe: cweIds,
        };
      }

      // Process results
      for (const sarifResult of run.results || []) {
        const ruleId = sarifResult.ruleId;
        const rule = rules[ruleId] || { name: ruleId, description: '', severity: 'warning', cwe: [] };

        // Extract location info
        const location = sarifResult.locations?.[0]?.physicalLocation;
        const uri = location?.artifactLocation?.uri || 'unknown';
        const region = location?.region;
        
        // Use file path as "host" for SAST results
        const hostPath = uri.replace(/^file:\/\//, '');

        const vuln: ParsedVulnerability = {
          host_ip: hostPath,
          hostname: null,
          vulnerability_name: rule.name,
          severity: mapSARIFSeverity(sarifResult.level || rule.severity),
          cvss_score: null,
          cvss_vector: null,
          cve_ids: [],
          cwe_ids: rule.cwe,
          description: sarifResult.message?.text || rule.description,
          solution: sarifResult.fixes?.[0]?.description?.text || null,
          port: region?.startLine || null,
          protocol: 'file',
          service: tool,
          url: uri,
          evidence: sarifResult.snippet?.text || null,
          plugin_id: ruleId,
          plugin_family: tool,
          reference_urls: [],
          exploit_available: false,
        };

        result.vulnerabilities.push(vuln);

        // Add unique "hosts" (files)
        if (!result.hosts.find(h => h.ip_address === hostPath)) {
          result.hosts.push({
            ip_address: hostPath,
            hostname: hostPath.split('/').pop() || null,
          });
        }
      }
    }
  } catch (e) {
    console.error('SARIF parsing error:', e);
  }

  return result;
}

/**
 * Parse Burp Suite XML export
 */
export function parseBurpXML(content: string): GenericParseResult {
  const result: GenericParseResult = {
    format: 'burp',
    hosts: [],
    vulnerabilities: [],
    metadata: { tool: 'Burp Suite' },
  };

  // Extract issues
  const issueBlocks = content.match(/<issue>[\s\S]*?<\/issue>/g) || [];

  for (const issueBlock of issueBlocks) {
    const extractValue = (tag: string): string | null => {
      const regex = new RegExp(`<${tag}><!\\[CDATA\\[([\\s\\S]*?)\\]\\]><\\/${tag}>|<${tag}>([^<]*)<\\/${tag}>`);
      const match = issueBlock.match(regex);
      return match ? (match[1] || match[2] || '').trim() : null;
    };

    const host = extractValue('host') || '';
    const hostIp = extractValue('host')?.match(/ip="([^"]*)"/)?.[1] || host;
    const url = extractValue('url') || '';
    const portMatch = url.match(/:(\d+)/);
    const port = portMatch ? parseInt(portMatch[1]) : (url.startsWith('https') ? 443 : 80);

    const severity = mapBurpSeverity(extractValue('severity') || 'Information');

    const vuln: ParsedVulnerability = {
      host_ip: hostIp || new URL(url).hostname,
      hostname: host,
      vulnerability_name: extractValue('name') || 'Unknown Issue',
      severity,
      cvss_score: null,
      cvss_vector: null,
      cve_ids: [],
      cwe_ids: [],
      description: extractValue('issueDetail') || extractValue('issueBackground') || null,
      solution: extractValue('remediationDetail') || extractValue('remediationBackground') || null,
      port,
      protocol: url.startsWith('https') ? 'https' : 'http',
      service: 'web',
      url,
      evidence: extractValue('response') || null,
      plugin_id: extractValue('type') || null,
      plugin_family: 'Web Application',
      reference_urls: [],
      exploit_available: false,
    };

    result.vulnerabilities.push(vuln);

    // Add unique hosts
    const hostKey = vuln.host_ip;
    if (!result.hosts.find(h => h.ip_address === hostKey)) {
      result.hosts.push({
        ip_address: hostKey,
        hostname: host || null,
      });
    }
  }

  return result;
}

/**
 * Parse OWASP ZAP JSON/XML report
 */
export function parseZAPReport(content: string): GenericParseResult {
  const result: GenericParseResult = {
    format: 'zap',
    hosts: [],
    vulnerabilities: [],
    metadata: { tool: 'OWASP ZAP' },
  };

  try {
    // Try JSON first
    const zapData = JSON.parse(content);
    
    for (const site of zapData.site || []) {
      const host = site['@host'] || site.host || '';
      const port = parseInt(site['@port'] || site.port || '80');
      
      if (!result.hosts.find(h => h.ip_address === host)) {
        result.hosts.push({ ip_address: host, hostname: host });
      }

      for (const alert of site.alerts || []) {
        const riskCode = parseInt(alert.riskcode || alert.risk || '0');
        
        const vuln: ParsedVulnerability = {
          host_ip: host,
          hostname: host,
          vulnerability_name: alert.name || alert.alert || 'Unknown',
          severity: mapZAPRisk(riskCode),
          cvss_score: null,
          cvss_vector: null,
          cve_ids: extractCVEs(alert.reference || ''),
          cwe_ids: alert.cweid ? [`CWE-${alert.cweid}`] : [],
          description: alert.desc || alert.description || null,
          solution: alert.solution || null,
          port,
          protocol: site['@ssl'] === 'true' ? 'https' : 'http',
          service: 'web',
          url: alert.uri || alert.url || null,
          evidence: alert.evidence || null,
          plugin_id: alert.pluginid || alert.alertRef || null,
          plugin_family: 'Web Application',
          reference_urls: (alert.reference || '').split('\n').filter(Boolean),
          exploit_available: false,
        };

        result.vulnerabilities.push(vuln);
      }
    }
  } catch {
    // Try XML parsing
    const alertBlocks = content.match(/<alertitem>[\s\S]*?<\/alertitem>/g) || [];
    
    for (const alertBlock of alertBlocks) {
      const extractValue = (tag: string): string | null => {
        const regex = new RegExp(`<${tag}>([\\s\\S]*?)<\\/${tag}>`);
        const match = alertBlock.match(regex);
        return match ? match[1].trim() : null;
      };

      const uri = extractValue('uri') || '';
      let host = '';
      try {
        host = new URL(uri).hostname;
      } catch {
        host = extractValue('host') || 'unknown';
      }

      const riskCode = parseInt(extractValue('riskcode') || '0');

      const vuln: ParsedVulnerability = {
        host_ip: host,
        hostname: host,
        vulnerability_name: extractValue('alert') || extractValue('name') || 'Unknown',
        severity: mapZAPRisk(riskCode),
        cvss_score: null,
        cvss_vector: null,
        cve_ids: extractCVEs(extractValue('reference') || ''),
        cwe_ids: extractValue('cweid') ? [`CWE-${extractValue('cweid')}`] : [],
        description: extractValue('desc') || null,
        solution: extractValue('solution') || null,
        port: null,
        protocol: uri.startsWith('https') ? 'https' : 'http',
        service: 'web',
        url: uri,
        evidence: extractValue('evidence') || null,
        plugin_id: extractValue('pluginid') || null,
        plugin_family: 'Web Application',
        reference_urls: [],
        exploit_available: false,
      };

      result.vulnerabilities.push(vuln);

      if (!result.hosts.find(h => h.ip_address === host)) {
        result.hosts.push({ ip_address: host, hostname: host });
      }
    }
  }

  return result;
}

/**
 * Parse Nuclei JSON output
 */
export function parseNucleiJSON(content: string): GenericParseResult {
  const result: GenericParseResult = {
    format: 'nuclei',
    hosts: [],
    vulnerabilities: [],
    metadata: { tool: 'Nuclei' },
  };

  // Nuclei outputs one JSON object per line
  const lines = content.split('\n').filter(line => line.trim());

  for (const line of lines) {
    try {
      const finding = JSON.parse(line);
      
      const host = finding.host || finding.ip || '';
      let hostIp = host;
      try {
        hostIp = new URL(host).hostname;
      } catch {
        // Keep original if not a URL
      }

      if (!result.hosts.find(h => h.ip_address === hostIp)) {
        result.hosts.push({ ip_address: hostIp, hostname: hostIp });
      }

      const info = finding.info || {};
      const severity = mapNucleiSeverity(info.severity || finding.severity || 'info');

      // Extract CVEs from classification
      const cveIds: string[] = [];
      if (info.classification?.cve) {
        if (Array.isArray(info.classification.cve)) {
          cveIds.push(...info.classification.cve);
        } else {
          cveIds.push(info.classification.cve);
        }
      }

      // Extract CWEs
      const cweIds: string[] = [];
      if (info.classification?.cwe) {
        if (Array.isArray(info.classification.cwe)) {
          cweIds.push(...info.classification.cwe.map((c: string) => c.startsWith('CWE-') ? c : `CWE-${c}`));
        } else {
          cweIds.push(info.classification.cwe.startsWith('CWE-') ? info.classification.cwe : `CWE-${info.classification.cwe}`);
        }
      }

      const vuln: ParsedVulnerability = {
        host_ip: hostIp,
        hostname: hostIp,
        vulnerability_name: info.name || finding['template-id'] || 'Unknown',
        severity,
        cvss_score: info.classification?.cvss_score || null,
        cvss_vector: null,
        cve_ids: cveIds,
        cwe_ids: cweIds,
        description: info.description || null,
        solution: info.remediation || null,
        port: finding.port || null,
        protocol: finding.type || 'http',
        service: finding.type || 'web',
        url: finding.matched || finding.host || null,
        evidence: finding['matched-at'] || finding.curl_command || null,
        plugin_id: finding['template-id'] || null,
        plugin_family: info.tags?.join(', ') || null,
        reference_urls: info.reference || [],
        exploit_available: info.tags?.includes('exploit') || false,
      };

      result.vulnerabilities.push(vuln);
    } catch (e) {
      console.warn('Failed to parse Nuclei line:', e);
    }
  }

  return result;
}

/**
 * Parse Qualys XML export
 */
export function parseQualysXML(content: string): GenericParseResult {
  const result: GenericParseResult = {
    format: 'qualys',
    hosts: [],
    vulnerabilities: [],
    metadata: { tool: 'Qualys' },
  };

  // Extract HOST blocks
  const hostBlocks = content.match(/<HOST>[\s\S]*?<\/HOST>/g) || [];

  for (const hostBlock of hostBlocks) {
    const extractValue = (tag: string): string | null => {
      const regex = new RegExp(`<${tag}><!\\[CDATA\\[([\\s\\S]*?)\\]\\]><\\/${tag}>|<${tag}>([^<]*)<\\/${tag}>`);
      const match = hostBlock.match(regex);
      return match ? (match[1] || match[2] || '').trim() : null;
    };

    const ip = extractValue('IP') || '';
    const hostname = extractValue('DNS') || extractValue('NETBIOS') || null;
    const os = extractValue('OS') || null;

    if (!ip) continue;

    result.hosts.push({ ip_address: ip, hostname, os });

    // Extract VULN blocks within this host
    const vulnBlocks = hostBlock.match(/<VULN[^>]*>[\s\S]*?<\/VULN>/g) || [];

    for (const vulnBlock of vulnBlocks) {
      const vulnExtract = (tag: string): string | null => {
        const regex = new RegExp(`<${tag}><!\\[CDATA\\[([\\s\\S]*?)\\]\\]><\\/${tag}>|<${tag}>([^<]*)<\\/${tag}>`);
        const match = vulnBlock.match(regex);
        return match ? (match[1] || match[2] || '').trim() : null;
      };

      const severityNum = parseInt(vulnBlock.match(/severity="(\d+)"/)?.[1] || '1');
      const qid = vulnBlock.match(/<QID>(\d+)<\/QID>/)?.[1] || '';

      const cveText = vulnExtract('CVE_LIST') || vulnExtract('CVE') || '';
      const cveIds = extractCVEs(cveText);

      const vuln: ParsedVulnerability = {
        host_ip: ip,
        hostname,
        vulnerability_name: vulnExtract('TITLE') || `QID ${qid}`,
        severity: mapQualysSeverity(severityNum),
        cvss_score: parseFloat(vulnExtract('CVSS_BASE') || '0') || null,
        cvss_vector: vulnExtract('CVSS_VECTOR') || null,
        cve_ids: cveIds,
        cwe_ids: [],
        description: vulnExtract('DIAGNOSIS') || vulnExtract('CONSEQUENCE') || null,
        solution: vulnExtract('SOLUTION') || null,
        port: parseInt(vulnExtract('PORT') || '0') || null,
        protocol: vulnExtract('PROTOCOL') || null,
        service: vulnExtract('SERVICE') || null,
        plugin_id: qid,
        plugin_family: vulnExtract('CATEGORY') || null,
        reference_urls: [],
        exploit_available: vulnExtract('EXPLOITABILITY')?.toLowerCase().includes('exploit') || false,
      };

      result.vulnerabilities.push(vuln);
    }
  }

  return result;
}

/**
 * Parse OpenVAS XML export
 */
export function parseOpenVASXML(content: string): GenericParseResult {
  const result: GenericParseResult = {
    format: 'openvas',
    hosts: [],
    vulnerabilities: [],
    metadata: { tool: 'OpenVAS' },
  };

  // Extract result blocks
  const resultBlocks = content.match(/<result[^>]*>[\s\S]*?<\/result>/g) || [];

  for (const resultBlock of resultBlocks) {
    const extractValue = (tag: string): string | null => {
      const regex = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`);
      const match = resultBlock.match(regex);
      return match ? match[1].trim() : null;
    };

    const host = extractValue('host') || '';
    const hostname = resultBlock.match(/<hostname>([^<]*)<\/hostname>/)?.[1] || null;
    const port = extractValue('port') || '';
    const portNum = parseInt(port.match(/(\d+)/)?.[1] || '0');
    const protocol = port.match(/\/(\w+)/)?.[1] || 'tcp';

    if (!host) continue;

    if (!result.hosts.find(h => h.ip_address === host)) {
      result.hosts.push({ ip_address: host, hostname });
    }

    const threatLevel = extractValue('threat') || 'Log';
    const nvtBlock = resultBlock.match(/<nvt[^>]*>[\s\S]*?<\/nvt>/)?.[0] || '';
    
    const nvtExtract = (tag: string): string | null => {
      const regex = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`);
      const match = nvtBlock.match(regex);
      return match ? match[1].trim() : null;
    };

    const cveRefs = nvtExtract('cve') || '';
    const cveIds = extractCVEs(cveRefs);

    const cvssStr = nvtExtract('cvss_base');

    const vuln: ParsedVulnerability = {
      host_ip: host,
      hostname,
      vulnerability_name: nvtExtract('name') || extractValue('name') || 'Unknown',
      severity: mapOpenVASThreat(threatLevel),
      cvss_score: cvssStr ? parseFloat(cvssStr) : null,
      cvss_vector: null,
      cve_ids: cveIds,
      cwe_ids: [],
      description: extractValue('description') || null,
      solution: nvtExtract('solution') || null,
      port: portNum,
      protocol,
      service: null,
      plugin_id: nvtBlock.match(/oid="([^"]*)"/)?.[1] || null,
      plugin_family: nvtExtract('family') || null,
      reference_urls: [],
      exploit_available: false,
    };

    result.vulnerabilities.push(vuln);
  }

  return result;
}

// Helper functions
function mapSARIFSeverity(level: string): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  switch (level.toLowerCase()) {
    case 'error': return 'high';
    case 'warning': return 'medium';
    case 'note': return 'low';
    default: return 'informational';
  }
}

function mapBurpSeverity(severity: string): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  switch (severity.toLowerCase()) {
    case 'high': return 'high';
    case 'medium': return 'medium';
    case 'low': return 'low';
    default: return 'informational';
  }
}

function mapZAPRisk(riskCode: number): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  switch (riskCode) {
    case 3: return 'high';
    case 2: return 'medium';
    case 1: return 'low';
    default: return 'informational';
  }
}

function mapNucleiSeverity(severity: string): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  switch (severity.toLowerCase()) {
    case 'critical': return 'critical';
    case 'high': return 'high';
    case 'medium': return 'medium';
    case 'low': return 'low';
    default: return 'informational';
  }
}

function mapQualysSeverity(level: number): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  if (level >= 5) return 'critical';
  if (level >= 4) return 'high';
  if (level >= 3) return 'medium';
  if (level >= 2) return 'low';
  return 'informational';
}

function mapOpenVASThreat(threat: string): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  switch (threat.toLowerCase()) {
    case 'high': return 'high';
    case 'medium': return 'medium';
    case 'low': return 'low';
    default: return 'informational';
  }
}

function extractCVEs(text: string): string[] {
  const matches = text.match(/CVE-\d{4}-\d+/gi) || [];
  return [...new Set(matches.map(m => m.toUpperCase()))];
}

/**
 * Detect file format and parse accordingly
 */
export function detectAndParse(content: string, filename: string): GenericParseResult | null {
  const lowerFilename = filename.toLowerCase();
  const contentStart = content.substring(0, 1000).toLowerCase();

  // Check by filename extension and content
  if (lowerFilename.endsWith('.sarif') || lowerFilename.endsWith('.sarif.json') || 
      contentStart.includes('"$schema"') && contentStart.includes('sarif')) {
    return parseSARIF(content);
  }

  if (contentStart.includes('<issues') && contentStart.includes('burp')) {
    return parseBurpXML(content);
  }

  if (contentStart.includes('owasp zap') || contentStart.includes('<alertitem>') ||
      (contentStart.includes('"site"') && contentStart.includes('"alerts"'))) {
    return parseZAPReport(content);
  }

  if (contentStart.includes('"template-id"') || contentStart.includes('"matched-at"') ||
      lowerFilename.includes('nuclei')) {
    return parseNucleiJSON(content);
  }

  if (contentStart.includes('<qualys') || contentStart.includes('<vuln_details')) {
    return parseQualysXML(content);
  }

  if (contentStart.includes('<report') && contentStart.includes('<result') && 
      (contentStart.includes('openvas') || contentStart.includes('gvm'))) {
    return parseOpenVASXML(content);
  }

  return null;
}
