/**
 * Vulnerability Duplicate Detection and Deduplication
 * Identifies and handles duplicate vulnerabilities across scans
 */

import crypto from 'crypto';

export interface VulnerabilityFingerprint {
  host_ip: string;
  port: number | null;
  vulnerability_name: string;
  cve_id: string | null;
  plugin_id: string | null;
}

export interface DeduplicationResult {
  unique: VulnerabilityFingerprint[];
  duplicates: Array<{
    original: VulnerabilityFingerprint;
    duplicate: VulnerabilityFingerprint;
    matchType: 'exact' | 'cve' | 'name' | 'plugin';
  }>;
  stats: {
    total: number;
    unique: number;
    duplicates: number;
    deduplicationRate: number;
  };
}

/**
 * Generate a unique fingerprint hash for a vulnerability
 */
export function generateVulnerabilityHash(vuln: VulnerabilityFingerprint): string {
  // Normalize the name for comparison
  const normalizedName = normalizeVulnerabilityName(vuln.vulnerability_name);
  
  // Create fingerprint string
  const fingerprint = [
    vuln.host_ip.toLowerCase(),
    vuln.port?.toString() || '0',
    normalizedName,
    vuln.cve_id?.toUpperCase() || '',
    vuln.plugin_id || '',
  ].join('|');

  return crypto.createHash('md5').update(fingerprint).digest('hex');
}

/**
 * Generate a relaxed hash for fuzzy matching
 * Ignores port and plugin_id for broader matching
 */
export function generateRelaxedHash(vuln: VulnerabilityFingerprint): string {
  const normalizedName = normalizeVulnerabilityName(vuln.vulnerability_name);
  
  const fingerprint = [
    vuln.host_ip.toLowerCase(),
    normalizedName,
    vuln.cve_id?.toUpperCase() || '',
  ].join('|');

  return crypto.createHash('md5').update(fingerprint).digest('hex');
}

/**
 * Normalize vulnerability name for comparison
 */
function normalizeVulnerabilityName(name: string): string {
  return name
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .replace(/[^\w\s-]/g, '')
    .replace(/\bversion\s*[\d.]+/gi, '')
    .replace(/\s*\(.*?\)\s*/g, '')
    .trim()
    .substring(0, 100); // Limit length for comparison
}

/**
 * Calculate similarity between two vulnerability names
 * Uses Levenshtein distance
 */
export function calculateNameSimilarity(name1: string, name2: string): number {
  const n1 = normalizeVulnerabilityName(name1);
  const n2 = normalizeVulnerabilityName(name2);

  if (n1 === n2) return 1.0;

  const longer = n1.length > n2.length ? n1 : n2;
  const shorter = n1.length > n2.length ? n2 : n1;

  if (longer.length === 0) return 1.0;

  const distance = levenshteinDistance(longer, shorter);
  return (longer.length - distance) / longer.length;
}

/**
 * Levenshtein distance calculation
 */
function levenshteinDistance(s1: string, s2: string): number {
  const costs: number[] = [];
  
  for (let i = 0; i <= s1.length; i++) {
    let lastValue = i;
    for (let j = 0; j <= s2.length; j++) {
      if (i === 0) {
        costs[j] = j;
      } else if (j > 0) {
        let newValue = costs[j - 1];
        if (s1.charAt(i - 1) !== s2.charAt(j - 1)) {
          newValue = Math.min(Math.min(newValue, lastValue), costs[j]) + 1;
        }
        costs[j - 1] = lastValue;
        lastValue = newValue;
      }
    }
    if (i > 0) costs[s2.length] = lastValue;
  }
  
  return costs[s2.length];
}

/**
 * Check if two vulnerabilities are duplicates
 */
export function isDuplicate(
  vuln1: VulnerabilityFingerprint,
  vuln2: VulnerabilityFingerprint,
  threshold: number = 0.85
): { isDuplicate: boolean; matchType: 'exact' | 'cve' | 'name' | 'plugin' | null; confidence: number } {
  // Must be same host
  if (vuln1.host_ip.toLowerCase() !== vuln2.host_ip.toLowerCase()) {
    return { isDuplicate: false, matchType: null, confidence: 0 };
  }

  // Exact CVE match
  if (vuln1.cve_id && vuln2.cve_id && 
      vuln1.cve_id.toUpperCase() === vuln2.cve_id.toUpperCase()) {
    // Same CVE on same host = definite duplicate
    return { isDuplicate: true, matchType: 'cve', confidence: 1.0 };
  }

  // Exact plugin ID match (same scanner plugin)
  if (vuln1.plugin_id && vuln2.plugin_id && 
      vuln1.plugin_id === vuln2.plugin_id) {
    // Same port check for plugin match
    if (vuln1.port === vuln2.port || vuln1.port === null || vuln2.port === null) {
      return { isDuplicate: true, matchType: 'plugin', confidence: 0.95 };
    }
  }

  // Name similarity check
  const nameSimilarity = calculateNameSimilarity(vuln1.vulnerability_name, vuln2.vulnerability_name);
  
  if (nameSimilarity >= threshold) {
    // If names are very similar and same port, likely duplicate
    if (vuln1.port === vuln2.port || vuln1.port === null || vuln2.port === null) {
      return { isDuplicate: true, matchType: 'name', confidence: nameSimilarity };
    }
    // Different ports but very similar names
    if (nameSimilarity >= 0.95) {
      return { isDuplicate: true, matchType: 'name', confidence: nameSimilarity * 0.9 };
    }
  }

  // Exact hash match
  if (generateVulnerabilityHash(vuln1) === generateVulnerabilityHash(vuln2)) {
    return { isDuplicate: true, matchType: 'exact', confidence: 1.0 };
  }

  return { isDuplicate: false, matchType: null, confidence: nameSimilarity };
}

/**
 * Deduplicate a list of vulnerabilities
 */
export function deduplicateVulnerabilities<T extends VulnerabilityFingerprint>(
  vulnerabilities: T[],
  options: {
    threshold?: number;
    preferNewest?: boolean;
    keepHighestSeverity?: boolean;
  } = {}
): {
  unique: T[];
  duplicates: Array<{ kept: T; removed: T; matchType: string }>;
  stats: {
    total: number;
    unique: number;
    duplicates: number;
    deduplicationRate: number;
  };
} {
  const { threshold = 0.85 } = options;
  
  const seen = new Map<string, { vuln: T; index: number }>();
  const unique: T[] = [];
  const duplicates: Array<{ kept: T; removed: T; matchType: string }> = [];

  for (let i = 0; i < vulnerabilities.length; i++) {
    const vuln = vulnerabilities[i];
    const hash = generateVulnerabilityHash(vuln);
    const relaxedHash = generateRelaxedHash(vuln);

    let isDupe = false;
    let matchInfo: { kept: T; matchType: string } | null = null;

    // Check exact hash
    if (seen.has(hash)) {
      isDupe = true;
      matchInfo = { kept: seen.get(hash)!.vuln, matchType: 'exact' };
    }
    // Check relaxed hash
    else if (seen.has(relaxedHash)) {
      isDupe = true;
      matchInfo = { kept: seen.get(relaxedHash)!.vuln, matchType: 'relaxed' };
    }
    // Check against all existing for fuzzy match
    else {
      for (const [, existing] of seen) {
        const result = isDuplicate(vuln, existing.vuln, threshold);
        if (result.isDuplicate && result.matchType) {
          isDupe = true;
          matchInfo = { kept: existing.vuln, matchType: result.matchType };
          break;
        }
      }
    }

    if (isDupe && matchInfo) {
      duplicates.push({
        kept: matchInfo.kept,
        removed: vuln,
        matchType: matchInfo.matchType,
      });
    } else {
      seen.set(hash, { vuln, index: unique.length });
      seen.set(relaxedHash, { vuln, index: unique.length });
      unique.push(vuln);
    }
  }

  const stats = {
    total: vulnerabilities.length,
    unique: unique.length,
    duplicates: duplicates.length,
    deduplicationRate: vulnerabilities.length > 0 
      ? (duplicates.length / vulnerabilities.length) * 100 
      : 0,
  };

  return { unique, duplicates, stats };
}

/**
 * Find duplicates across multiple reports for the same organization
 */
export function findCrossReportDuplicates<T extends VulnerabilityFingerprint & { report_id: string }>(
  vulnerabilities: T[],
  threshold: number = 0.85
): Map<string, T[]> {
  const groups = new Map<string, T[]>();

  for (const vuln of vulnerabilities) {
    const relaxedHash = generateRelaxedHash(vuln);
    
    let foundGroup = false;
    
    // Try to find an existing group
    for (const [groupHash, group] of groups) {
      const firstInGroup = group[0];
      const result = isDuplicate(vuln, firstInGroup, threshold);
      
      if (result.isDuplicate) {
        group.push(vuln);
        foundGroup = true;
        break;
      }
    }

    if (!foundGroup) {
      groups.set(relaxedHash, [vuln]);
    }
  }

  // Filter to only return groups with actual duplicates (multiple entries)
  const duplicateGroups = new Map<string, T[]>();
  for (const [hash, group] of groups) {
    if (group.length > 1) {
      duplicateGroups.set(hash, group);
    }
  }

  return duplicateGroups;
}

/**
 * Check if a vulnerability already exists in the database
 */
export interface ExistingVulnCheck {
  host_ip: string;
  cve_id: string | null;
  plugin_id: string | null;
  vulnerability_name: string;
  port: number | null;
}

export function createDuplicateChecker(existingVulns: ExistingVulnCheck[]) {
  const exactHashes = new Set<string>();
  const relaxedHashes = new Set<string>();
  const cveHostMap = new Map<string, Set<string>>(); // CVE -> Set of host IPs

  for (const vuln of existingVulns) {
    const fp: VulnerabilityFingerprint = {
      host_ip: vuln.host_ip,
      port: vuln.port,
      vulnerability_name: vuln.vulnerability_name,
      cve_id: vuln.cve_id,
      plugin_id: vuln.plugin_id,
    };
    
    exactHashes.add(generateVulnerabilityHash(fp));
    relaxedHashes.add(generateRelaxedHash(fp));

    if (vuln.cve_id) {
      const key = vuln.cve_id.toUpperCase();
      if (!cveHostMap.has(key)) {
        cveHostMap.set(key, new Set());
      }
      cveHostMap.get(key)!.add(vuln.host_ip.toLowerCase());
    }
  }

  return {
    isDuplicate(vuln: VulnerabilityFingerprint): boolean {
      // Check exact hash
      if (exactHashes.has(generateVulnerabilityHash(vuln))) {
        return true;
      }

      // Check relaxed hash
      if (relaxedHashes.has(generateRelaxedHash(vuln))) {
        return true;
      }

      // Check CVE + host combination
      if (vuln.cve_id) {
        const hosts = cveHostMap.get(vuln.cve_id.toUpperCase());
        if (hosts?.has(vuln.host_ip.toLowerCase())) {
          return true;
        }
      }

      return false;
    },

    getStats() {
      return {
        exactHashes: exactHashes.size,
        relaxedHashes: relaxedHashes.size,
        uniqueCVEs: cveHostMap.size,
      };
    },
  };
}
