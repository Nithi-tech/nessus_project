/**
 * Enhanced Zero-Day Detection Logic
 * Comprehensive detection beyond just CVE year and keywords
 */

import { fetchNVDData, fetchKEVCatalog, fetchSingleEPSS } from './vulnerability-intel';

export interface ZeroDayAnalysis {
  isZeroDay: boolean;
  confidence: number; // 0-1
  reasons: string[];
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  recommendations: string[];
}

// Keywords and patterns for zero-day detection
const ZERO_DAY_KEYWORDS = [
  'zero-day', 'zero day', '0-day', '0day',
  'actively exploited', 'in the wild', 'wild exploitation',
  'actively being exploited', 'exploitation in the wild',
  'recently disclosed', 'newly discovered', 'newly identified',
  'unpatched', 'no patch available', 'patch not available',
  'vendor has not released', 'awaiting patch',
  'emergency', 'urgent advisory', 'critical advisory',
  'proof of concept', 'poc available', 'poc published',
  'exploit code available', 'weaponized', 'weaponised',
];

const EXPLOIT_AVAILABILITY_KEYWORDS = [
  'metasploit', 'exploit-db', 'exploitdb', 'packetstorm',
  'github exploit', 'public exploit', 'working exploit',
  'exploit available', 'exploit exists', 'exploit published',
  'weaponized exploit', 'reliable exploit',
];

const HIGH_PROFILE_PATTERNS = [
  /log4j|log4shell/i,
  /spring4shell/i,
  /heartbleed/i,
  /shellshock/i,
  /eternalblue/i,
  /wannacry/i,
  /petya|notpetya/i,
  /spectre|meltdown/i,
  /proxylogon|proxyshell/i,
  /printnightmare/i,
  /follina/i,
  /citrix bleed/i,
  /moveit/i,
];

/**
 * Analyze if a vulnerability is a zero-day or emerging threat
 */
export async function analyzeZeroDay(
  cveId: string | null,
  vulnerabilityName: string,
  description: string,
  publishedDate?: string | null,
  options: {
    checkNVD?: boolean;
    checkKEV?: boolean;
    checkEPSS?: boolean;
  } = {}
): Promise<ZeroDayAnalysis> {
  const analysis: ZeroDayAnalysis = {
    isZeroDay: false,
    confidence: 0,
    reasons: [],
    riskLevel: 'low',
    recommendations: [],
  };

  const searchText = `${vulnerabilityName} ${description}`.toLowerCase();
  let confidencePoints = 0;
  const maxPoints = 100;

  // 1. Check CVE year (if CVE exists)
  if (cveId) {
    const cveYear = extractCVEYear(cveId);
    const currentYear = new Date().getFullYear();
    
    if (cveYear === currentYear) {
      confidencePoints += 25;
      analysis.reasons.push(`CVE from current year (${currentYear})`);
    } else if (cveYear === currentYear - 1) {
      confidencePoints += 15;
      analysis.reasons.push(`CVE from last year (${cveYear})`);
    }

    // Check CVE number - very high numbers in recent years often indicate recent disclosure
    const cveNumber = extractCVENumber(cveId);
    if (cveYear >= currentYear - 1 && cveNumber > 40000) {
      confidencePoints += 10;
      analysis.reasons.push('Recently assigned CVE number');
    }
  } else {
    // No CVE ID - could indicate truly new/unassigned vulnerability
    if (searchText.includes('cve pending') || searchText.includes('cve requested') ||
        searchText.includes('no cve') || searchText.includes('awaiting cve')) {
      confidencePoints += 30;
      analysis.reasons.push('No CVE assigned yet - potentially new vulnerability');
    }
  }

  // 2. Check zero-day keywords
  for (const keyword of ZERO_DAY_KEYWORDS) {
    if (searchText.includes(keyword.toLowerCase())) {
      confidencePoints += 15;
      analysis.reasons.push(`Contains zero-day indicator: "${keyword}"`);
      break; // Only count once
    }
  }

  // 3. Check exploit availability keywords
  let exploitKeywordFound = false;
  for (const keyword of EXPLOIT_AVAILABILITY_KEYWORDS) {
    if (searchText.includes(keyword.toLowerCase())) {
      confidencePoints += 10;
      exploitKeywordFound = true;
      analysis.reasons.push(`Exploit availability indicated: "${keyword}"`);
      break;
    }
  }

  // 4. Check high-profile vulnerability patterns
  for (const pattern of HIGH_PROFILE_PATTERNS) {
    if (pattern.test(searchText)) {
      confidencePoints += 20;
      analysis.reasons.push(`Matches high-profile vulnerability pattern`);
      break;
    }
  }

  // 5. Check publication date
  if (publishedDate) {
    const pubDate = new Date(publishedDate);
    const daysSincePublished = Math.floor((Date.now() - pubDate.getTime()) / (1000 * 60 * 60 * 24));
    
    if (daysSincePublished <= 7) {
      confidencePoints += 25;
      analysis.reasons.push(`Published within last 7 days`);
    } else if (daysSincePublished <= 30) {
      confidencePoints += 15;
      analysis.reasons.push(`Published within last 30 days`);
    } else if (daysSincePublished <= 90) {
      confidencePoints += 5;
      analysis.reasons.push(`Published within last 90 days`);
    }
  }

  // 6. External API checks (if enabled)
  if (cveId) {
    // Check CISA KEV
    if (options.checkKEV !== false) {
      try {
        const kevCatalog = await fetchKEVCatalog();
        const inKEV = kevCatalog.find(entry => entry.cve_id === cveId);
        if (inKEV) {
          confidencePoints += 30;
          analysis.reasons.push('Listed in CISA Known Exploited Vulnerabilities catalog');
          analysis.recommendations.push(`CISA requires remediation by: ${inKEV.due_date}`);
          
          if (inKEV.known_ransomware_campaign_use === 'Known') {
            confidencePoints += 10;
            analysis.reasons.push('Used in known ransomware campaigns');
          }
        }
      } catch (error) {
        console.warn('KEV check failed:', error);
      }
    }

    // Check EPSS score
    if (options.checkEPSS !== false) {
      try {
        const epssData = await fetchSingleEPSS(cveId);
        if (epssData && epssData.epss_score >= 0.5) {
          confidencePoints += 20;
          analysis.reasons.push(`High EPSS score: ${(epssData.epss_score * 100).toFixed(1)}% exploitation probability`);
        } else if (epssData && epssData.epss_score >= 0.1) {
          confidencePoints += 10;
          analysis.reasons.push(`Elevated EPSS score: ${(epssData.epss_score * 100).toFixed(1)}%`);
        }
      } catch (error) {
        console.warn('EPSS check failed:', error);
      }
    }

    // Check NVD for recent modifications
    if (options.checkNVD !== false) {
      try {
        const nvdData = await fetchNVDData(cveId);
        if (nvdData) {
          // Check if recently modified (could indicate active updates)
          const lastModified = new Date(nvdData.last_modified || '');
          const daysSinceModified = Math.floor((Date.now() - lastModified.getTime()) / (1000 * 60 * 60 * 24));
          
          if (daysSinceModified <= 7) {
            confidencePoints += 10;
            analysis.reasons.push('NVD entry recently modified');
          }

          // Check exploitability score
          if (nvdData.exploitability_score && nvdData.exploitability_score >= 3.5) {
            confidencePoints += 10;
            analysis.reasons.push(`High exploitability score: ${nvdData.exploitability_score}`);
          }
        }
      } catch (error) {
        console.warn('NVD check failed:', error);
      }
    }
  }

  // Calculate final confidence and determine if it's a zero-day
  analysis.confidence = Math.min(confidencePoints / maxPoints, 1);
  analysis.isZeroDay = analysis.confidence >= 0.4; // 40% threshold

  // Determine risk level
  if (analysis.confidence >= 0.7 || analysis.reasons.some(r => r.includes('KEV'))) {
    analysis.riskLevel = 'critical';
  } else if (analysis.confidence >= 0.5) {
    analysis.riskLevel = 'high';
  } else if (analysis.confidence >= 0.3) {
    analysis.riskLevel = 'medium';
  } else {
    analysis.riskLevel = 'low';
  }

  // Generate recommendations
  if (analysis.isZeroDay) {
    analysis.recommendations.push('Prioritize immediate patching or mitigation');
    analysis.recommendations.push('Monitor vendor security advisories');
    analysis.recommendations.push('Consider network segmentation to limit exposure');
    
    if (!cveId) {
      analysis.recommendations.push('Monitor for CVE assignment');
    }
    
    if (exploitKeywordFound) {
      analysis.recommendations.push('Implement detection rules for known exploit patterns');
    }
  }

  return analysis;
}

/**
 * Quick synchronous zero-day check (no API calls)
 */
export function quickZeroDayCheck(
  cveId: string | null,
  vulnerabilityName: string,
  description: string
): boolean {
  const searchText = `${vulnerabilityName} ${description}`.toLowerCase();
  
  // Check CVE year
  if (cveId) {
    const cveYear = extractCVEYear(cveId);
    const currentYear = new Date().getFullYear();
    if (cveYear >= currentYear - 1) {
      return true;
    }
  }

  // Check keywords
  for (const keyword of ZERO_DAY_KEYWORDS) {
    if (searchText.includes(keyword.toLowerCase())) {
      return true;
    }
  }

  // Check high-profile patterns
  for (const pattern of HIGH_PROFILE_PATTERNS) {
    if (pattern.test(searchText)) {
      return true;
    }
  }

  return false;
}

/**
 * Batch analyze multiple vulnerabilities for zero-day status
 */
export async function batchAnalyzeZeroDays(
  vulnerabilities: Array<{
    cve_id: string | null;
    vulnerability_name: string;
    description: string;
    published_date?: string | null;
  }>,
  options: {
    checkNVD?: boolean;
    checkKEV?: boolean;
    checkEPSS?: boolean;
  } = {}
): Promise<Map<number, ZeroDayAnalysis>> {
  const results = new Map<number, ZeroDayAnalysis>();
  
  // First, do quick local checks to filter candidates
  const candidates: number[] = [];
  
  for (let i = 0; i < vulnerabilities.length; i++) {
    const vuln = vulnerabilities[i];
    const quickCheck = quickZeroDayCheck(vuln.cve_id, vuln.vulnerability_name, vuln.description);
    
    if (quickCheck) {
      candidates.push(i);
    } else {
      // Quick negative result
      results.set(i, {
        isZeroDay: false,
        confidence: 0,
        reasons: [],
        riskLevel: 'low',
        recommendations: [],
      });
    }
  }

  // Deep analysis for candidates
  for (const idx of candidates) {
    const vuln = vulnerabilities[idx];
    const analysis = await analyzeZeroDay(
      vuln.cve_id,
      vuln.vulnerability_name,
      vuln.description,
      vuln.published_date,
      options
    );
    results.set(idx, analysis);
  }

  return results;
}

// Helper functions
function extractCVEYear(cveId: string): number {
  const match = cveId.match(/CVE-(\d{4})-/i);
  return match ? parseInt(match[1]) : 0;
}

function extractCVENumber(cveId: string): number {
  const match = cveId.match(/CVE-\d{4}-(\d+)/i);
  return match ? parseInt(match[1]) : 0;
}

/**
 * Get a list of recently disclosed CVEs that should be prioritized
 */
export function getRecentCVEThreshold(): { year: number; minNumber: number } {
  const currentYear = new Date().getFullYear();
  const currentMonth = new Date().getMonth() + 1;
  
  // Estimate typical CVE assignment rate (~25,000-30,000 per year)
  // Approximate based on month
  const estimatedCVEsThisYear = Math.floor((currentMonth / 12) * 28000);
  
  return {
    year: currentYear,
    minNumber: Math.max(0, estimatedCVEsThisYear - 5000), // Last ~5000 CVEs
  };
}
