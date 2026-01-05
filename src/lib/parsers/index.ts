/**
 * Vulnerability Parsers Index
 * Central export for all vulnerability scanner parsers
 */

// Nessus XML Parser
export { 
  parseNessusXML, 
  isNessusXML,
  type NessusHost,
  type NessusVulnerability,
  type NessusParseResult 
} from './nessus-parser';

// Multi-format parsers (JSON, SARIF, Burp, ZAP, Nuclei, Qualys, OpenVAS)
export {
  parseSARIF,
  parseBurpXML,
  parseZAPReport,
  parseNucleiJSON,
  parseQualysXML,
  parseOpenVASXML,
  detectAndParse,
  type ParsedVulnerability,
  type ParsedHost,
  type GenericParseResult,
} from './multi-format-parser';
