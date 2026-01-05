// API route to fetch organizations with their report stats
import { NextResponse } from 'next/server'
import * as db from '@/lib/database'

export async function GET(request: Request) {
  try {
    const { searchParams } = new URL(request.url)
    const sourceType = searchParams.get('sourceType') as 'internal' | 'external' | null

    const orgs = db.getOrganizationsWithReportStats(sourceType || undefined)
    
    // Process organizations with their latest report data
    const processedOrgs = orgs.map((org: { 
      id: string
      name: string
      source_type: 'internal' | 'external'
      report_count: number
    }) => {
      const latestReport = db.getLatestReportByOrgId(org.id)
      const reports = db.getReportsByOrgId(org.id).filter(r => r.status === 'completed')
      
      return {
        id: org.id,
        name: org.name,
        source_type: org.source_type,
        report_count: reports.length,
        latest_scan: latestReport?.scan_end_date || '',
        total_ips: latestReport?.total_ips_tested || 0,
        total_vulnerabilities: latestReport?.total_vulnerabilities || 0,
        critical_count: latestReport?.critical_count || 0,
        high_count: latestReport?.high_count || 0,
        medium_count: latestReport?.medium_count || 0,
        low_count: latestReport?.low_count || 0,
        info_count: latestReport?.info_count || 0,
        reports: reports
      }
    })

    return NextResponse.json(processedOrgs)
  } catch (error) {
    console.error('Error fetching organizations:', error)
    return NextResponse.json(
      { error: 'Failed to fetch organizations' },
      { status: 500 }
    )
  }
}
