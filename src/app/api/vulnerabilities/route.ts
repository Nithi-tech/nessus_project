// API route to fetch vulnerabilities
import { NextRequest, NextResponse } from 'next/server'
import * as db from '@/lib/database'

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url)
    const reportId = searchParams.get('reportId')
    const hostIp = searchParams.get('hostIp')

    if (!reportId) {
      return NextResponse.json(
        { error: 'Report ID is required' },
        { status: 400 }
      )
    }

    let vulnerabilities
    if (hostIp) {
      vulnerabilities = db.getVulnerabilitiesByHostIp(reportId, hostIp)
    } else {
      vulnerabilities = db.getVulnerabilitiesByReportId(reportId)
    }

    return NextResponse.json(vulnerabilities)
  } catch (error) {
    console.error('Error fetching vulnerabilities:', error)
    return NextResponse.json(
      { error: 'Failed to fetch vulnerabilities' },
      { status: 500 }
    )
  }
}
