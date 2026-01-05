// API route to fetch reports
import { NextResponse } from 'next/server'
import * as db from '@/lib/database'

export async function GET(request: Request) {
  try {
    const { searchParams } = new URL(request.url)
    const orgId = searchParams.get('orgId')

    let reports
    if (orgId) {
      reports = db.getReportsByOrgId(orgId)
    } else {
      reports = db.getAllReports()
    }

    return NextResponse.json(reports)
  } catch (error) {
    console.error('Error fetching reports:', error)
    return NextResponse.json(
      { error: 'Failed to fetch reports' },
      { status: 500 }
    )
  }
}
