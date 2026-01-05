import { NextResponse } from 'next/server'
import * as db from '@/lib/database'

export async function GET() {
  try {
    // Test the connection by checking database and fetching organizations
    db.getDatabase() // Initialize/verify database connection
    const organizations = db.getOrganizations()
    
    return NextResponse.json({
      success: true,
      message: 'SQLite database connection successful!',
      organizationsCount: organizations.length,
      organizations: organizations.slice(0, 5),
      databasePath: './data/nessus.db'
    })
  } catch (error) {
    console.error('API route error:', error)
    return NextResponse.json(
      { 
        success: false, 
        error: 'Database connection failed',
        details: error instanceof Error ? error.message : 'Unknown error'
      },
      { status: 500 }
    )
  }
}
