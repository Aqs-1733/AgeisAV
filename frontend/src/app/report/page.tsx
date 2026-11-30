import { Suspense } from 'react';
import { ReportDetail } from '@/components/report-detail';
export default function Page() { return <Suspense fallback={<div className="shell"><div className="skeleton" style={{ height: 320 }}/></div>}><ReportDetail/></Suspense>; }
