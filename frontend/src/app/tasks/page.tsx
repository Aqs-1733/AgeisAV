import { Suspense } from 'react';
import { TaskLedger } from '@/components/task-ledger';
export default function Page() { return <Suspense fallback={<div className="shell"><div className="skeleton" style={{ height: 320 }}/></div>}><TaskLedger/></Suspense>; }
