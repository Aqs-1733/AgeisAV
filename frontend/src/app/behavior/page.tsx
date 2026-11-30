import { Suspense } from 'react';
import { BehaviorWorkspace } from '@/components/behavior-workspace';
export default function Page() { return <Suspense fallback={<div className="shell"><div className="skeleton" style={{ height: 320 }}/></div>}><BehaviorWorkspace/></Suspense>; }
