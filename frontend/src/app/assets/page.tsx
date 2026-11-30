import { Suspense } from 'react';
import { AssetStatus } from '@/components/asset-status';
export default function Page() { return <Suspense fallback={<div className="shell"><div className="skeleton" style={{ height: 320 }}/></div>}><AssetStatus/></Suspense>; }
