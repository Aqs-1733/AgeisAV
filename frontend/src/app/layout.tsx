import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = { title: 'AegisAV', description: '本地 PE 多引擎静态检测工作台。', icons: { icon: '/icon.svg' } };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="zh-CN"><body>{children}</body></html>;
}
