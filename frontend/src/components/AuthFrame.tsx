import type { ReactNode } from "react";
import { TrustmeshBrand } from "./TrustmeshBrand";

export function AuthFrame({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <div className="grid min-h-screen bg-[#071118] text-white lg:grid-cols-[1.05fr_1fr]">
      <aside className="relative isolate hidden flex-col justify-between overflow-hidden border-r border-white/[.07] bg-[#09171e] p-12 lg:flex xl:p-16">
        <div aria-hidden="true" className="auth-hero-backdrop" />
        <div className="relative"><TrustmeshBrand />
          <p className="mt-3 pl-[4.25rem] text-[11px] font-semibold uppercase tracking-[.18em] text-[#8da5ae]">Secure evidence exchange</p>
        </div>
        <div className="relative max-w-xl">
          <p className="mb-4 text-xs font-bold uppercase tracking-[.17em] text-[#a6ffd2]">Commit · verify · prove</p>
          <h2 className="text-[clamp(2rem,3.2vw,3.25rem)] font-semibold leading-[1.08] tracking-[-.04em]">Evidence both organizations can verify.</h2>
          <p className="mt-4 max-w-lg text-base leading-7 text-[#bacbd0]">TRUSTMESH records what was exchanged and gives the receiver independent checks against the original bytes.</p>
          <ol className="mt-8 grid gap-3 text-sm text-[#d8e3e6]">
            <li className="flex items-start gap-4 rounded-xl border border-white/[.08] bg-white/[.025] p-4"><span className="font-mono font-bold text-signal">01</span><span><strong className="font-semibold text-white">Seal the files.</strong> Record SHA-256 hashes in an evidence manifest.</span></li>
            <li className="flex items-start gap-4 rounded-xl border border-white/[.08] bg-white/[.025] p-4"><span className="font-mono font-bold text-signal">02</span><span><strong className="font-semibold text-white">Record the exchange.</strong> Sign the handover and submit its Registry record.</span></li>
            <li className="flex items-start gap-4 rounded-xl border border-white/[.08] bg-white/[.025] p-4"><span className="font-mono font-bold text-signal">03</span><span><strong className="font-semibold text-white">Check the receipt.</strong> Recompute hashes and inspect the signed acknowledgment.</span></li>
          </ol>
        </div>
        <p className="relative max-w-lg border-t border-white/[.09] pt-4 text-xs leading-5 text-[#9aadb6]">A matching hash shows that bytes match the recorded value. It does not prove that the evidence is true or complete.</p>
      </aside>
      <main className="flex items-center justify-center px-5 py-10 sm:px-8 lg:p-12">
        <div className="w-full max-w-md">
          <div className="mb-9 lg:hidden"><TrustmeshBrand compact /></div>
          <p className="mb-2 text-xs font-bold uppercase tracking-[.16em] text-[#8ba2ab]">Secure workspace access</p>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {subtitle && <p className="mt-2 text-sm leading-6 text-[#9aadb6]">{subtitle}</p>}
          <div className="mt-6">{children}</div>
        </div>
      </main>
    </div>
  );
}
