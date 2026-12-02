import { useMemo, useState } from 'react';
import { Check, Copy, Download, ShieldAlert, Terminal, Upload } from 'lucide-react';
import { analyzeAuthLogs, SAMPLE_AUTH_LOGS } from './utils/securityEngines';

const SEV_STYLE = {
  critical: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  high: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
};

export default function App() {
  const [rawLogs, setRawLogs] = useState(SAMPLE_AUTH_LOGS);
  const [copiedUfw, setCopiedUfw] = useState(false);

  const report = useMemo(() => analyzeAuthLogs(rawLogs), [rawLogs]);

  const handleLogUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setRawLogs(await file.text());
  };

  const copyBlocklist = async () => {
    try {
      await navigator.clipboard.writeText(report.blockCommands.join('\n'));
      setCopiedUfw(true);
      setTimeout(() => setCopiedUfw(false), 2000);
    } catch {
      // Ignore clipboard failure
    }
  };

  const exportSiem = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinel-siem-alerts.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#0b060a] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#0b060a]/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400 ring-1 ring-rose-500/30">
              <Terminal className="h-5 w-5" />
            </span>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-white">
                Sentinel IDS SIEM
              </h1>
              <p className="font-mono text-[11px] text-rose-400">
                Log-Based Intrusion Detection &amp; IP Correlation · by Abhay Naik
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-2 font-mono text-xs font-semibold text-slate-200 hover:border-rose-400">
              <Upload className="h-3.5 w-3.5" /> Upload .LOG
              <input type="file" accept=".log,.txt" onChange={handleLogUpload} className="hidden" />
            </label>
            <button
              type="button"
              onClick={exportSiem}
              className="inline-flex items-center gap-1.5 rounded-xl border border-rose-400/30 bg-rose-500/10 px-3.5 py-2 font-mono text-xs font-semibold text-rose-300 hover:bg-rose-500/20"
            >
              <Download className="h-3.5 w-3.5" /> Export SIEM JSON
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard label="Log Events Parsed" value={report.totalLines} color="text-white" />
          <StatCard label="Unique Source IPs" value={report.uniqueIps} color="text-sky-400" />
          <StatCard label="Active Intrusion Alerts" value={report.alerts.length} color="text-rose-400" />
          <StatCard label="Flagged Threat IPs" value={report.flaggedIps.length} color="text-amber-300" />
        </div>

        <div className="grid gap-6 lg:grid-cols-12">
          <div className="space-y-3 rounded-2xl border border-white/10 bg-[#140b12] p-5 lg:col-span-6">
            <h2 className="font-display text-base font-bold text-white">
              Raw Auth / Nginx Log Stream
            </h2>
            <textarea
              rows={14}
              value={rawLogs}
              onChange={(e) => setRawLogs(e.target.value)}
              className="w-full rounded-xl border border-white/10 bg-black/50 p-3.5 font-mono text-[11px] leading-relaxed text-slate-300 outline-none focus:border-rose-400"
            />
          </div>

          <div className="space-y-4 rounded-2xl border border-white/10 bg-[#140b12] p-5 lg:col-span-6">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-2 font-display text-base font-bold text-white">
                <ShieldAlert className="h-4 w-4 text-rose-400" />
                Correlated Intrusion Alerts
              </h3>
              {report.blockCommands.length > 0 && (
                <button
                  type="button"
                  onClick={copyBlocklist}
                  className="inline-flex items-center gap-1 rounded-lg border border-emerald-400/30 bg-emerald-400/10 px-2.5 py-1 font-mono text-[10px] text-emerald-300"
                >
                  {copiedUfw ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedUfw ? 'Copied UFW Rules' : 'Copy UFW Rules'}
                </button>
              )}
            </div>

            <div className="space-y-2.5">
              {report.alerts.map((alert, idx) => (
                <div
                  key={idx}
                  className="rounded-xl border border-rose-500/25 bg-rose-500/10 p-3.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-white">{alert.ip}</span>
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                        SEV_STYLE[alert.severity] || SEV_STYLE.high
                      }`}
                    >
                      {alert.severity}
                    </span>
                  </div>
                  <p className="mt-1 text-xs font-semibold text-rose-200">{alert.type}</p>
                  <p className="mt-1 text-xs text-slate-300">{alert.detail}</p>
                </div>
              ))}
            </div>

            {report.blockCommands.length > 0 && (
              <div>
                <p className="mb-1.5 font-mono text-[10px] text-slate-400 uppercase">
                  Automated Firewall Blocklist (UFW)
                </p>
                <pre className="overflow-x-auto rounded-xl border border-white/10 bg-black/50 p-3 font-mono text-[11px] text-emerald-300">
                  {report.blockCommands.join('\n')}
                </pre>
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}

function StatCard({ label, value, color }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#140b12] p-4">
      <p className="font-mono text-[10px] text-slate-400 uppercase">{label}</p>
      <p className={`mt-1 font-display text-2xl font-bold ${color}`}>{value}</p>
    </div>
  );
}
