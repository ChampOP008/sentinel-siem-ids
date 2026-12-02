export type SiemSeverity = 'critical' | 'high';

export interface SiemAlert {
  severity: SiemSeverity;
  ip: string;
  type: string;
  detail: string;
}

export interface SiemAnalysisReport {
  totalLines: number;
  uniqueIps: number;
  alerts: SiemAlert[];
  flaggedIps: string[];
  blockCommands: string[];
}

export const SAMPLE_AUTH_LOGS = `Dec 02 02:11:04 prod-bastion sshd[4102]: Failed password for invalid user admin from 185.220.101.4 port 44120 ssh2
Dec 02 02:11:07 prod-bastion sshd[4105]: Failed password for invalid user ubuntu from 185.220.101.4 port 44122 ssh2
Dec 02 02:11:11 prod-bastion sshd[4109]: Failed password for root from 185.220.101.4 port 44128 ssh2
Dec 02 02:11:14 prod-bastion sshd[4114]: Failed password for root from 185.220.101.4 port 44131 ssh2
Dec 02 02:11:18 prod-bastion sshd[4118]: Failed password for postgres from 185.220.101.4 port 44135 ssh2
Dec 02 02:12:02 prod-web nginx: 45.142.120.9 "GET /../../etc/passwd HTTP/1.1" 404
Dec 02 02:12:09 prod-web nginx: 45.142.120.9 "GET /products?id=1%20UNION%20SELECT%20null,password HTTP/1.1" 403
Dec 02 02:12:15 prod-web nginx: 45.142.120.9 "POST /wp-login.php HTTP/1.1" 404
Dec 02 02:14:40 prod-bastion sshd[4201]: Failed password for root from 91.240.118.172 port 51002 ssh2
Dec 02 02:14:45 prod-bastion sshd[4204]: Accepted password for root from 91.240.118.172 port 51009 ssh2
Dec 02 02:15:10 prod-bastion sshd[4210]: Accepted publickey for abhay from 103.21.54.12 port 58210 ssh2`;

export function analyzeAuthLogs(rawLogs: string): SiemAnalysisReport {
  const lines = rawLogs.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const ipStats = new Map<
    string,
    { ip: string; failedLogins: number; webProbes: number; acceptedRoot: boolean; users: Set<string> }
  >();
  const alerts: SiemAlert[] = [];

  for (const line of lines) {
    const ipMatch = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    const ip = ipMatch ? ipMatch[1] : null;
    if (!ip) continue;

    if (!ipStats.has(ip)) {
      ipStats.set(ip, { ip, failedLogins: 0, webProbes: 0, acceptedRoot: false, users: new Set() });
    }
    const stat = ipStats.get(ip)!;

    const userMatch = line.match(/for (?:invalid user )?([a-zA-Z0-9_-]+) from/);
    if (userMatch) stat.users.add(userMatch[1]);

    if (/failed password/i.test(line)) {
      stat.failedLogins += 1;
    }
    if (/accepted password for root/i.test(line)) {
      stat.acceptedRoot = true;
    }
    if (/(\.\.\/|union\s+select|wp-login\.php|etc\/passwd)/i.test(line)) {
      stat.webProbes += 1;
    }
  }

  for (const stat of ipStats.values()) {
    if (stat.failedLogins >= 4) {
      alerts.push({
        severity: 'high',
        ip: stat.ip,
        type: stat.users.size >= 3 ? 'Password Spraying / Credential Stuffing' : 'SSH Brute-Force Burst',
        detail: `${stat.failedLogins} failed login attempts targeting ${stat.users.size} account(s): ${Array.from(stat.users).join(', ')}`,
      });
    }
    if (stat.acceptedRoot && stat.failedLogins > 0) {
      alerts.push({
        severity: 'critical',
        ip: stat.ip,
        type: 'Root Login After Prior Failure',
        detail: `Root SSH session accepted immediately after ${stat.failedLogins} failed attempt(s).`,
      });
    }
    if (stat.webProbes > 0) {
      alerts.push({
        severity: 'high',
        ip: stat.ip,
        type: 'Web Path Traversal / SQLi Probe',
        detail: `${stat.webProbes} suspicious web probe(s) (etc/passwd, UNION SELECT, wp-login).`,
      });
    }
  }

  const flaggedIps = Array.from(new Set(alerts.map((a) => a.ip)));
  return {
    totalLines: lines.length,
    uniqueIps: ipStats.size,
    alerts,
    flaggedIps,
    blockCommands: flaggedIps.map((ip) => `sudo ufw deny from ${ip} to any`),
  };
}
