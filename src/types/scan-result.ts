export interface NettackerResult {
  id: string;
  target: string;
  startTime: Date;
  endTime?: Date;
  duration?: number;
  hosts: NettackerHost[];
  vulnerabilities: NettackerVulnerability[];
  status: 'running' | 'completed' | 'stopped' | 'error';
  progress: number;
  error?: string;
}

export interface NettackerHost {
  ip: string;
  hostname?: string;
  os?: string;
  ports: NettackerPort[];
  services: NettackerService[];
  timestamp: Date;
}

export interface NettackerPort {
  port: number;
  state: 'open' | 'closed' | 'filtered';
  service?: string;
  version?: string;
}

export interface NettackerService {
  name: string;
  version?: string;
  port: number;
  vulnerabilities?: string[];
}

export interface NettackerVulnerability {
  id: string;
  host: string;
  service: string;
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  cve?: string;
  timestamp: Date;
}

export interface NettackerOptions {
  target: string;
  scanType?: string;
  threads?: number;
  timeout?: number;
  verbose?: boolean;
  saveResults?: boolean;
}

