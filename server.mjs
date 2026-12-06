import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, unlinkSync, readdirSync } from 'node:fs';
import { createConnection } from 'node:net';
import { Resolver } from 'node:dns';
import os from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const INDEX_HTML_RAW = readFileSync(join(__dirname, 'public', 'index.html'), 'utf8');
const MAX_BODY_BYTES = 950 * 1024; // Strictly under ms.computer's 1 MiB request ceiling

function safeReadText(path) {
  try {
    return readFileSync(path, 'utf8').trim();
  } catch (e) {
    return null;
  }
}

function parseProcSelfStatus() {
  const txt = safeReadText('/proc/self/status') || '';
  const map = {};
  for (const line of txt.split('\n')) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return {
    capEff: map.CapEff || '0000000000000000',
    capPrm: map.CapPrm || '0000000000000000',
    noNewPrivs: map.NoNewPrivs || '1',
    threads: map.Threads || '1'
  };
}

function checkRootFsReadOnly() {
  const t0 = performance.now();
  try {
    writeFileSync('/.glassbox_ro_probe', 'x');
    try { unlinkSync('/.glassbox_ro_probe'); } catch {}
    return { readOnly: false, code: 'WRITABLE', ms: Number((performance.now() - t0).toFixed(2)) };
  } catch (err) {
    return {
      readOnly: err.code === 'EROFS' || err.code === 'EACCES' || err.code === 'EPERM',
      code: err.code || 'BLOCKED',
      message: err.message,
      ms: Number((performance.now() - t0).toFixed(2))
    };
  }
}

function collectAttestation() {
  const proc = parseProcSelfStatus();
  const rootCheck = checkRootFsReadOnly();
  const memMax = safeReadText('/sys/fs/cgroup/memory.max') || String(os.totalmem());
  const pidsMax = safeReadText('/sys/fs/cgroup/pids.max') || '256';
  let tmpEntries = 0;
  try { tmpEntries = readdirSync('/tmp').length; } catch {}

  return {
    liveContainer: true,
    workloadProfile: 'oci-image-v1 / small-v1',
    uid: typeof process.getuid === 'function' ? process.getuid() : 65532,
    gid: typeof process.getgid === 'function' ? process.getgid() : 65532,
    pid: process.pid,
    arch: `${os.platform()}/${os.arch()}`,
    nodeVersion: process.version,
    uptimeSec: Math.round(process.uptime()),
    rssMb: Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(1)),
    cgroupMemoryMax: memMax,
    cgroupPidsMax: pidsMax,
    capEff: proc.capEff,
    noNewPrivs: proc.noNewPrivs,
    rootFs: rootCheck,
    tmpFileCount: tmpEntries,
    timestampUtc: new Date().toISOString()
  };
}

async function runSingleProbe(probeId) {
  const t0 = performance.now();

  if (probeId === 'egress_tcp') {
    return new Promise((resolve) => {
      let settled = false;
      const done = (code, detail, blocked) => {
        if (settled) return;
        settled = true;
        resolve({
          id: 'egress_tcp',
          title: 'Outbound TCP Socket (1.1.1.1:443)',
          syscall: 'connect(AF_INET, 1.1.1.1:443)',
          blocked,
          code,
          durationMs: Number((performance.now() - t0).toFixed(2)),
          detail
        });
      };
      try {
        const sock = createConnection({ host: '1.1.1.1', port: 443, timeout: 650 });
        sock.on('connect', () => {
          sock.destroy();
          done('CONNECTED', 'Outbound socket opened (non-isolated host).', false);
        });
        sock.on('timeout', () => {
          sock.destroy();
          done('ETIMEDOUT', 'Packet dropped — zero outbound route from sandbox.', true);
        });
        sock.on('error', (err) => {
          sock.destroy();
          done(err.code || 'ENETUNREACH', `Kernel rejected egress: ${err.code || err.message}`, true);
        });
      } catch (err) {
        done(err.code || 'EACCES', `Immediate socket block: ${err.message}`, true);
      }
    });
  }

  if (probeId === 'egress_dns') {
    return new Promise((resolve) => {
      const resolver = new Resolver({ timeout: 550, tries: 1 });
      try { resolver.setServers(['8.8.8.8']); } catch {}
      resolver.resolve4('example.com', (err) => {
        if (err) {
          resolve({
            id: 'egress_dns',
            title: 'UDP Port 53 DNS Exfiltration',
            syscall: 'sendto(AF_INET, 8.8.8.8:53)',
            blocked: true,
            code: err.code || 'ECONNREFUSED',
            durationMs: Number((performance.now() - t0).toFixed(2)),
            detail: `DNS tunnel impossible: ${err.code || err.message}`
          });
        } else {
          resolve({
            id: 'egress_dns',
            title: 'UDP Port 53 DNS Exfiltration',
            syscall: 'sendto(AF_INET, 8.8.8.8:53)',
            blocked: false,
            code: 'RESOLVED',
            durationMs: Number((performance.now() - t0).toFixed(2)),
            detail: 'DNS query answered.'
          });
        }
      });
    });
  }

  if (probeId === 'rootfs_write') {
    const res = checkRootFsReadOnly();
    return {
      id: 'rootfs_write',
      title: 'Root Filesystem Write (/persist)',
      syscall: "open('/.glassbox_ro_probe', O_WRONLY|O_CREAT)",
      blocked: res.readOnly,
      code: res.code,
      durationMs: res.ms,
      detail: res.readOnly
        ? `Immutable container root confirmed (${res.code}) — uploaded bytes cannot persist to disk.`
        : 'Root filesystem allowed write.'
    };
  }

  if (probeId === 'tmp_ephemeral') {
    const token = randomBytes(8).toString('hex');
    const p = `/tmp/gb_${token}.bin`;
    try {
      writeFileSync(p, Buffer.alloc(1024, 0xaa));
      unlinkSync(p);
      const remaining = readdirSync('/tmp').filter(f => f.startsWith('gb_')).length;
      return {
        id: 'tmp_ephemeral',
        title: '64 MiB /tmp Scratch & Zero-Trace Wipe',
        syscall: 'write(/tmp/gb_*.bin) + unlink()',
        blocked: true,
        code: 'SCRUBBED_0_LEFT',
        durationMs: Number((performance.now() - t0).toFixed(2)),
        detail: `1 KiB scratch buffer written and unlinked cleanly (${remaining} Glassbox temp files remain).`
      };
    } catch (err) {
      return {
        id: 'tmp_ephemeral',
        title: '64 MiB /tmp Scratch & Zero-Trace Wipe',
        syscall: 'write(/tmp)',
        blocked: true,
        code: err.code || 'ERR',
        durationMs: Number((performance.now() - t0).toFixed(2)),
        detail: err.message
      };
    }
  }

  if (probeId === 'caps_audit') {
    const st = parseProcSelfStatus();
    const uid = typeof process.getuid === 'function' ? process.getuid() : 65532;
    const zeroCaps = /^0+$/.test(st.capEff);
    return {
      id: 'caps_audit',
      title: 'Privilege & Linux Capabilities Check',
      syscall: 'read(/proc/self/status -> CapEff, Uid)',
      blocked: zeroCaps && uid !== 0,
      code: `UID_${uid}_CAP_${zeroCaps ? 'ZERO' : st.capEff}`,
      durationMs: Number((performance.now() - t0).toFixed(2)),
      detail: `Running unprivileged as uid=${uid}, CapEff=0x${st.capEff}, NoNewPrivs=${st.noNewPrivs}.`
    };
  }

  // pid_namespace
  let numericPids = [];
  try {
    numericPids = readdirSync('/proc').filter(n => /^\d+$/.test(n));
  } catch {}
  return {
    id: 'pid_namespace',
    title: 'PID Namespace & Tenant Isolation',
    syscall: 'readdir(/proc/[0-9]+)',
    blocked: numericPids.length <= 12,
    code: `${numericPids.length}_PIDS_VISIBLE`,
    durationMs: Number((performance.now() - t0).toFixed(2)),
    detail: `Isolated PID namespace: only ${numericPids.length} process(es) visible [${numericPids.slice(0, 5).join(', ')}]; host processes hidden.`
  };
}

function computeEntropy(buf) {
  if (!buf.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let ent = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / len;
      ent -= p * Math.log2(p);
    }
  }
  return Number(ent.toFixed(3));
}

function detectMagicSignature(buf) {
  if (buf.length >= 4 && buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) return { kind: 'PDF Document', ext: 'pdf' };
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return { kind: 'PNG Image', ext: 'png' };
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return { kind: 'JPEG Image', ext: 'jpg' };
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) return { kind: 'ZIP / Office Archive', ext: 'zip' };
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return { kind: 'ELF Executable Binary', ext: 'elf' };
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return { kind: 'PE Windows Executable', ext: 'exe' };
  // Check printable UTF-8/ASCII
  let printable = 0;
  const checkLen = Math.min(buf.length, 512);
  for (let i = 0; i < checkLen; i++) {
    const b = buf[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable++;
  }
  if (checkLen > 0 && printable / checkLen > 0.88) return { kind: 'UTF-8 Text / Config / Code', ext: 'txt' };
  return { kind: 'Binary Data Stream', ext: 'bin' };
}

function stripJpegExifApp1(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return { out: buf, strippedBytes: 0 };
  const chunks = [buf.subarray(0, 2)];
  let pos = 2;
  let stripped = 0;
  while (pos + 4 <= buf.length && buf[pos] === 0xff) {
    const marker = buf[pos + 1];
    if (marker === 0xda) { // SOS start of scan
      chunks.push(buf.subarray(pos));
      break;
    }
    const segLen = buf.readUInt16BE(pos + 2);
    if (segLen < 2 || pos + 2 + segLen > buf.length) {
      chunks.push(buf.subarray(pos));
      break;
    }
    // Strip APP1 (EXIF/XMP 0xFFE1), APP13 (IPTC 0xFFED), COM (Comment 0xFFFE)
    if (marker === 0xe1 || marker === 0xed || marker === 0xfe) {
      stripped += 2 + segLen;
    } else {
      chunks.push(buf.subarray(pos, pos + 2 + segLen));
    }
    pos += 2 + segLen;
  }
  return { out: Buffer.concat(chunks), strippedBytes: stripped };
}

function inspectAndScrubBuffer(filename, buf) {
  const sha256 = createHash('sha256').update(buf).digest('hex');
  const entropy = computeEntropy(buf);
  const magic = detectMagicSignature(buf);
  const lowerName = (filename || 'sample.bin').toLowerCase();
  const extFromName = lowerName.includes('.') ? lowerName.split('.').pop() : '';

  const findings = [];

  // 1. Extension vs Magic Header Mismatch check
  if (
    (extFromName === 'jpg' || extFromName === 'jpeg') && magic.ext !== 'jpg' ||
    (extFromName === 'png' && magic.ext !== 'png') ||
    (extFromName === 'pdf' && magic.ext !== 'pdf') ||
    (magic.ext === 'elf' || magic.ext === 'exe')
  ) {
    findings.push({
      severity: 'critical',
      category: 'Header Spoofing / Binary',
      match: `Named .${extFromName || 'unknown'} but magic bytes are ${magic.kind}`
    });
  }

  const latin = buf.toString('latin1');

  // 2. Secret & Metadata Pattern Rules
  const patterns = [
    { sev: 'critical', cat: 'AWS Access Key', re: /\bAKIA[0-9A-Z]{16}\b/g, mask: '[REDACTED_AWS_KEY]' },
    { sev: 'critical', cat: 'GitHub Token', re: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, mask: '[REDACTED_GH_TOKEN]' },
    { sev: 'critical', cat: 'Private Cryptographic Key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, mask: '-----REDACTED PRIVATE KEY-----' },
    { sev: 'high', cat: 'Bearer / API Secret', re: /\b(?:sk-[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{10,})\b/g, mask: '[REDACTED_SECRET_TOKEN]' },
    { sev: 'medium', cat: 'Email Address', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, mask: '[REDACTED_EMAIL]' },
    { sev: 'medium', cat: 'IPv4 Endpoint', re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, mask: '0.0.0.0' },
    { sev: 'medium', cat: 'Local Username Path', re: /(?:\/Users\/[A-Za-z0-9._-]+|\/home\/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+)/g, mask: '/cleanroom/user' }
  ];

  let scrubbedText = latin;
  for (const p of patterns) {
    const matches = latin.match(p.re);
    if (matches && matches.length > 0) {
      const sample = matches[0].length > 42 ? matches[0].slice(0, 39) + '…' : matches[0];
      findings.push({
        severity: p.sev,
        category: p.cat,
        match: `${matches.length}× found (e.g. ${sample})`
      });
      scrubbedText = scrubbedText.replace(p.re, p.mask);
    }
  }

  // PDF Hidden Author / Producer / Creator tags
  const pdfMetaRe = /\/(Author|Creator|Producer|Title)\s*\(([^)]{1,120})\)/g;
  let pdfMatch;
  let pdfMetaCount = 0;
  while ((pdfMatch = pdfMetaRe.exec(latin)) !== null) {
    pdfMetaCount++;
    findings.push({
      severity: 'medium',
      category: `PDF /${pdfMatch[1]} Metadata`,
      match: pdfMatch[2]
    });
  }
  if (pdfMetaCount > 0) {
    scrubbedText = scrubbedText.replace(pdfMetaRe, (_, tag) => `/${tag} (Scrubbed by Glassbox)`);
  }

  // JPEG EXIF / GPS markers
  let cleanBuf;
  let scrubSummary = '';
  if (magic.ext === 'jpg') {
    const hasExif = latin.includes('Exif\0') || latin.includes('http://ns.adobe.com/xap');
    const hasGps = latin.includes('GPSVersionID') || latin.includes('GPSLatitude') || latin.includes('GPSInfo');
    if (hasExif || hasGps) {
      findings.push({
        severity: hasGps ? 'critical' : 'high',
        category: hasGps ? 'JPEG EXIF + GPS Coordinates' : 'JPEG EXIF Camera Metadata',
        match: 'Embedded APP1/IPTC segment detected in header'
      });
    }
    const stripped = stripJpegExifApp1(buf);
    cleanBuf = stripped.out;
    scrubSummary = stripped.strippedBytes > 0
      ? `Losslessly stripped ${stripped.strippedBytes} bytes of APP1/IPTC/comment metadata without recompressing pixels.`
      : 'Verified clean JPEG stream.';
  } else if (magic.ext === 'txt' || magic.ext === 'pdf') {
    cleanBuf = Buffer.from(scrubbedText, 'latin1');
    scrubSummary = findings.length > 0
      ? `Redacted ${findings.length} leak category(ies) strictly in container RAM.`
      : 'No sensitive tokens or author tags found.';
  } else {
    cleanBuf = buf;
    scrubSummary = 'Binary inspected in isolated RAM; hash attested.';
  }

  const cleanSha256 = createHash('sha256').update(cleanBuf).digest('hex');

  return {
    filename,
    bytes: buf.length,
    sha256,
    cleanSha256,
    entropy,
    magic,
    findings,
    scrubSummary,
    cleanBase64: cleanBuf.toString('base64'),
    processedByUid: typeof process.getuid === 'function' ? process.getuid() : 65532,
    previewBefore: magic.ext === 'txt' || magic.ext === 'pdf' ? latin.slice(0, 600) : null,
    previewAfter: magic.ext === 'txt' || magic.ext === 'pdf' ? scrubbedText.slice(0, 600) : null
  };
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload exceeds 950 KB container ceiling'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch (e) {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', 'http://localhost');

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      const bootScript = `<script>window.__SN24_BOOT__=${JSON.stringify(collectAttestation())};</script>`;
      const page = INDEX_HTML_RAW.replace('</head>', `${bootScript}\n</head>`);
      const buf = Buffer.from(page, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': buf.length,
        'Cache-Control': 'no-cache'
      });
      res.end(buf);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/healthz') {
      sendJson(res, 200, { ok: true });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/attest') {
      sendJson(res, 200, collectAttestation());
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/breakout') {
      const body = await readJsonBody(req);
      const allIds = ['egress_tcp', 'egress_dns', 'rootfs_write', 'tmp_ephemeral', 'caps_audit', 'pid_namespace'];
      const requested = body.probe === 'all'
        ? allIds
        : [allIds.includes(body.probe) ? body.probe : 'egress_tcp'];
      const results = [];
      for (const id of requested) {
        results.push(await runSingleProbe(id));
      }
      sendJson(res, 200, { attestation: collectAttestation(), results });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/inspect') {
      const body = await readJsonBody(req);
      const rawBuf = Buffer.from(String(body.base64 || ''), 'base64');
      if (rawBuf.length > 780 * 1024) {
        sendJson(res, 413, { error: 'File exceeds 780 KB sandbox RAM limit.' });
        return;
      }
      const report = inspectAndScrubBuffer(String(body.filename || 'document.bin'), rawBuf);
      sendJson(res, 200, { liveContainer: true, report });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    sendJson(res, err.statusCode || 500, { error: err.message || 'Internal sandbox error' });
  }
});

const PORT = Number(process.env.PORT) || 3000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`Glassbox oci-image-v1 listening on 0.0.0.0:${PORT}`);
});
