// OutboundAuth A2A (Agent2Agent) endpoint — protocol v1.0, JSON-RPC binding.
// Discovery: https://outboundauth.com/.well-known/agent-card.json
// Accepts SendMessage (and legacy message/send), extracts a domain from the
// message text, runs the same live check engine as /api/check, and returns a
// completed Task with a text summary artifact plus structured data.

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/a2a+json',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      'access-control-allow-headers': 'content-type, a2a-version, authorization',
    },
  });
}

function rpcError(id, code, message) {
  return json({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
}

function extractDomain(text) {
  if (!text) return null;
  const m = String(text).toLowerCase().match(
    /(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}/g
  );
  if (!m) return null;
  const skip = ['outboundauth.com'];
  const found = m.filter((d) => !skip.includes(d));
  return (found[0] || m[0]).replace(/^www\./, '');
}

function messageText(message) {
  if (!message) return '';
  const parts = message.parts || [];
  return parts
    .map((p) => p.text || (p.data ? JSON.stringify(p.data) : ''))
    .join(' ')
    .trim();
}

function summarize(domain, r) {
  const lines = [];
  lines.push(`Email authentication check for ${domain}`);
  if (r.exists === false) lines.push('This domain does not exist — no DNS records of any kind were found. Check the spelling. No score is given.');
  else if (typeof r.overall === 'number') lines.push(`Overall score: ${r.overall}/100`);
  if (r.verdict && r.exists !== false) lines.push(r.verdict);
  const sections = [
    ['SPF', r.spf],
    ['DKIM', r.dkim],
    ['DMARC', r.dmarc],
    ['MX', r.mx],
    ['Blacklists', r.blacklists],
  ];
  for (const [name, s] of sections) {
    if (!s) continue;
    const score = typeof s.score === 'number' ? ` (${s.score}/100)` : '';
    const status = s.status || s.verdict || '';
    lines.push(`${name}:${score} ${status}`.trim());
    const findings = s.findings || s.issues || [];
    for (const f of findings.slice(0, 4)) {
      lines.push(`  - ${typeof f === 'string' ? f : f.message || f.title || JSON.stringify(f)}`);
    }
  }
  if (r.extras) {
    const ex = r.extras;
    const fmt = (label, v) =>
      `${label}: ${v && (typeof v === 'string' ? v.length > 0 : v.found || v.present || v.record) ? 'present' : 'not found'}`;
    lines.push(fmt('BIMI', ex.bimi) + ' · ' + fmt('MTA-STS', ex.mtaSts || ex.mta_sts) + ' · ' + fmt('TLS-RPT', ex.tlsRpt || ex.tls_rpt));
  }
  lines.push('Full visual report & monitoring at outboundauth.com');
  lines.push('Setup help: https://outboundauth.com/#services');
  return lines.join('\n');
}

export async function onRequest(context) {
  const { request } = context;
  if (request.method === 'OPTIONS') return json({});
  if (request.method === 'GET') {
    return json({
      name: 'OutboundAuth Deliverability Agent',
      protocol: 'A2A',
      version: '1.0',
      agentCard: 'https://outboundauth.com/.well-known/agent-card.json',
      usage: 'POST JSON-RPC SendMessage with a message naming a domain, e.g. "Check example.com".',
    });
  }
  if (request.method !== 'POST') return rpcError(null, -32600, 'Method not allowed');

  let body;
  try {
    body = await request.json();
  } catch {
    return rpcError(null, -32700, 'Parse error: body must be JSON');
  }
  const id = body.id ?? null;
  const method = body.method || '';
  const params = body.params || {};

  if (method === 'GetTask' || method === 'tasks/get') {
    // Tasks complete synchronously in the SendMessage response; nothing is stored.
    return rpcError(id, -32001, 'Task not found: tasks complete synchronously and are not stored');
  }
  if (method !== 'SendMessage' && method !== 'message/send') {
    return rpcError(id, -32601, `Method not found: ${method}. Supported: SendMessage`);
  }

  const message = params.message || params;
  const text = messageText(message);
  const dataDomain =
    message && message.parts
      ? (message.parts.find((p) => p.data && p.data.domain) || {}).data?.domain
      : null;
  const domain = extractDomain(dataDomain || text);
  const taskId = crypto.randomUUID();
  const contextId = (message && message.contextId) || crypto.randomUUID();

  if (!domain) {
    return json({
      jsonrpc: '2.0',
      id,
      result: {
        task: {
          id: taskId,
          contextId,
          status: {
            state: 'TASK_STATE_INPUT_REQUIRED',
            message: {
              messageId: crypto.randomUUID(),
              role: 'ROLE_AGENT',
              parts: [{ text: 'Which domain should I check? Send a message like "Check example.com".' }],
            },
            timestamp: new Date().toISOString(),
          },
        },
      },
    });
  }

  let report;
  try {
    const res = await fetch(
      `https://outboundauth.com/api/check?domain=${encodeURIComponent(domain)}`,
      { headers: { accept: 'application/json' } }
    );
    report = await res.json();
  } catch (e) {
    return rpcError(id, -32603, 'Check engine unavailable, please retry');
  }

  const summary = summarize(domain, report);
  return json({
    jsonrpc: '2.0',
    id,
    result: {
      task: {
        id: taskId,
        contextId,
        status: {
          state: 'TASK_STATE_COMPLETED',
          timestamp: new Date().toISOString(),
        },
        artifacts: [
          {
            artifactId: crypto.randomUUID(),
            name: `email-auth-check-${domain}`,
            description: `SPF, DKIM, DMARC, MX and blacklist check for ${domain}`,
            parts: [{ text: summary }, { data: report }],
          },
        ],
        history: [
          {
            messageId: (message && message.messageId) || crypto.randomUUID(),
            role: 'ROLE_USER',
            parts: [{ text }],
          },
        ],
      },
    },
  });
}
