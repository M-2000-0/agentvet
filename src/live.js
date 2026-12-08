import { evaluateContext } from './scan.js';
import { VERSION } from './version.js';

function parseSse(text) {
  const lines = text.split(/\r?\n/).filter((line) => line.startsWith('data:'));
  if (lines.length === 0) return {};
  return JSON.parse(lines[lines.length - 1].slice(5).trim());
}

export async function scanUrl(url) {
  let sessionId = null;

  async function rpc(payload) {
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    };
    if (sessionId) headers['mcp-session-id'] = sessionId;
    const response = await fetch(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000),
    });
    sessionId = response.headers.get('mcp-session-id') || sessionId;
    const text = await response.text();
    if (!response.ok) {
      throw new Error(`MCP endpoint returned ${response.status}: ${text.slice(0, 200)}`);
    }
    if (!text) return {};
    const contentType = response.headers.get('content-type') || '';
    return contentType.includes('text/event-stream') ? parseSse(text) : JSON.parse(text);
  }

  const init = await rpc({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'agentvet', version: VERSION },
    },
  });
  if (init.error) throw new Error(`initialize failed: ${init.error.message || 'unknown error'}`);

  try {
    await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' });
  } catch {
    // Some servers reject the notification; tools/list often still works.
  }

  const listed = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  if (listed.error) throw new Error(`tools/list failed: ${listed.error.message || 'unknown error'}`);

  const advertised = listed.result && Array.isArray(listed.result.tools) ? listed.result.tools : [];
  const tools = advertised.filter((tool) => tool && typeof tool === 'object');
  const label = `mcp://${new URL(url).host}${new URL(url).pathname}`;
  const text = JSON.stringify(tools, null, 2);

  return evaluateContext({
    file: label,
    text,
    tools: tools.map((tool, index) => ({
      name: String(tool.name || `tool_${index}`),
      description: typeof tool.description === 'string' ? tool.description : '',
      schemaText: tool.inputSchema ? JSON.stringify(tool.inputSchema) : '',
      block: JSON.stringify(tool).slice(0, 4000),
      line: index + 1,
      annotations: tool.annotations && typeof tool.annotations === 'object' ? tool.annotations : null,
      source: 'live',
    })),
    isCode: false,
    isDoc: false,
  });
}
