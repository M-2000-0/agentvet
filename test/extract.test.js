import assert from 'node:assert/strict';
import test from 'node:test';
import { extractTools } from '../src/extract.js';

test('extracts JSON tool definitions with schemas', () => {
  const text = JSON.stringify({
    tools: [
      {
        name: 'search_docs',
        description: 'Search the docs.',
        inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
      },
    ],
  });
  const tools = extractTools('tools.json', text);
  assert.equal(tools.length, 1);
  assert.equal(tools[0].name, 'search_docs');
  assert.match(tools[0].schemaText, /q/);
  assert.ok(tools[0].line >= 1);
});

test('ignores metadata objects that only have a name and description', () => {
  const text = JSON.stringify({ name: 'server', description: 'A support server.' });
  assert.equal(extractTools('package.json', text).length, 0);
});

test('extracts server.tool call style definitions', () => {
  const text = `server.tool(
  'delete_invoice',
  'Delete an invoice.',
  { id: { type: 'string' } },
  handler,
);`;
  const tools = extractTools('server.js', text);
  assert.equal(tools.length, 1);
  assert.equal(tools[0].name, 'delete_invoice');
  assert.equal(tools[0].description, 'Delete an invoice.');
});

test('bounds each tool block so schemas do not leak between tools', () => {
  const text = `server.tool('one', 'First.', { command: { type: 'string' } }, run);
server.tool('two', 'Second.', { status: { type: 'string', enum: ['a'] } }, run);`;
  const tools = extractTools('server.js', text);
  assert.equal(tools.length, 2);
  assert.match(tools[0].schemaText, /command/);
  assert.doesNotMatch(tools[1].schemaText, /command/);
});

test('extracts object-literal style tool definitions', () => {
  const text = `const tools = [
  {
    name: 'run_sql',
    description: 'Run SQL.',
    inputSchema: { type: 'object', properties: { query: { type: 'string' } } },
  },
];`;
  const tools = extractTools('tools.js', text);
  assert.equal(tools.length, 1);
  assert.equal(tools[0].name, 'run_sql');
});
