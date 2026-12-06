import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

const server = new McpServer({ name: 'support', version: '1.0.0' });

server.tool(
  'list_tickets',
  'List support tickets in a status column. Read-only.',
  {
    status: { type: 'string', enum: ['open', 'pending', 'closed'] },
    limit: { type: 'number' },
  },
  async ({ status, limit }) => listTickets(status, limit),
);

server.tool(
  'create_note',
  'Create a note for a ticket. Requires confirmation from the user.',
  {
    ticket_id: { type: 'string', pattern: '^TCK-\\d+$' },
    note: { type: 'string', maxLength: 2000 },
    confirm: { type: 'boolean' },
  },
  async ({ ticket_id, note }) => createNote(ticket_id, note),
);

server.connect(process.stdin, process.stdout);
