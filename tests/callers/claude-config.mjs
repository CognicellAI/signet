import { readFileSync } from 'node:fs';
import { createSignetClaudeServer } from '../../sdk/typescript/dist/claude.js';
const config = JSON.parse(readFileSync(0,'utf8'));
console.log(JSON.stringify(createSignetClaudeServer(config.bridge,config.path)));
