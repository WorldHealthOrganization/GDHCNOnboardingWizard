const { spawn } = require('node:child_process');

const command = process.platform === 'win32' ? 'py' : 'python3';
const args = process.platform === 'win32' ? ['-3', 'backend/server.py'] : ['backend/server.py'];

const child = spawn(command, args, {
  stdio: 'inherit',
  env: process.env,
});

child.on('exit', (code) => {
  process.exit(code ?? 0);
});
