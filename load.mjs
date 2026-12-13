// Preload: node --import vibealloy-sdk/load server.js
// Fills process.env before the app's own modules run, then removes the key
// settings so app code cannot fetch again. On failure the app does not start.
import { load, keySettings } from './index.mjs';

try {
  await load();
  for (const name of keySettings) delete process.env[name];
} catch (error) {
  process.stderr.write(`vibealloy: ${error.name === 'AlloyError' ? error.message : error.stack}\n`);
  process.exit(1);
}
