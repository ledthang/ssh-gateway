'use strict';
const { createApplication } = require('./src/application');
const application = createApplication();
const { server, mcpServer, config } = application;
function start() {
  let shuttingDown = false;
  const shutdown = async (exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    const deadline = setTimeout(() => {
      console.error('Shutdown deadline exceeded');
      process.exit(1);
    }, 30000);
    try {
      await application.close();
      process.exitCode = exitCode;
    } catch (error) {
      console.error('Shutdown failed: ' + error.message);
      process.exitCode = 1;
    } finally {
      clearTimeout(deadline);
    }
  };
  process.once('SIGTERM', () => void shutdown());
  process.once('SIGINT', () => void shutdown());
  const fail = (name, error) => {
    console.error(name + ' listener failed: ' + error.message);
    void shutdown(1);
  };
  server.on('error', e => fail('Web', e));
  mcpServer.on('error', e => fail('MCP', e));
  server.listen(config.PORT, config.BIND, () => console.log('Web UI listening on ' + config.BIND + ':' + config.PORT));
  mcpServer.listen(config.MCP_PORT, config.MCP_BIND, () =>
    console.log('MCP listening on ' + config.MCP_BIND + ':' + config.MCP_PORT)
  );
}
if (require.main === module) start();
module.exports = application;
module.exports.start = start;
