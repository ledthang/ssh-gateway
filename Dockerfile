FROM node:22-alpine
RUN apk add --no-cache openssh-client && addgroup -S -g 10001 gateway && adduser -S -D -u 10001 -G gateway gateway
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY discord-approval.js COMMAND_APPROVAL.md command-approval.js server.js access-requests.js ai-review-response.js ai-review-settings.js managed-ssh.js web-features.js terminal-telemetry.js auth.js web-login.js ui.html app.html login.html ui.css ui-common.js favicon.svg ./
COPY src/ ./src/
COPY bin/reset-admin.js ./bin/reset-admin.js
RUN mkdir /data && chown gateway:gateway /data
USER gateway
ENV DATA_DIR=/data BIND=0.0.0.0 PORT=3000 MCP_BIND=0.0.0.0 MCP_PORT=3001
EXPOSE 3000 3001
CMD ["node","server.js"]
