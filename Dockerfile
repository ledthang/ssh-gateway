FROM node:22-alpine
RUN apk add --no-cache openssh-client && addgroup -S gateway && adduser -S -G gateway gateway
WORKDIR /app
COPY server.js ui.html package.json ./
RUN mkdir /data && chown gateway:gateway /data
USER gateway
ENV DATA_DIR=/data BIND=0.0.0.0 PORT=3000
EXPOSE 3000
CMD ["node","server.js"]
