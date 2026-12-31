FROM node:24-alpine
WORKDIR /app
RUN mkdir /data && chown node:node /data
COPY dist/node.mjs ./node.mjs
ENV SYNC_DB=/data/sync.sqlite
USER node
ENTRYPOINT ["node", "/app/node.mjs"]
