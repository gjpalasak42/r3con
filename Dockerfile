FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    PORT=3000 \
    DB_PATH=/app/data/app.db

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --chown=node:node . .
RUN mkdir -p /app/data /app/public/nmap /app/public/files \
    && chown -R node:node /app/data /app/public/nmap /app/public/files

USER node

EXPOSE 3000

CMD ["npm", "start"]
