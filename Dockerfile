FROM apify/actor-node:22 AS builder
WORKDIR /usr/src/app

COPY --chown=myuser:myuser package*.json ./
RUN npm ci --include=dev --audit=false --fund=false

COPY --chown=myuser:myuser tsconfig.json ./
COPY --chown=myuser:myuser src ./src
RUN npm run build

FROM apify/actor-node:22 AS runner
WORKDIR /usr/src/app

COPY --chown=myuser:myuser package*.json ./
RUN npm --quiet set progress=false \
    && npm ci --omit=dev --omit=optional --audit=false --fund=false \
    && echo "Installed production dependencies."

COPY --chown=myuser:myuser --from=builder /usr/src/app/dist ./dist
COPY --chown=myuser:myuser .actor ./.actor
COPY --chown=myuser:myuser README.md ./README.md

CMD ["node", "dist/main.js"]
