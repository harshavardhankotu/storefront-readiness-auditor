FROM apify/actor-node:22 AS builder

COPY --chown=myuser package*.json ./
RUN npm ci --include=dev --audit=false --fund=false

COPY --chown=myuser tsconfig.json ./
COPY --chown=myuser src ./src
RUN npm run build

FROM apify/actor-node:22 AS runner

COPY --chown=myuser package*.json ./
RUN npm --quiet set progress=false \
    && npm ci --omit=dev --omit=optional --audit=false --fund=false \
    && echo "Installed production dependencies."

COPY --chown=myuser --from=builder /home/myuser/dist ./dist
COPY --chown=myuser .actor ./.actor
COPY --chown=myuser README.md ./README.md

CMD ["node", "dist/main.js"]
