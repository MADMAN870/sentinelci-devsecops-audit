# ── deps ── (better-sqlite3 installed without native build: skipped at runtime via DB_ENGINE=node)
FROM node:22-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

# ── builder ──
FROM node:22-slim AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
COPY next-config.js ./next.config.js
RUN npm run build

# ── runner: node:22 ships the built-in node:sqlite engine ──
FROM node:22-slim AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV DB_ENGINE=node
COPY --from=deps /app/node_modules ./node_modules
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/pages ./pages
COPY --from=builder /app/lib ./lib
COPY --from=builder /app/data ./data
COPY --from=builder /app/styles ./styles
COPY --from=builder /app/styles.css ./styles.css
COPY --from=builder /app/postcss.config.js ./postcss.config.js
COPY --from=builder /app/tailwind.config.js ./tailwind.config.js
COPY --from=builder /app/next-config.js ./next.config.js
COPY --from=builder /app/next.config.js ./next.config.js
COPY --from=builder /app/package.json ./package.json
RUN mkdir -p /app/data && chown -R 1000:1000 /app
# Numeric uid/gid so the runtime user resolves the same on any host.
USER 1000:1000
EXPOSE 3000
# Respect the configured listen port so the probe matches how the container is
# started (the run script passes -p and sets PORT).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "const p=process.env.PORT||3000; fetch('http://127.0.0.1:'+p+'/api/auth/status').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["npm", "start"]
