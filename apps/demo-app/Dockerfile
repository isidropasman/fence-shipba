# Build context: repository root. Run `pnpm --filter @immune/demo-app docker:build` (it builds dist/ first).
FROM node:22-alpine AS deps
WORKDIR /app
RUN npm init -y >/dev/null && npm install --omit=dev --no-audit --no-fund express@5.1.0 lodash@4.17.11

FROM node:22-alpine
ENV NODE_ENV=production HOST=127.0.0.1
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY packages/node-agent/dist ./node_modules/@immune/node/dist
COPY packages/node-agent/package.json ./node_modules/@immune/node/package.json
COPY apps/demo-app/dist/server.cjs ./server.cjs
USER node
EXPOSE 4201 4211
CMD ["node", "server.cjs"]
