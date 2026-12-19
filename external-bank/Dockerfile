FROM node:20-alpine AS builder
WORKDIR /workspace

# Build trust-agent first (required for file: dep resolution)
COPY trust-agent/package.json trust-agent/package-lock.json ./trust-agent/
RUN cd trust-agent && npm ci --ignore-scripts
COPY trust-agent/src ./trust-agent/src
COPY trust-agent/tsconfig.json ./trust-agent/
RUN cd trust-agent && npm run build

# Build external-bank service
COPY external-bank/package.json ./external-bank/
# --install-links copies file: deps instead of symlinking (safe for multi-stage builds)
RUN cd external-bank && npm install --install-links
COPY external-bank/src ./external-bank/src
COPY external-bank/tsconfig.json ./external-bank/
RUN cd external-bank && npm run build

FROM node:20-alpine
WORKDIR /app
COPY --from=builder /workspace/external-bank/dist ./dist
COPY --from=builder /workspace/external-bank/node_modules ./node_modules
COPY --from=builder /workspace/external-bank/package.json ./package.json
EXPOSE 3004
CMD ["node", "dist/server.js"]
