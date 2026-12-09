FROM node:22-alpine AS builder
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate
WORKDIR /app

COPY packages/typescript-auth-sdk ./packages/typescript-auth-sdk
COPY apps/account-portal ./apps/account-portal

WORKDIR /app/packages/typescript-auth-sdk
RUN pnpm install --frozen-lockfile || pnpm install && pnpm build

WORKDIR /app/apps/account-portal
# NEXT_PUBLIC_* are inlined at build time. CI passes production values as KEY=VALUE lines;
# local builds pass nothing and keep the in-code defaults.
ARG PUBLIC_ENV=""
RUN if [ -n "$PUBLIC_ENV" ]; then printf '%s\n' "$PUBLIC_ENV" > .env.production.local; fi
RUN pnpm install --frozen-lockfile || pnpm install && pnpm build

FROM node:22-alpine AS runtime
# Security fixes from Alpine; npm/corepack are build tools (and most of the image's CVEs): server.js needs neither.
RUN apk upgrade --no-cache && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack && \
    addgroup -g 10001 -S lokoon && adduser -S lokoon -u 10001 -G lokoon
WORKDIR /app
ENV NODE_ENV=production \
    HOSTNAME=0.0.0.0 \
    PORT=3101

COPY --from=builder --chown=lokoon:lokoon /app/apps/account-portal/.next/standalone ./
COPY --from=builder --chown=lokoon:lokoon /app/apps/account-portal/.next/static ./.next/static
COPY --from=builder --chown=lokoon:lokoon /app/apps/account-portal/public ./public

USER lokoon
EXPOSE 3101
CMD ["node", "server.js"]
