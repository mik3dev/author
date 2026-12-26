# Tag for the reader, digest of the multi-architecture index for the build.
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node

FROM node AS base
WORKDIR /app
# pnpm-workspace.yaml carries the supply-chain settings: every install below obeys them.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/server/package.json apps/server/
# The pnpm version of package.json's `packageManager`.
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable && corepack install

FROM base AS build
RUN pnpm install --frozen-lockfile
COPY tsconfig.base.json ./
COPY apps/server apps/server
RUN pnpm --filter server build

FROM base AS production-dependencies
RUN pnpm install --frozen-lockfile --prod

FROM node
ENV NODE_ENV=production
WORKDIR /app/apps/server
COPY --from=production-dependencies /app /app
COPY --from=build /app/apps/server/dist dist
COPY apps/server/migrations migrations
COPY apps/server/views views
# Not from the context: the build copies htmx into it.
COPY --from=build /app/apps/server/public public
USER node
CMD ["node", "dist/main.js"]
