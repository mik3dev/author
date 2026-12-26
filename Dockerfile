# Tag for the reader, digest of the multi-architecture index for the build.
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node

# One target per app: `demo`, and `server`, the last one and so what `docker build .` makes.
FROM node AS base
WORKDIR /app
# pnpm-workspace.yaml carries the supply-chain settings: every install below obeys them.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/server/package.json apps/server/
COPY apps/demo/package.json apps/demo/
# The pnpm version of package.json's `packageManager`.
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable && corepack install

FROM base AS demo-build
RUN pnpm install --frozen-lockfile --filter demo
COPY tsconfig.base.json ./
COPY apps/demo apps/demo
RUN pnpm --filter demo build

FROM base AS demo-dependencies
RUN pnpm install --frozen-lockfile --prod --filter demo

FROM node AS demo
ENV NODE_ENV=production
WORKDIR /app/apps/demo
COPY --from=demo-dependencies /app/node_modules /app/node_modules
COPY --from=demo-dependencies /app/apps/demo /app/apps/demo
COPY --from=demo-build /app/apps/demo/dist dist
COPY apps/demo/views views
COPY apps/demo/public public
USER node
CMD ["node", "dist/main.js"]

FROM base AS build
RUN pnpm install --frozen-lockfile --filter server
COPY tsconfig.base.json ./
COPY apps/server apps/server
RUN pnpm --filter server build

FROM base AS production-dependencies
RUN pnpm install --frozen-lockfile --prod --filter server

FROM node AS server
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
