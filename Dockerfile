FROM node:22-alpine AS ui-builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM python:3.12-slim AS sentinel-cli
WORKDIR /opt/sentinel-ids
COPY --from=ui-builder /app/dist ./dist
COPY engine ./engine
COPY tests ./tests
COPY scripts ./scripts
COPY pyproject.toml ./

ENTRYPOINT ["python3", "-m", "engine.sentinel_siem"]
CMD ["--json"]
