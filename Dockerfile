FROM node:22-bookworm-slim AS dashboard-build
WORKDIR /app/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
COPY extension/palette.css extension/crimson-mist.css extension/dim-flashes.mjs /app/extension/
RUN npm run build

FROM python:3.12-slim-bookworm
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir --timeout 300 --retries 10 -r backend/requirements.txt
COPY backend/*.py backend/
# Module 6 — shared scoring policy.
COPY extension/modules/cryptojacking/policy.json extension/modules/cryptojacking/policy.json
COPY extension/manifest.json extension/modules.json extension/
COPY extension/modules/url/model.json extension/modules/url/model.json
# Module 3 — backend assessment uses the same committed PSL and brand intelligence.
COPY extension/modules/credentials/intelligence.json extension/modules/credentials/public_suffix_list.dat extension/modules/credentials/
COPY extension/modules/credentials/known_hosts/ extension/modules/credentials/known_hosts/
COPY --from=dashboard-build /app/dashboard/dist dashboard/dist
USER nobody
EXPOSE 8765
CMD ["python", "-m", "uvicorn", "backend.app:app", "--host", "0.0.0.0", "--port", "8765"]
