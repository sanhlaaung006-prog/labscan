# LabScope — authorised lab/CTF security auditor
# Build:  docker build -t labscan .
# Run:    docker run --rm -p 8790:8790 labscan
FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=optional
COPY tsconfig.json ./
COPY src ./src
COPY tests ./tests
RUN npm run build && npm prune --omit=dev
EXPOSE 8790
ENV NODE_ENV=production
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8790/health || exit 1
CMD ["node", "dist/labscan.js", "--ui"]
