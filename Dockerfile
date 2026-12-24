FROM apify/actor-node:24

WORKDIR /usr/src/app
COPY --chown=myuser package*.json ./
COPY --chown=myuser scripts/verify-sdk-parser-compat.cjs ./scripts/
RUN npm ci --include=dev
COPY --chown=myuser . ./
RUN npm run build && npm ci --omit=dev && node scripts/verify-sdk-parser-compat.cjs --check && npm run audit:prod
CMD ["npm", "start"]
