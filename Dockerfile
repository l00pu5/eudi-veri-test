FROM node:24-alpine

RUN apk add --no-cache openssl

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force

COPY eudi-verifier-server.js ./
COPY eudi-verifier-helper.js ./
COPY eudi-issuer-verifier.js ./
COPY test-behavior.js ./
COPY index.html ./
COPY error.html ./
COPY login-success.html ./
COPY privacy.html ./
COPY support.html ./
COPY test.html ./
COPY styles.css ./
COPY styles_error.css ./
COPY styles_success.css ./
COPY styles_support.css ./
COPY util/logger.js ./util/
COPY scenarios.json ./
COPY issuance_scenarios.json ./
COPY revocation-status.js ./

RUN chown -R node:node /app
USER node
EXPOSE 3000

CMD ["node", "eudi-verifier-server.js"]