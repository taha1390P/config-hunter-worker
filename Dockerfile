FROM ghcr.io/sagernet/sing-box:1.12.0 AS singbox
FROM node:22-alpine
RUN apk add --no-cache ca-certificates
COPY --from=singbox /usr/local/bin/sing-box /usr/local/bin/sing-box
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY src ./src
ENV PORT=8080
EXPOSE 8080
CMD ["npm","start"]