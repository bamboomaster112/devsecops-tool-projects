# Built the way many teams do it: dependencies installed by CI, then copied in.
FROM node:18.20.4-alpine3.20
WORKDIR /app
COPY package.json ./
COPY node_modules ./node_modules
COPY src ./src
# gosu, downloaded by the build script years ago "to drop privileges"
COPY --chmod=0755 gosu /usr/local/bin/gosu
USER node
EXPOSE 8080
CMD ["node", "src/server.js"]
