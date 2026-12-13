FROM node:22-bookworm-slim
WORKDIR /srv
COPY package.json *.mjs *.bash ./
CMD ["node", "cli.mjs", "mcp"]
