# For eval/dvaa_cases.py: DVAA at a pinned commit, with the packages of its own lock file, next to AgentFlick.
# Its agents are made to be fooled. Run it with --network none, as the script says.
FROM node:24-trixie-slim AS dvaa
ADD https://github.com/opena2a-org/damn-vulnerable-ai-agent.git#98b8b4b1db127e3e493c4186715550ad99da0a66 /dvaa
RUN cd /dvaa && npm ci --omit=dev --ignore-scripts --no-audit --no-fund

FROM python:3.12-slim-trixie
COPY --from=dvaa /usr/local/bin/node /usr/local/bin/node
COPY --from=dvaa /dvaa /dvaa
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir -r requirements-dev.txt
CMD ["python", "eval/dvaa_cases.py"]
