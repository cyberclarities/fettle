# ─── Build stage ──────────────────────────────────────────────────────────────
# gcc and the headers exist only to compile psycopg2. They stay in this stage.
# The base tag pins the Alpine line as well as Python, for the same reasons as
# Cairn's Dockerfile: postgresql16-* exists only on branches that carry it, and
# an unpinned tag moves under you. Move the pin on purpose when Alpine 3.24
# reaches end of support (2028-06-01).
FROM python:3.12-alpine3.24 AS build

RUN apk add --no-cache gcc musl-dev libffi-dev postgresql16-dev

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt


# ─── Runtime stage ────────────────────────────────────────────────────────────
FROM python:3.12-alpine3.24

RUN apk add --no-cache libpq

COPY --from=build /install /usr/local

# Non-root, with a pinned uid so the Graph certificate (mounted read-only from
# ./secrets) can be chowned to it once and stay readable across rebuilds.
RUN addgroup -g 10001 -S fettle \
 && adduser -u 10001 -S -G fettle fettle

WORKDIR /app

# .dockerignore keeps .env, secrets/, .git and the docs out of the image.
COPY --chown=fettle:fettle . .

USER fettle

EXPOSE 5000

# One worker: the scheduler runs inside it, as in Cairn. More workers would
# each run their own scheduler and send every notice twice.
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-5000} --workers 1 --threads 4 --timeout 300 run:app"]
