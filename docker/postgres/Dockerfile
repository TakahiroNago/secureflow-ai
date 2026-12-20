# SecureFlow AI — PostgreSQL for the development stack and CI (compose.yaml).
# Versions are pinned; see README "採用バージョン". The official image as it is, plus the fixes Alpine has published
# since its tag was built (SCA-01: no HIGH with a fix ships in an image this project runs). The roles come from
# docker/postgres/initdb, mounted by compose.
# compose.prod.yaml still pulls the tag below as it is until the production images move to GHCR (docs/security-design.md §22).
FROM postgres:18.7-alpine3.24
RUN apk upgrade --no-cache
# The whole process runs as postgres, not root: the image's entrypoint then skips its chown and gosu steps, which only
# a root start needs. The data directory and the socket directory already belong to postgres in the image, so a new
# volume starts owned by it, and an existing one already is (initdb ran as postgres).
# gosu is therefore never run, and it is removed: it is a Go binary built with Go 1.24.6, whose standard library has
# HIGH and CRITICAL findings that no postgres tag fixes yet (checked 2026-12-20). Without it the image cannot be
# started as root (`--user root`): the entrypoint would fail at its gosu step.
RUN rm /usr/local/bin/gosu
USER postgres
