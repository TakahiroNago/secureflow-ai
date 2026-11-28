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
USER postgres
