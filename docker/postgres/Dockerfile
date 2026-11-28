# SecureFlow AI — PostgreSQL for the development stack and CI (compose.yaml).
# Versions are pinned; see README "採用バージョン". The official image as it is, plus the fixes Alpine has published
# since its tag was built (SCA-01: no HIGH with a fix ships in an image this project runs). Nothing else changes: the
# roles come from docker/postgres/initdb, mounted by compose.
# compose.prod.yaml still pulls the tag below as it is until the production images move to GHCR (docs/security-design.md §22).
FROM postgres:18.7-alpine3.24
RUN apk upgrade --no-cache
