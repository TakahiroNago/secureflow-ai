#!/usr/bin/env bash
# SecureFlow AI — deploy a release to the host, or go back to the previous one (docs/operations.md, step 5-1).
#
#   deploy.sh <tag>          e.g. deploy.sh v1.0.0
#   deploy.sh --rollback     the tag and digests of /etc/secureflow/deployed.previous
#
# In order: the environment from the parameter store, the repository at the tag (compose file and scripts), the four
# images (php, web, postgres, egress) pulled by tag and pinned by digest, a backup, the migrations with the owner role, the services replaced,
# then scripts/prod/check.sh, and the timers of scripts/prod/systemd are installed and enabled. Each step stops the deploy when it fails, and nothing is replaced before the migration
# succeeded. A rollback replaces the images with the previous digests and does not touch the database: migrations
# are forward-only, and a restore (scripts/prod/restore.sh) is a separate decision.
. "$(dirname "$0")/lib.sh"
require_root

REGISTRY=${SECUREFLOW_REGISTRY:-ghcr.io/takahironago/secureflow-ai}

tag=""; rollback=false
case "${1:-}" in
  --rollback) rollback=true ;;
  v[0-9]*) tag=$1 ;;
  *) echo "usage: deploy.sh <tag> | --rollback" >&2; exit 2 ;;
esac

if [ "$rollback" = true ]; then
  [ -f "$SECUREFLOW_ETC/deployed.previous" ] || { log "nothing to roll back to"; exit 1; }
  tag=$(sed -n 's/^TAG=//p' "$SECUREFLOW_ETC/deployed.previous")
  log "rolling back to $tag"
fi

log "1/8 the environment"
bash "$SECUREFLOW_HOME/scripts/prod/fetch-env.sh" > /dev/null

log "2/8 the repository at $tag"
git -C "$SECUREFLOW_HOME" fetch --quiet --tags origin
git -C "$SECUREFLOW_HOME" -c advice.detachedHead=false checkout --quiet "$tag"

log "3/8 the images"
umask 077
# All four, the relay's too even when it does not run, so that a rollback always has the whole set (IMAGE_VARS, lib.sh).
images=""
for var in $IMAGE_VARS; do
  if [ "$rollback" = true ]; then
    image=$(sed -n "s/^$var=//p" "$SECUREFLOW_ETC/deployed.previous")
    [ -n "$image" ] || { log "deployed.previous has no $var"; exit 1; }
    docker pull --quiet "$image" > /dev/null
  else
    docker pull --quiet "$REGISTRY/$(image_name "$var"):$tag" > /dev/null
    image=$(docker image inspect --format '{{index .RepoDigests 0}}' "$REGISTRY/$(image_name "$var"):$tag")
  fi
  images="$images$var=$image
"
  log "    $(image_name "$var") $image"
done
printf '%s' "$images" > "$IMAGES_FILE.next"

if [ -f "$SECUREFLOW_ETC/deployed" ]; then
  log "4/8 a backup before anything changes"
  bash "$SECUREFLOW_HOME/scripts/prod/backup.sh" --label pre-deploy
else
  log "4/8 first deploy: nothing to back up yet"
fi

mv "$IMAGES_FILE.next" "$IMAGES_FILE"
if [ "$rollback" = true ]; then
  log "5/8 rollback: the database is left as it is"
else
  log "5/8 postgres and redis, then the migrations (owner role)"
  compose up -d --wait postgres redis
  compose run --rm -T migrate
fi

log "6/8 the services"
compose up -d --wait --remove-orphans

if [ -f "$SECUREFLOW_ETC/deployed" ] && [ "$rollback" = false ]; then cp "$SECUREFLOW_ETC/deployed" "$SECUREFLOW_ETC/deployed.previous"; fi
printf 'TAG=%s\n%sDEPLOYED_AT=%s\n' "$tag" "$images" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$SECUREFLOW_ETC/deployed"

log "7/8 the timers (scripts/prod/systemd)"
install -m 644 "$SECUREFLOW_HOME"/scripts/prod/systemd/secureflow-*.service "$SECUREFLOW_HOME"/scripts/prod/systemd/secureflow-*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now --quiet secureflow-backup.timer secureflow-audit-anchor.timer

log "8/8 the checks"
bash "$SECUREFLOW_HOME/scripts/prod/check.sh"
docker image prune -f > /dev/null
log "deployed $tag"
